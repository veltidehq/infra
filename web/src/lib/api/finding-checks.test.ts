// Tests that the page takes the answers about Findings of the contract, and refuses each other one.
import { expect, test } from 'vitest';
import { isAssessment, isFindingPage, isMachineFindings, isMachineUpdates } from './finding-checks';

const installed = { name: 'openssl', version: '3.0-1', architecture: 'amd64' };
const finding = {
	id: 'CVE-2024-1',
	severity: 'high',
	score: 7.8,
	is_exploited: false,
	fix: 'available',
	state: 'open',
	open_since: '2026-12-23T08:14:00.000000Z',
	packages: [installed]
};
const fixes = { available: 1, held: 0, not_in_sources: 0, not_released: 0, refused: 0 };
const ofPackage = {
	source_package: 'openssl',
	count: 1,
	fixes,
	packages: [installed],
	findings: [finding]
};
const answerWith = (change: object) => ({
	groups: [{ group: 'high', count: 1, packages: [{ ...ofPackage, ...change }] }]
});
const assessment = {
	state: 'assessed',
	is_release_ended: false,
	finding_count: 2317,
	update_count: null,
	not_assessed: [{ reason: 'match_failed', count: 1 }]
};
const update = {
	name: 'openssl',
	architecture: 'amd64',
	installed_versions: ['3.0-1'],
	offered_version: '3.0-2',
	is_held: true,
	is_assessed: true,
	finding_count: 1,
	findings: [finding]
};
const updates = { updates: [update], missing: null, lists_from: null, are_lists_old: false };

test('each good answer is taken', () => {
	expect(isAssessment(assessment)).toBe(true);
	expect(isMachineFindings({ groups: [] })).toBe(true);
	expect(isMachineFindings(answerWith({}))).toBe(true);
	expect(isMachineFindings(answerWith({ findings: null, count: 11 }))).toBe(true);
	expect(isFindingPage({ findings: [{ ...finding, score: null }], next_cursor: null })).toBe(true);
	expect(isMachineUpdates(updates)).toBe(true);
	expect(isMachineUpdates({ ...updates, updates: null, missing: 'failed' })).toBe(true);
});

test.each([
	['state', 'later'],
	['is_release_ended', undefined],
	// A missing number is not an unknown one, and no number is below 0.
	['finding_count', undefined],
	['finding_count', -1],
	['update_count', '3'],
	['not_assessed', [{ reason: 'later', count: 1 }]],
	['not_assessed', undefined]
])('an assessment with a wrong %s is refused', (field, value) => {
	expect(isAssessment({ ...assessment, [field]: value })).toBe(false);
});

test.each([
	['id', 1],
	['severity', 'High'],
	['score', '7.8'],
	['score', undefined],
	['is_exploited', undefined],
	['fix', 'later'],
	['state', 'fixed'],
	['open_since', 'no time'],
	['packages', [{ name: 'openssl' }]]
])('a Finding with a wrong %s is refused on each page', (field, value) => {
	const wrong = { ...finding, [field]: value };
	expect(isMachineFindings(answerWith({ findings: [wrong] }))).toBe(false);
	expect(isFindingPage({ findings: [wrong], next_cursor: null })).toBe(false);
	expect(isMachineUpdates({ ...updates, updates: [{ ...update, findings: [wrong] }] })).toBe(false);
});

test.each([
	['source_package', null],
	['count', 1.5],
	['fixes', { ...fixes, held: undefined }],
	['fixes', null],
	['packages', undefined],
	['findings', undefined]
])('a package with a wrong %s is refused', (field, value) => {
	expect(isMachineFindings(answerWith({ [field]: value }))).toBe(false);
});

test('a wrong group, cursor or part of the updates is refused', () => {
	expect(isMachineFindings({ groups: [{ group: 'later', count: 1, packages: [] }] })).toBe(false);
	expect(isMachineFindings({})).toBe(false);
	expect(isFindingPage({ findings: [] })).toBe(false);
	for (const change of [
		{ updates: undefined },
		{ missing: 'later' },
		{ lists_from: 'no time' },
		{ are_lists_old: undefined },
		{ updates: [{ ...update, installed_versions: null }] },
		{ updates: [{ ...update, is_held: undefined }] },
		{ updates: [{ ...update, is_assessed: undefined }] },
		{ updates: [{ ...update, finding_count: null }] }
	])
		expect(isMachineUpdates({ ...updates, ...change }), JSON.stringify(change)).toBe(false);
});

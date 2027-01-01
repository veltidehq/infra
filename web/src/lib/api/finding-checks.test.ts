// Tests that the page takes the answers about Findings of the contract, and refuses each other one.
import { expect, test } from 'vitest';
import { isVulnerabilityChanges } from './change-checks';
import {
	isAssessment,
	isFindingPage,
	isFindingsByMachine,
	isFindingsByVulnerability,
	isMachineFindings,
	isMachineUpdates,
	isVulnerabilityDescription,
	isVulnerabilityDetail,
	isVulnerabilityMachines
} from './finding-checks';
import { isAcceptance, isRiskSettings } from './risk-checks';

const installed = { name: 'openssl', version: '3.0-1', architecture: 'amd64' };
const finding = {
	id: 'CVE-2024-1',
	severity: 'high',
	score: 7.8,
	is_exploited: false,
	fix: 'available',
	state: 'open',
	since: '2026-12-23T08:14:00.000000Z',
	came_back: false,
	confirmation: null,
	closed_by: null,
	packages: [installed],
	removed_packages: [],
	restart: null,
	old_versions: [],
	accepted_risk: null as object | null,
	returned_risk: null as object | null
};
const restart = {
	needs: 'service_restart',
	services: ['nginx'],
	others: [],
	is_old_kernel: false
};
const waiting = {
	...finding,
	fix: 'installed',
	state: 'restart_needed',
	restart,
	old_versions: ['3.0-0']
};
const fixed = {
	...finding,
	fix: null,
	state: 'fixed',
	confirmation: { waits_since: '2026-12-24T08:14:00.000000Z', stopped_by: null }
};
const fixes = {
	installed: 0,
	available: 1,
	held: 0,
	not_in_sources: 0,
	not_released: 0,
	refused: 0
};
const ofPackage = {
	source_package: 'openssl',
	count: 1,
	fixes,
	packages: [installed],
	findings: [finding]
};
const counts = { accepted_count: 0, fixed_count: 0, confirmed_count: 0, closed_count: 0 };
const answerWith = (change: object) => ({
	accepted_count: 2,
	fixed_count: 0,
	confirmed_count: 1,
	closed_count: 0,
	groups: [{ group: 'high', count: 1, packages: [{ ...ofPackage, ...change }] }]
});
const assessment = {
	state: 'assessed',
	is_release_ended: false,
	finding_count: 2317,
	update_count: null,
	not_assessed: [{ reason: 'match_failed', count: 1 }],
	system: 'ubuntu',
	release: '24.04',
	restart: null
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
	expect(isAssessment({ ...assessment, system: null, release: null, restart })).toBe(true);
	expect(isMachineFindings({ ...counts, groups: [] })).toBe(true);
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
	['not_assessed', undefined],
	['system', undefined],
	['release', 24],
	// A missing one is not "nothing must start again".
	['restart', undefined],
	['restart', { ...restart, is_old_kernel: undefined }]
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
	['state', 'later'],
	['state', 'fixed'],
	// An open one has no restart, and the other one always has it.
	['state', 'restart_needed'],
	['restart', restart],
	['restart', undefined],
	['old_versions', null],
	['since', 'no time'],
	['came_back', undefined],
	// Only a fixed one waits, and only an ended one has no fix.
	['confirmation', fixed.confirmation],
	['confirmation', undefined],
	['fix', null],
	['removed_packages', undefined],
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

test('a Finding that needs a restart says which one', () => {
	const isTaken = (change: object) =>
		isFindingPage({ findings: [{ ...waiting, ...change }], next_cursor: null });
	expect(isTaken({})).toBe(true);
	expect(isTaken({ restart: { ...restart, needs: 'unknown', services: [] } })).toBe(true);
	for (const wrong of [
		null,
		{ ...restart, needs: 'later' },
		{ ...restart, services: null },
		{ ...restart, others: [7] },
		{ ...restart, is_old_kernel: 'no' }
	])
		expect(isTaken({ restart: wrong }), JSON.stringify(wrong)).toBe(false);
});

test('an ended Finding has no fix, and only a fixed one says what it waits for', () => {
	const isTaken = (change: object) =>
		isFindingPage({ findings: [{ ...fixed, ...change }], next_cursor: null });
	expect(isTaken({})).toBe(true);
	const ended = { state: 'confirmed', confirmation: null };
	expect(isTaken(ended)).toBe(true);
	expect(isTaken({ state: 'confirmed' })).toBe(false);
	// A closed one says why, and no other one does.
	for (const closed_by of ['new_data', 'machine_removed']) {
		expect(isTaken({ ...ended, state: 'closed', closed_by }), closed_by).toBe(true);
		expect(isTaken({ ...ended, closed_by }), closed_by).toBe(false);
	}
	for (const closed_by of [null, 'later'])
		expect(isTaken({ ...ended, state: 'closed', closed_by }), String(closed_by)).toBe(false);
	for (const stopped_by of ['not_reporting', 'agent_revoked', 'identity_conflict', 'not_assessed'])
		expect(isTaken({ confirmation: { ...fixed.confirmation, stopped_by } }), stopped_by).toBe(true);
	for (const wrong of [
		{ confirmation: null },
		{ confirmation: { ...fixed.confirmation, stopped_by: 'later' } },
		{ confirmation: { stopped_by: null } },
		{ fix: 'installed' },
		{ fix: 'available' },
		{ restart }
	])
		expect(isTaken(wrong), JSON.stringify(wrong)).toBe(false);
});

test('a wrong group, cursor or part of the updates is refused', () => {
	const later = [{ group: 'later', count: 1, packages: [] }];
	expect(isMachineFindings({ ...counts, groups: later })).toBe(false);
	expect(isMachineFindings({ groups: [] })).toBe(false);
	expect(isMachineFindings({ ...counts, closed_count: undefined, groups: [] })).toBe(false);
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

const vulnerability = {
	id: 'CVE-2024-1',
	severity: 'high',
	score: null,
	is_exploited: false,
	source_packages: ['openssl'],
	machine_count: 1,
	fixes,
	accepted_risk: null as object | null,
	accepted_risk_count: 0,
	returned_risk: null as object | null,
	returned_machine_count: 0
};
const row = { source_package: 'openssl', vulnerability, many: null };
const many = { ...row, vulnerability: null, many: { count: 11, machine_count: 2, fixes } };
const list = {
	accepted_count: 0 as number | null,
	counts: { vulnerabilities: 12, findings: 12, machines: 2, need_attention: 0 },
	systems: [{ id: 'debian-13', system: 'debian', release: '13', machine_count: 2 }],
	machines: { all: 2, not_assessed: 0, waiting: 0 },
	page: 1,
	page_count: 1,
	row_count: 2,
	first_row: 1
};
const ofRows = (...rows: object[]) => ({
	...list,
	groups: [{ group: 'high', count: 12, more: 0, rows }]
});
const machine = {
	id: 'a',
	name: 'web-01',
	system: null,
	release: null,
	is_removed: false,
	finding_count: 6,
	attention_count: 0
};
const states = { open: 1, restart_needed: 0, fixed: 0, confirmed: 0, closed: 0 };
const vendor = { vendor: 'red_hat', severity: 'low', score: 3.1, machine_count: 1 };

test('each good answer about all Machines is taken', () => {
	expect(isFindingsByVulnerability(ofRows(row, many))).toBe(true);
	expect(isFindingsByVulnerability({ ...list, groups: [] })).toBe(true);
	expect(isFindingsByMachine({ ...list, rows: [machine] })).toBe(true);
	expect(
		isVulnerabilityDetail({ ...vulnerability, acceptances: [], states, vendors: [vendor] })
	).toBe(true);
});

test('a wrong part of an answer about all Machines is refused', () => {
	for (const change of [
		{ counts: { ...list.counts, need_attention: undefined } },
		{ machines: undefined },
		{ systems: [{ id: 'debian-13' }] },
		{ page_count: -1 }
	]) {
		const name = JSON.stringify(change);
		expect(isFindingsByVulnerability({ ...ofRows(row), ...change }), name).toBe(false);
		expect(isFindingsByMachine({ ...list, rows: [machine], ...change }), name).toBe(false);
	}
	for (const wrong of [
		{ ...row, vulnerability: null },
		{ ...row, many: undefined },
		{ ...row, many: many.many },
		{ ...row, vulnerability: { ...vulnerability, severity: 'red' } },
		{ ...row, vulnerability: { ...vulnerability, source_packages: [1] } },
		{ ...many, many: { ...many.many, fixes: {} } }
	])
		expect(isFindingsByVulnerability(ofRows(wrong)), JSON.stringify(wrong)).toBe(false);
	expect(isFindingsByMachine({ ...list, rows: [{ ...machine, system: 1 }] })).toBe(false);
	for (const vendors of [undefined, [{ ...vendor, vendor: 'suse' }]])
		expect(isVulnerabilityDetail({ ...vulnerability, acceptances: [], states, vendors })).toBe(
			false
		);
	for (const wrong of [undefined, { ...states, fixed: undefined }])
		expect(isVulnerabilityDetail({ ...vulnerability, states: wrong, vendors: [] })).toBe(false);
	expect(isFindingsByMachine({ ...list, rows: [{ ...machine, is_removed: null }] })).toBe(false);
});

const affected = {
	id: 'a',
	name: 'web-01',
	system: 'ubuntu',
	release: '24.04',
	is_removed: false,
	state: 'open',
	since: finding.since,
	came_back: false,
	confirmation: null,
	closed_by: null,
	fix: 'available',
	installed: [installed],
	removed_packages: [],
	offered_versions: ['3.0-2'],
	restart: null,
	old_versions: [],
	accepted_risk: null as object | null,
	returned_risk: null as object | null
};
const change = {
	id: 'b',
	machine_id: 'a',
	machine_name: 'web-01',
	is_machine_removed: false,
	source_package: 'openssl',
	old_state: null,
	new_state: 'open',
	old_fix: null,
	new_fix: null,
	old_severity: null,
	new_severity: null,
	old_is_exploited: null,
	new_is_exploited: null,
	cause: 'new_data',
	data_published_at: finding.since,
	changed_at: finding.since
};
const description = { text: 'A flaw', source: 'nvd', is_shortened: false };

test('each good answer about one CVE is taken', () => {
	for (const machine of [affected, { ...affected, system: null, offered_versions: null }])
		expect(isVulnerabilityMachines({ machines: [machine] })).toBe(true);
	const restarts = { state: 'restart_needed', fix: 'installed', restart, old_versions: ['3.0-0'] };
	expect(isVulnerabilityMachines({ machines: [{ ...affected, ...restarts }] })).toBe(true);
	const waits = { ...change, old_state: 'open', new_state: 'restart_needed' };
	expect(isVulnerabilityChanges({ changes: [waits], next_cursor: null })).toBe(true);
	const closed = {
		...change,
		old_state: 'fixed',
		new_state: 'closed',
		cause: 'machine_removed',
		data_published_at: null
	};
	expect(isVulnerabilityChanges({ changes: [closed], next_cursor: null })).toBe(true);
	const gone = { ...change, old_state: 'open', new_state: null, data_published_at: null };
	expect(isVulnerabilityChanges({ changes: [change, gone], next_cursor: 'b' })).toBe(true);
	const values = {
		old_state: 'open',
		old_fix: 'refused',
		new_fix: 'held',
		old_severity: 'unknown',
		new_severity: 'critical',
		old_is_exploited: true,
		new_is_exploited: false
	};
	const changed = [{ ...change, ...values }];
	expect(isVulnerabilityChanges({ changes: changed, next_cursor: null })).toBe(true);
	expect(isVulnerabilityChanges({ changes: [], next_cursor: null })).toBe(true);
	for (const one of [description, { ...description, source: 'red_hat' }, null])
		expect(isVulnerabilityDescription({ description: one })).toBe(true);
});

test('a wrong part of an answer about one CVE is refused', () => {
	for (const wrong of [
		{ state: 'fixed' },
		{ state: 'restart_needed' },
		{ is_removed: undefined },
		{ since: 'no time' },
		{ fix: 'later' },
		{ installed: [{}] },
		// Missing versions are not unknown ones.
		{ offered_versions: undefined },
		{ offered_versions: [1] }
	])
		expect(isVulnerabilityMachines({ machines: [{ ...affected, ...wrong }] })).toBe(false);
	for (const wrong of [
		{ new_state: 'later' },
		{ old_state: undefined },
		{ cause: 'later' },
		// Both values or none, and "installed" is a state.
		{ old_fix: 'held' },
		{ new_severity: 'high' },
		{ old_severity: 'high', new_severity: 'red' },
		{ new_is_exploited: true },
		{ old_is_exploited: undefined },
		{ old_fix: 'held', new_fix: 'installed' },
		{ is_machine_removed: undefined },
		{ data_published_at: 'no time' }
	]) {
		const answer = { changes: [{ ...change, ...wrong }], next_cursor: null };
		expect(isVulnerabilityChanges(answer), JSON.stringify(wrong)).toBe(false);
	}
	for (const wrong of [{ text: 1 }, { source: 'suse' }, { is_shortened: undefined }])
		expect(isVulnerabilityDescription({ description: { ...description, ...wrong } })).toBe(false);
	expect(isVulnerabilityDescription({})).toBe(false);
});

const risk = { person: 'local_account', reason: 'Payment freeze', until: '2027-01-31' };

test('an accepted risk belongs to a Finding of now, and a missing one is no answer', () => {
	const page = (one: object) => ({ findings: [one], next_cursor: null });
	for (const now of [finding, waiting])
		expect(isFindingPage(page({ ...now, accepted_risk: risk }))).toBe(true);
	for (const accepted_risk of [
		undefined,
		{ ...risk, person: 'somebody' },
		{ ...risk, reason: undefined },
		{ ...risk, until: '2027-01-31x' },
		{ ...risk, until: '2027-02-31' },
		{ ...risk, until: '2027-13-01' },
		{ ...risk, until: '2027-01-31T00:00:00Z' }
	])
		expect(isFindingPage(page({ ...finding, accepted_risk }))).toBe(false);
	expect(isFindingPage(page({ ...fixed, accepted_risk: risk }))).toBe(false);
	expect(isVulnerabilityMachines({ machines: [{ ...affected, accepted_risk: risk }] })).toBe(true);
	expect(isVulnerabilityMachines({ machines: [{ ...affected, accepted_risk: undefined }] })).toBe(
		false
	);
	const accepted = { ...vulnerability, accepted_risk: risk, accepted_risk_count: 2 };
	const rows = ofRows({ ...row, vulnerability: accepted });
	expect(isFindingsByVulnerability({ ...rows, accepted_count: null })).toBe(true);
	expect(isFindingsByVulnerability({ ...rows, accepted_count: undefined })).toBe(false);
	const without = { ...row, vulnerability: { ...accepted, accepted_risk_count: undefined } };
	expect(isFindingsByVulnerability(ofRows(without))).toBe(false);
	expect(isMachineFindings({ ...counts, accepted_count: undefined, groups: [] })).toBe(false);
});

test('a Finding that is back has its day and its reason, and is not accepted', () => {
	const page = (one: object) => ({ findings: [one], next_cursor: null });
	const back = { since: '2027-01-31', cause: 'time' };
	for (const cause of ['exploited', 'severity', 'person', 'record_continued', 'time'])
		expect(isFindingPage(page({ ...finding, returned_risk: { ...back, cause } }))).toBe(true);
	for (const returned_risk of [
		undefined,
		{ ...back, cause: 'somebody' },
		{ ...back, since: '2027-02-31' },
		{ since: '2027-01-31' }
	])
		expect(isFindingPage(page({ ...finding, returned_risk }))).toBe(false);
	expect(isFindingPage(page({ ...fixed, returned_risk: back }))).toBe(false);
	const both = { accepted_risk: risk, returned_risk: back };
	expect(isFindingPage(page({ ...finding, ...both }))).toBe(false);
	expect(isVulnerabilityMachines({ machines: [{ ...affected, returned_risk: back }] })).toBe(true);
	// On different Machines, a row has both.
	const mixed = { ...vulnerability, ...both, accepted_risk_count: 1, returned_machine_count: 2 };
	expect(isFindingsByVulnerability(ofRows({ ...row, vulnerability: mixed }))).toBe(true);
	const without = { ...mixed, returned_machine_count: undefined };
	expect(isFindingsByVulnerability(ofRows({ ...row, vulnerability: without }))).toBe(false);
});

test('a decision and the longest time have all their parts', () => {
	const decision = { id: 'a', ...risk, machine_count: 2 };
	expect(isAcceptance(decision)).toBe(true);
	for (const change of [{ id: undefined }, { machine_count: undefined }, { until: 'soon' }])
		expect(isAcceptance({ ...decision, ...change }), JSON.stringify(change)).toBe(false);
	expect(isAcceptance(null)).toBe(false);
	const settings = { longest_months: 12, last_day: '2027-12-31' };
	expect(isRiskSettings(settings)).toBe(true);
	for (const change of [{ longest_months: 1.5 }, { longest_months: '3' }, { last_day: null }])
		expect(isRiskSettings({ ...settings, ...change }), JSON.stringify(change)).toBe(false);
});

// Tests of the one sentence of Home for each thing that Infra knows or does not know.
import { expect, test } from 'vitest';
import type { Machine } from '#lib/api/client.js';
import type { FindingSummary } from '#lib/api/finding-summary.js';
import { type Answers, factsOf, summaryOf } from './summary';

const data = {
	published_at: '2026-03-09T06:20:26Z',
	seconds_since_publication: 3600,
	is_old: false,
	has_files: true
};
type State = Machine['assessment']['state'];
const machine = (state: State = 'assessed', is_reporting = true): Machine => ({
	id: crypto.randomUUID(),
	name: 'web-01',
	joined_at: '2026-03-09T14:30:00Z',
	last_reported_at: null,
	seconds_since_report: null,
	is_reporting,
	revoked_at: null,
	conflict_since: null,
	possible_replacement_of: null,
	assessment: {
		state,
		is_release_ended: false,
		finding_count: 0,
		update_count: 0,
		not_assessed: [],
		system: null,
		release: null,
		restart: null
	}
});
const some = (count: number, ...of: Parameters<typeof machine>) =>
	Array.from({ length: count }, () => machine(...of));

/** What the real server says about these Machines. */
const findings = (need_attention: number, machines: Machine[]): FindingSummary => ({
	counts: {
		vulnerabilities: need_attention,
		findings: need_attention,
		machines: need_attention ? 1 : 0,
		need_attention
	},
	exploited_count: 0,
	severities: [],
	accepted_count: 0,
	machines: {
		all: machines.length,
		not_assessed: machines.filter(({ assessment }) => assessment.state === 'no_data').length,
		waiting: machines.filter(({ assessment }) => assessment.state === 'waiting').length
	},
	groups: []
});

const said = (answers: Partial<Answers>) => {
	const parts = summaryOf(
		factsOf({ findings: undefined, machines: undefined, data: undefined, ...answers })
	);
	const words = parts.map((part) => (typeof part === 'string' ? part : `[${part.words}]`));
	const links = parts.flatMap((part) =>
		typeof part === 'string' ? [] : [`${part.link.path}?${part.link.query}`]
	);
	return [words.join(''), ...links];
};
const all = (need: number, machines: Machine[]) =>
	said({ findings: findings(need, machines), machines, data });

test('the sentence counts what needs attention and what needs a check', () => {
	expect(all(3, [...some(2, 'assessed', false), ...some(2)])).toEqual([
		'[3 vulnerabilities] need attention. [2 Machines] need a check.',
		'findings?state=needs-attention',
		'machines?state=to-check'
	]);
	expect(all(1, some(1))[0]).toBe('[1 vulnerability] needs attention. No Machine needs a check.');
	expect(all(0, [machine('assessed', false)])[0]).toBe(
		'No vulnerability needs attention. [1 Machine] needs a check.'
	);
	expect(all(1200, some(1))[0]).toMatch(/^\[1,200 vulnerabilities\]/);
});

test('the all-clear says how many Machines it covers', () => {
	expect(all(0, some(48))).toEqual([
		'Nothing needs you today. This covers [all 48 Machines].',
		'machines?'
	]);
	expect(all(0, some(1))[0]).toBe('Nothing needs you today. This covers [1 Machine].');
	expect(all(0, [...some(45), ...some(2, 'no_data'), machine('waiting')])[0]).toBe(
		'Nothing needs you today. This covers [45 of 48 Machines].'
	);
});

test('without an assessed Machine, there is no number of vulnerabilities and no all-clear', () => {
	expect(all(0, some(2, 'no_data'))).toEqual([
		'[2 Machines] are not assessed. Their vulnerabilities are unknown, not absent.',
		'machines?state=not-assessed'
	]);
	expect(all(0, [machine('waiting')])[0]).toMatch(/^\[1 Machine\] is not assessed\. Its /);
	expect(all(0, [machine('no_data', false)])[0]).toMatch(/absent\. \[1 Machine\] needs a check\.$/);
});

test('a new install has no number, and a silent Machine still counts', () => {
	const start = 'Infra can say if your Machines are safe after two steps.';
	expect(all(0, [])).toEqual([start]);
	const machines = some(2, 'no_data');
	expect(said({ findings: findings(0, machines), machines, data: null })).toEqual([start]);
	expect(said({ machines: [machine('no_data', false)], data: null })[0]).toBe(
		'[1 Machine] needs a check.'
	);
});

test('an answer that is missing is never good', () => {
	const neutral = 'What needs you, on all Machines.';
	expect(said({})).toEqual([neutral]);
	expect(said({ machines: some(2), data })).toEqual([neutral]);
	expect(said({ findings: findings(0, some(2)), data })).toEqual([
		'No vulnerability needs attention.'
	]);
	expect(said({ findings: findings(2, some(2)), data })[0]).toBe(
		'[2 vulnerabilities] need attention.'
	);
	// Possibly the data is old.
	expect(said({ findings: findings(0, some(2)), machines: some(2) })).toEqual([
		'No vulnerability needs attention. No Machine needs a check.'
	]);
});

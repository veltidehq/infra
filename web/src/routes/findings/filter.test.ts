// Tests of the filter of the page Findings: its address, the question to the Server, and the systems with a gap.
import { expect, test } from 'vitest';
import {
	type Filter,
	NO_FILTER,
	acceptedOf,
	changed,
	endedOf,
	hasOnlyFixed,
	isWhole,
	queryOf,
	questionOf,
	readFilter
} from './filter';

const none: Filter = { ...NO_FILTER, by: 'cve' };
const read = (query: string) => readFilter(new URLSearchParams(query));

test('an address and its filter say the same', () => {
	expect(read('')).toEqual(none);
	expect(queryOf(none)).toBe('');
	const query =
		'state=needs-attention&severity=high&exploited=yes&system=ubuntu-24.04&q=lib+ssl&group=high&page=2';
	expect(queryOf(read(query))).toBe(query);
	expect(questionOf(read(query))).toEqual({
		state: 'needs_attention',
		severity: 'high',
		is_exploited: true,
		system: 'ubuntu-24.04',
		search: 'lib ssl',
		group: 'high',
		page: 2
	});
	expect(questionOf(none)).toEqual({});
	expect(questionOf(read('state=restart-needed'))).toEqual({ state: 'restart_needed' });
	for (const state of ['fixed', 'confirmed', 'closed'] as const) {
		const filter = read(`state=${state}`);
		expect(questionOf(filter)).toEqual({ state });
		expect(endedOf(filter)).toBe(state);
	}
	expect(endedOf(read('state=restart-needed'))).toBeUndefined();
	const accepted = acceptedOf(read('by=machine&state=needs-attention&severity=high&q=a&page=3'));
	expect(queryOf(accepted)).toBe('by=machine&state=accepted&severity=high&q=a');
	expect(questionOf(accepted)).toEqual({ state: 'accepted', severity: 'high', search: 'a' });
	expect(endedOf(accepted)).toBeUndefined();
	expect(questionOf(read('exploited=no'))).toEqual({ is_exploited: false });
});

test('a wrong value of an address is no filter', () => {
	for (const query of [
		'by=tag',
		'state=ended',
		'severity=red',
		'exploited=true',
		'system=fedora-43',
		'system=ubuntu',
		'system=ubuntu-24.x',
		'group=all',
		'page=0',
		'page=-1',
		'page=2.5',
		'page=99999999999',
		'q=+%00+'
	])
		expect(read(query), query).toEqual(none);
	// The Server refuses a longer search. A sign can have more than one code unit.
	expect([...read(`q=${'😀'.repeat(150)}`).search]).toHaveLength(100);
	expect(queryOf({ ...none, search: '  a ' })).toBe('q=a');
});

test('the list of the Machines has no group', () => {
	expect(read('by=machine&group=high').group).toBeUndefined();
	expect(queryOf(read('by=machine&group=high&severity=low'))).toBe('by=machine&severity=low');
});

test('a change of a filter goes to the first page and leaves the group', () => {
	const filter = read('severity=high&group=high&page=3');
	expect(changed(filter, { exploited: 'no' })).toEqual({
		...none,
		severity: 'high',
		exploited: 'no'
	});
});

test('only a whole list has the number of the badge', () => {
	for (const query of ['', 'by=machine', 'page=2']) expect(isWhole(read(query)), query).toBe(true);
	for (const query of ['q=a', 'group=high', 'state=needs-attention', 'by=machine&severity=low'])
		expect(isWhole(read(query)), query).toBe(false);
});

test('only Oracle Linux and Amazon Linux have the gap', () => {
	const systems = (...ids: string[]) => ids.map((id) => ({ id }));
	expect(hasOnlyFixed(none, systems('ol-9', 'amzn-2023'))).toBe(true);
	expect(hasOnlyFixed(none, systems('ol-9', 'debian-13'))).toBe(false);
	expect(hasOnlyFixed(none, [])).toBe(false);
	expect(hasOnlyFixed(read('system=ol-9'), systems('ol-9', 'debian-13'))).toBe(true);
	expect(hasOnlyFixed(read('system=debian-13'), systems('ol-9', 'debian-13'))).toBe(false);
});

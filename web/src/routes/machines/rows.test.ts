// Tests of the groups, the filter, its address and the changes of the list of Machines.
import { expect, test } from 'vitest';
import type { Machine } from '#lib/api/client.js';
import { type Filter, STATES, changesOf, fits, groupsOf, queryOf, readFilter } from './rows';

const all: Filter = { state: 'all', search: '' };
const machine = (name: string, is_reporting = true): Machine => ({
	id: name,
	name,
	joined_at: '2026-03-09T14:30:00.123456Z',
	last_reported_at: null,
	seconds_since_report: null,
	is_reporting,
	revoked_at: null,
	conflict_since: null,
	possible_replacement_of: null,
	assessment: {
		state: 'assessed',
		is_release_ended: false,
		finding_count: 0,
		update_count: 0,
		not_assessed: []
	}
});
const list = [machine('web-01'), machine('DB-01', false), machine('web-02', false), machine('app')];
const names = (filter: Filter) =>
	groupsOf(list, filter).map(({ group, rows }) => [group, ...rows.map(({ name }) => name)]);

test('To check is before Reporting, and an empty group is hidden', () => {
	const toCheck = ['toCheck', 'DB-01', 'web-02'];
	const reporting = ['reporting', 'web-01', 'app'];
	expect(names(all)).toEqual([toCheck, reporting]);
	expect(names({ ...all, state: 'to-check' })).toEqual([toCheck]);
	expect(names({ ...all, state: 'not-reporting' })).toEqual([toCheck]);
	expect(names({ ...all, state: 'reporting' })).toEqual([reporting]);
	expect(names({ ...all, search: 'app' })).toEqual([['reporting', 'app']]);
	expect(names({ ...all, search: 'nothing' })).toEqual([]);
});

test('a Machine without an assessed package is in Not assessed, and never looks good', () => {
	const known = machine('web-05');
	const one = (state: Machine['assessment']['state'], change: Partial<Machine> = {}): Machine => ({
		...known,
		...change,
		assessment: { ...known.assessment, state, finding_count: null }
	});
	for (const state of ['no_data', 'no_packages'] as const) {
		const unknown = one(state);
		const statesOf = STATES.filter((state) => fits(unknown, { ...all, state }));
		expect(statesOf).toEqual(['all', 'reporting', 'not-assessed']);
		expect(groupsOf([unknown, known], all)).toEqual([
			{ group: 'reporting', rows: [known] },
			{ group: 'notAssessed', rows: [unknown] }
		]);
		expect(changesOf([one('waiting')], [unknown], all).moved).toBe(1);
		// A Machine is only in the first group that fits.
		const silent = one(state, { is_reporting: false });
		expect(groupsOf([silent], all)).toEqual([{ group: 'toCheck', rows: [silent] }]);
		expect(fits(silent, { ...all, state: 'not-assessed' })).toBe(true);
	}
	// The first match still runs, and nobody knows its end.
	expect(groupsOf([one('waiting')], all)[0]?.group).toBe('reporting');
	expect(fits(one('waiting'), { ...all, state: 'not-assessed' })).toBe(false);
});

test('a revoked Machine is in To check and in Not reporting', () => {
	const revoked = { ...machine('web-03', false), revoked_at: '2026-03-10T09:12:00.123456Z' };
	const statesOf = STATES.filter((state) => fits(revoked, { ...all, state }));
	expect(statesOf).toEqual(['all', 'to-check', 'not-reporting']);
	expect(groupsOf([revoked], all)).toEqual([{ group: 'toCheck', rows: [revoked] }]);
});

test('a Machine in conflict is in To check, also while it still counts as reporting', () => {
	for (const is_reporting of [true, false]) {
		const conflict_since = '2026-03-10T09:12:00.123456Z';
		const one = { ...machine('web-03', is_reporting), conflict_since };
		const statesOf = STATES.filter((state) => fits(one, { ...all, state }));
		// There is no state of its own for a conflict.
		expect(statesOf).toEqual(['all', 'to-check', is_reporting ? 'reporting' : 'not-reporting']);
		expect(groupsOf([one], all)).toEqual([{ group: 'toCheck', rows: [one] }]);
		const moved = is_reporting ? 1 : 0;
		const before = [machine('web-03', is_reporting)];
		expect(changesOf(before, [one], all)).toEqual({ joined: 0, moved, removed: 0 });
	}
});

test('a Machine with an open question is in To check, and the old one is not', () => {
	const old = machine('web-09');
	const one = { ...machine('web-10'), possible_replacement_of: old.id };
	const statesOf = STATES.filter((state) => fits(one, { ...all, state }));
	expect(statesOf).toEqual(['all', 'to-check', 'reporting']);
	expect(groupsOf([old, one], all)).toEqual([
		{ group: 'toCheck', rows: [one] },
		{ group: 'reporting', rows: [old] }
	]);
	const moved = { joined: 0, moved: 1, removed: 0 };
	expect(changesOf([machine('web-10')], [one], all)).toEqual(moved);
	expect(changesOf([one], [machine('web-10')], all)).toEqual(moved);
});

test('a search finds a part of a name, without capitals and spaces around it', () => {
	const found = (search: string) => list.filter((one) => fits(one, { ...all, search }));
	expect(found(' WEB ')).toHaveLength(2);
	expect(found('db-')).toHaveLength(1);
	expect(found('  ')).toHaveLength(4);
	expect(found('.')).toHaveLength(0);
});

test('the filter goes through its address, and an unknown state means All', () => {
	const read = (query: string) => readFilter(new URLSearchParams(query));
	expect(queryOf(all)).toBe('');
	for (const state of ['to-check', 'reporting', 'not-reporting', 'not-assessed'] as const) {
		expect(queryOf({ state, search: '' })).toBe(`state=${state}`);
		expect(read(`state=${state}`)).toEqual({ state, search: '' });
	}
	const search = 'a&b=c #1';
	expect(read(queryOf({ state: 'reporting', search: ` ${search} ` }))).toEqual({
		state: 'reporting',
		search
	});
	for (const query of ['', 'state=', 'state=all', 'state=other', 'state=toString', 'q=']) {
		expect(read(query), query).toEqual(all);
	}
});

test('only a change that an update would show counts', () => {
	const latest = [
		machine('web-01', false),
		machine('DB-01', false),
		machine('web-02'),
		machine('app'),
		machine('web-03')
	];
	const changes = (filter: Filter) => changesOf(list, latest, filter);
	expect(changesOf(list, list, all)).toEqual({ joined: 0, moved: 0, removed: 0 });
	expect(changes(all)).toEqual({ joined: 1, moved: 2, removed: 0 });
	// A Machine that leaves the filter counts as well as one that comes into it.
	expect(changes({ ...all, state: 'to-check' })).toEqual({ joined: 0, moved: 2, removed: 0 });
	expect(changes({ ...all, search: 'app' })).toEqual({ joined: 0, moved: 0, removed: 0 });
	expect(changes({ ...all, search: '03' })).toEqual({ joined: 1, moved: 0, removed: 0 });
});

test('a Machine that another person removed counts when the filter shows it', () => {
	const [first, , third] = list;
	const removed = (latest: Machine[], filter: Filter) => changesOf(list, latest, filter);
	expect(removed([], all)).toEqual({ joined: 0, moved: 0, removed: 4 });
	expect(removed([first!, third!], all)).toEqual({ joined: 0, moved: 0, removed: 2 });
	expect(removed([], { ...all, state: 'to-check' })).toEqual({ joined: 0, moved: 0, removed: 2 });
	expect(removed([], { ...all, search: 'app' })).toEqual({ joined: 0, moved: 0, removed: 1 });
	expect(removed([first!], { ...all, search: '-01' })).toEqual({ joined: 0, moved: 0, removed: 1 });
	// A new one takes no place of a removed one.
	const latest = [...list.slice(1), machine('web-03')];
	expect(removed(latest, all)).toEqual({ joined: 1, moved: 0, removed: 1 });
});

test('a Machine in To check counts when it starts or stops to fit the filter', () => {
	const conflict_since = '2026-03-10T09:12:00.123456Z';
	const reports = { ...machine('web-03'), conflict_since };
	const isSilent = { ...reports, is_reporting: false };
	const moved = (before: Machine, after: Machine, filter: Filter) =>
		changesOf([before], [after], filter).moved;
	for (const state of ['reporting', 'not-reporting'] as const) {
		expect(moved(reports, isSilent, { ...all, state }), state).toBe(1);
		expect(moved(isSilent, reports, { ...all, state }), state).toBe(1);
	}
	// The row is in the same place of these lists.
	expect(moved(reports, isSilent, all)).toBe(0);
	expect(moved(reports, isSilent, { ...all, state: 'to-check' })).toBe(0);
	expect(moved(reports, isSilent, { state: 'not-reporting', search: 'db' })).toBe(0);
	// A record that continues can get another name.
	const renamed = { ...reports, name: 'db-03' };
	expect(moved(reports, renamed, { ...all, search: 'db' })).toBe(1);
});

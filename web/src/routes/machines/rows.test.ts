// Tests of the groups, the filter, its address and the changes of the list of Machines.
import { expect, test } from 'vitest';
import type { Machine } from '#lib/api/client.js';
import {
	type Filter,
	STATES,
	changesOf,
	fits,
	groupsOf,
	queryOf,
	readFilter,
	unknownOf
} from './rows';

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
		not_assessed: [],
		system: 'ubuntu',
		release: '24.04',
		restart: null
	}
});
type Assessment = Machine['assessment'];
const assessed = (one: Machine, change: Partial<Assessment>): Machine => ({
	...one,
	assessment: { ...one.assessment, ...change }
});
const kernel: Assessment['restart'] = {
	needs: 'reboot',
	services: [],
	others: [],
	is_old_kernel: true
};
const statesOf = (one: Machine) => STATES.filter((state) => fits(one, { ...all, state }));
const list = [machine('web-01'), machine('DB-01', false), machine('web-02', false), machine('app')];
const names = (filter: Filter) =>
	groupsOf(list, filter).map(({ group, rows }) => [group, ...rows.map(({ name }) => name)]);

test('a Machine is only in the first group that fits, and an empty group is hidden', () => {
	const toCheck = ['toCheck', 'DB-01', 'web-02'];
	const upToDate = ['upToDate', 'web-01', 'app'];
	expect(names(all)).toEqual([toCheck, upToDate]);
	expect(names({ ...all, state: 'to-check' })).toEqual([toCheck]);
	expect(names({ ...all, state: 'not-reporting' })).toEqual([toCheck]);
	expect(names({ ...all, state: 'reporting' })).toEqual([upToDate]);
	expect(names({ ...all, search: 'app' })).toEqual([['upToDate', 'app']]);
	expect(names({ ...all, search: 'nothing' })).toEqual([]);
});

test('each condition gives a group in this order, and the filter also finds the later ones', () => {
	const everything = { restart: kernel, update_count: 2 };
	const machines = [
		assessed(machine('unknown'), { update_count: null }),
		machine('good'),
		assessed(machine('updates'), { update_count: 1 }),
		assessed(machine('restart'), everything),
		assessed(machine('silent', false), { ...everything, is_release_ended: true })
	];
	const groups = groupsOf(machines, all).map(({ group, rows }) => [group, rows[0]?.name]);
	expect(groups).toEqual([
		['toCheck', 'silent'],
		['restartNeeded', 'restart'],
		['updatesAvailable', 'updates'],
		['upToDate', 'good'],
		['notAssessed', 'unknown']
	]);
	const conditions = ['restart-needed', 'updates-available'];
	expect(machines.map((one) => statesOf(one).slice(1))).toEqual([
		['reporting', 'not-assessed'],
		['reporting', 'up-to-date'],
		['reporting', 'updates-available'],
		['reporting', ...conditions],
		['to-check', 'not-reporting', ...conditions, 'end-of-life']
	]);
	// A new kernel moves the Machine, and another process with an old version does not.
	const [, good, , restart] = machines;
	expect(changesOf([good!], [assessed(good!, { restart: kernel })], all).moved).toBe(1);
	const other = assessed(restart!, { restart: { ...kernel, services: ['nginx'] } });
	expect(changesOf([restart!], [other], all).moved).toBe(0);
});

test('a Machine about which something is unknown is in Not assessed, and never looks good', () => {
	const known = machine('web-05');
	for (const [change, reason] of [
		[{ state: 'waiting', update_count: null }, 'waiting'],
		[{ state: 'no_data' }, 'no_data'],
		[{ state: 'no_packages', update_count: null }, 'no_packages'],
		[{ update_count: null }, 'no_updates']
	] as const) {
		const unknown = assessed(known, change);
		expect(unknownOf(unknown)).toBe(reason);
		expect(statesOf(unknown)).toEqual(['all', 'reporting', 'not-assessed']);
		expect(groupsOf([unknown, known], all)).toEqual([
			{ group: 'upToDate', rows: [known] },
			{ group: 'notAssessed', rows: [unknown] }
		]);
		expect(changesOf([known], [unknown], all).moved).toBe(1);
		const silent = { ...unknown, is_reporting: false };
		expect(groupsOf([silent], all)).toEqual([{ group: 'toCheck', rows: [silent] }]);
		expect(fits(silent, { ...all, state: 'not-assessed' })).toBe(true);
	}
	expect(unknownOf(known)).toBeUndefined();
	// Its updates are known without vulnerability data too.
	const offered = assessed(known, { state: 'no_data', update_count: 3 });
	expect(groupsOf([offered], all)[0]?.group).toBe('updatesAvailable');
	expect(statesOf(offered)).toEqual(['all', 'reporting', 'updates-available', 'not-assessed']);
});

test('a revoked Machine is in To check and in Not reporting', () => {
	const revoked = { ...machine('web-03', false), revoked_at: '2026-03-10T09:12:00.123456Z' };
	expect(statesOf(revoked)).toEqual(['all', 'to-check', 'not-reporting', 'up-to-date']);
	expect(groupsOf([revoked], all)).toEqual([{ group: 'toCheck', rows: [revoked] }]);
});

test('a Machine in conflict is in To check, also while it still counts as reporting', () => {
	for (const is_reporting of [true, false]) {
		const conflict_since = '2026-03-10T09:12:00.123456Z';
		const one = { ...machine('web-03', is_reporting), conflict_since };
		// There is no state of its own for a conflict.
		expect(statesOf(one)).toEqual([
			'all',
			'to-check',
			is_reporting ? 'reporting' : 'not-reporting',
			'up-to-date'
		]);
		expect(groupsOf([one], all)).toEqual([{ group: 'toCheck', rows: [one] }]);
		const moved = is_reporting ? 1 : 0;
		const before = [machine('web-03', is_reporting)];
		expect(changesOf(before, [one], all)).toEqual({ joined: 0, moved, removed: 0 });
	}
});

test('a Machine with an open question is in To check, and the old one is not', () => {
	const old = machine('web-09');
	const one = { ...machine('web-10'), possible_replacement_of: old.id };
	expect(statesOf(one)).toEqual(['all', 'to-check', 'reporting', 'up-to-date']);
	expect(groupsOf([old, one], all)).toEqual([
		{ group: 'toCheck', rows: [one] },
		{ group: 'upToDate', rows: [old] }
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
	expect(found('!')).toHaveLength(0);
});

test('a search finds a system by its words', () => {
	const rocky = assessed(machine('web-01'), { system: 'rocky', release: '9' });
	const unknown = assessed(machine('web-02'), { system: null, release: null });
	const found = (search: string) =>
		[rocky, unknown, machine('app')].filter((one) => fits(one, { ...all, search }));
	expect(found('rocky linux 9')).toEqual([rocky]);
	expect(found(' UBUNTU').map(({ name }) => name)).toEqual(['app']);
	expect(found('24.04').map(({ name }) => name)).toEqual(['app']);
	expect(found('null')).toEqual([]);
	expect(found('web')).toHaveLength(2);
});

test('the filter goes through its address, and an unknown state means All', () => {
	const read = (query: string) => readFilter(new URLSearchParams(query));
	expect(queryOf(all)).toBe('');
	for (const state of STATES.slice(1)) {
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

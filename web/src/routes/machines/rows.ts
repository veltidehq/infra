// Which Machines the list shows, in which group, and what changed since the person opened or updated it.
import type { Machine } from '#lib/api/client.js';
import { needsCheck } from '#lib/needs-check.js';

export const STATES = ['all', 'to-check', 'reporting', 'not-reporting', 'not-assessed'] as const;
export type State = (typeof STATES)[number];

export interface Filter {
	state: State;
	/** As the person typed it, also with spaces around it. */
	search: string;
}

export const GROUPS = ['toCheck', 'reporting', 'notAssessed'] as const;
export type Group = (typeof GROUPS)[number];

/** No package has an answer. A Machine whose first match still runs is not one of them. */
const isNotAssessed = ({ assessment: { state } }: Machine): boolean =>
	state === 'no_data' || state === 'no_packages';

function groupOf(machine: Machine): Group {
	if (needsCheck(machine)) return 'toCheck';
	return isNotAssessed(machine) ? 'notAssessed' : 'reporting';
}

function isInState(machine: Machine, state: State): boolean {
	switch (state) {
		case 'all':
			return true;
		case 'to-check':
			return needsCheck(machine);
		case 'reporting':
			return machine.is_reporting;
		case 'not-reporting':
			return !machine.is_reporting;
		case 'not-assessed':
			return isNotAssessed(machine);
	}
}

export function fits(machine: Machine, { state, search }: Filter): boolean {
	const isFound = machine.name.toLowerCase().includes(search.trim().toLowerCase());
	return isFound && isInState(machine, state);
}

/** The groups that have a Machine. In each one, the first that joined is first, as in `machines`. */
export function groupsOf(machines: Machine[], filter: Filter): { group: Group; rows: Machine[] }[] {
	const found = machines.filter((machine) => fits(machine, filter));
	const groups = GROUPS.map((group) => ({
		group,
		rows: found.filter((machine) => groupOf(machine) === group)
	}));
	return groups.filter(({ rows }) => rows.length);
}

/** What the person would see after an update: the new Machines, those that change their group or start or stop to fit the filter, and those that are gone. */
export function changesOf(shown: Machine[], latest: Machine[], filter: Filter) {
	const before = new Map(shown.map((machine) => [machine.id, machine]));
	const changes = { joined: 0, moved: 0, removed: 0 };
	for (const machine of latest) {
		const old = before.get(machine.id);
		const isShown = fits(machine, filter);
		if (!old) {
			changes.joined += isShown ? 1 : 0;
			continue;
		}
		const wasShown = fits(old, filter);
		const isInNewGroup = groupOf(old) !== groupOf(machine);
		if (wasShown !== isShown || (wasShown && isInNewGroup)) changes.moved += 1;
	}
	const ids = new Set(latest.map(({ id }) => id));
	changes.removed = shown.filter((old) => !ids.has(old.id) && fits(old, filter)).length;
	return changes;
}

/** The filter of an address. An unknown state is no state. */
export function readFilter(query: Pick<URLSearchParams, 'get'>): Filter {
	const state = STATES.find((state) => state === query.get('state')) ?? 'all';
	return { state, search: query.get('q')?.trim() ?? '' };
}

/** The part of an address after `?`, which is empty without a filter. */
export function queryOf({ state, search }: Filter): string {
	const query = new URLSearchParams();
	if (state !== 'all') query.set('state', state);
	if (search.trim()) query.set('q', search.trim());
	return `${query}`;
}

// Which Machines the list shows, in which group, and what changed since the person opened or updated it.
import type { Machine } from '#lib/api/client.js';
import { systemInWords } from '#lib/finding-words.js';
import { needsCheck } from '#lib/needs-check.js';

export const STATES = [
	'all',
	'to-check',
	'reporting',
	'not-reporting',
	'restart-needed',
	'updates-available',
	'up-to-date',
	'not-assessed',
	'end-of-life'
] as const;
export type State = (typeof STATES)[number];

export interface Filter {
	state: State;
	/** As the person typed it, also with spaces around it. */
	search: string;
}

export const GROUPS = [
	'toCheck',
	'restartNeeded',
	'updatesAvailable',
	'upToDate',
	'notAssessed'
] as const;
export type Group = (typeof GROUPS)[number];

/** The first of these that is true gives the group of a Machine. Each one alone is a state of the filter. */
const needsRestart = ({ assessment }: Machine) => assessment.restart !== null;
const hasUpdates = ({ assessment }: Machine) => (assessment.update_count ?? 0) > 0;
/** Why nobody can say that a Machine is up to date. Unknown is never good. */
export function unknownOf({ assessment }: Machine): Unknown | undefined {
	if (assessment.state !== 'assessed') return assessment.state;
	return assessment.update_count === null ? 'no_updates' : undefined;
}
export type Unknown = Exclude<Machine['assessment']['state'], 'assessed'> | 'no_updates';
const isUpToDate = (machine: Machine) => !unknownOf(machine) && !hasUpdates(machine);

export function groupOf(machine: Machine): Group {
	if (needsCheck(machine)) return 'toCheck';
	if (needsRestart(machine)) return 'restartNeeded';
	if (hasUpdates(machine)) return 'updatesAvailable';
	return isUpToDate(machine) ? 'upToDate' : 'notAssessed';
}

/** Also true for a Machine that is in an earlier group. */
const conditions: Record<State, (machine: Machine) => boolean> = {
	all: () => true,
	'to-check': needsCheck,
	reporting: ({ is_reporting }) => is_reporting,
	'not-reporting': ({ is_reporting }) => !is_reporting,
	'restart-needed': needsRestart,
	'updates-available': hasUpdates,
	'up-to-date': isUpToDate,
	'not-assessed': (machine) => unknownOf(machine) !== undefined,
	'end-of-life': ({ assessment }) => assessment.is_release_ended
};

/** The texts in which a search looks. */
function textsOf({ name, assessment: { system, release } }: Machine): string[] {
	return system !== null && release !== null ? [name, systemInWords(system, release)] : [name];
}

export function fits(machine: Machine, { state, search }: Filter): boolean {
	const wanted = search.trim().toLowerCase();
	const isFound = textsOf(machine).some((text) => text.toLowerCase().includes(wanted));
	return isFound && conditions[state](machine);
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

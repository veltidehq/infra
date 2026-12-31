// The filter of the page Findings: its address, and the question to the Server for it.
import type { Finding, FindingGroup, FindingQuestion } from '#lib/api/client.js';

export const LIST_STATES = [
	'main-list',
	'needs-attention',
	'restart-needed',
	'accepted',
	'fixed',
	'confirmed',
	'closed'
] as const;
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'negligible', 'unknown'] as const;
export const EXPLOITED = ['all', 'yes', 'no'] as const;
const GROUPS = ['exploited', ...SEVERITIES] as const;
/** The Server refuses a longer search. */
export const LONGEST_SEARCH = 100;
/** The value of a filter that is off. */
export const ALL = 'all';

export interface Filter {
	by: 'cve' | 'machine';
	state: (typeof LIST_STATES)[number];
	severity: Finding['severity'] | typeof ALL;
	exploited: (typeof EXPLOITED)[number];
	/** The ID of a system and its release, for example `ubuntu-24.04`. */
	system: string;
	/** As the person typed it, also with spaces around it. */
	search: string;
	/** Only this group of the list by CVE. */
	group: FindingGroup | undefined;
	page: number;
}

/** As the Server names them. */
const STATES = {
	'main-list': 'main_list',
	'needs-attention': 'needs_attention',
	'restart-needed': 'restart_needed',
	accepted: 'accepted',
	fixed: 'fixed',
	confirmed: 'confirmed',
	closed: 'closed'
} as const satisfies Record<Filter['state'], FindingQuestion['state']>;

export const NO_FILTER: Omit<Filter, 'by'> = {
	state: 'main-list',
	severity: ALL,
	exploited: ALL,
	system: ALL,
	search: '',
	group: undefined,
	page: 1
};

/** The systems that Infra supports, as the Server names them. It refuses each other one. */
const SYSTEM = /^(ubuntu|debian|rhel|rocky|almalinux|ol|amzn)-\d+(\.\d+)*$/;
const PAGE = /^[1-9]\d{0,8}$/;

const wordOf = <T extends string>(words: readonly T[], word: string | null) =>
	words.find((one) => one === word);

const searchOf = (text: string) =>
	[...text.replaceAll('\0', '').trim()].slice(0, LONGEST_SEARCH).join('').trim();

/** The filter of an address. A wrong value is no filter. */
export function readFilter(query: Pick<URLSearchParams, 'get'>): Filter {
	const by = query.get('by') === 'machine' ? 'machine' : 'cve';
	const [system, page] = [query.get('system') ?? '', query.get('page') ?? ''];
	return {
		by,
		state: wordOf(LIST_STATES, query.get('state')) ?? NO_FILTER.state,
		severity: wordOf(SEVERITIES, query.get('severity')) ?? ALL,
		exploited: wordOf(EXPLOITED, query.get('exploited')) ?? ALL,
		system: SYSTEM.test(system) ? system : ALL,
		search: searchOf(query.get('q') ?? ''),
		group: by === 'cve' ? wordOf(GROUPS, query.get('group')) : undefined,
		page: PAGE.test(page) ? Number(page) : 1
	};
}

/** The part of an address after `?`. A value that changes nothing is not there. */
export function queryOf(filter: Filter): string {
	const query = new URLSearchParams();
	if (filter.by === 'machine') query.set('by', 'machine');
	if (filter.state !== NO_FILTER.state) query.set('state', filter.state);
	if (filter.severity !== ALL) query.set('severity', filter.severity);
	if (filter.exploited !== ALL) query.set('exploited', filter.exploited);
	if (filter.system !== ALL) query.set('system', filter.system);
	const search = searchOf(filter.search);
	if (search) query.set('q', search);
	if (filter.group) query.set('group', filter.group);
	if (filter.page > 1) query.set('page', `${filter.page}`);
	return `${query}`;
}

/** The parameters for the Server, which has other words for some of them. */
export function questionOf(filter: Filter): FindingQuestion {
	const search = searchOf(filter.search);
	return {
		...(filter.state !== NO_FILTER.state && { state: STATES[filter.state] }),
		...(filter.severity !== ALL && { severity: filter.severity }),
		...(filter.exploited !== ALL && { is_exploited: filter.exploited === 'yes' }),
		...(filter.system !== ALL && { system: filter.system }),
		...(search && { search }),
		...(filter.group && { group: filter.group }),
		...(filter.page > 1 && { page: filter.page })
	};
}

/** Whether the list has all Findings, on each page and in both orders. */
export const isWhole = (filter: Filter): boolean => !queryOf({ ...filter, by: 'cve', page: 1 });

/** The state of each Finding of the list, when all of them ended. */
export function endedOf({ state }: Filter): 'fixed' | 'confirmed' | 'closed' | undefined {
	return state === 'fixed' || state === 'confirmed' || state === 'closed' ? state : undefined;
}

/** The Findings with an accepted risk that this filter leaves out. The Server counts them with the same other values. */
export const acceptedOf = (filter: Filter): Filter => ({ ...filter, state: 'accepted', page: 1 });

/** A person who changes a filter starts again: the first page, and all groups. */
export const changed = (filter: Filter, change: Partial<Filter>): Filter => ({
	...filter,
	group: undefined,
	page: 1,
	...change
});

/** Oracle Linux and Amazon Linux publish a vulnerability only with its fix. `systems` are all that Infra has. */
export function hasOnlyFixed(filter: Filter, systems: { id: string }[]): boolean {
	const ids = filter.system === ALL ? systems.map(({ id }) => id) : [filter.system];
	return ids.length > 0 && ids.every((id) => /^(ol|amzn)-/.test(id));
}

// The lists that the numbers of Home open, and the addresses of Home itself.
import type { Path } from '$app/types';
import type { Finding } from '#lib/api/client.js';
import {
	type Filter as FindingFilter,
	NO_FILTER,
	queryOf as queryOfFindings
} from '../findings/filter';
import { type State, queryOf as queryOfMachines } from '../machines/rows';

export interface Link {
	path: Path;
	/** The part of the address after `?`. */
	query: string;
}

const findings = (change: Partial<FindingFilter> = {}): Link => ({
	path: 'findings',
	query: queryOfFindings({ by: 'cve', ...NO_FILTER, ...change })
});

/** The filter of the rows in "Needs attention", also for the pages of a collapsed row. */
export const NEEDS_ATTENTION: FindingFilter = {
	by: 'cve',
	...NO_FILTER,
	state: 'needs-attention'
};

export const lists = {
	mainList: findings(),
	needsAttention: findings(NEEDS_ATTENTION),
	exploited: findings({ exploited: 'yes' }),
	accepted: findings({ state: 'accepted' }),
	withSeverity: (severity: Finding['severity']) => findings({ severity }),
	machines: (state: State): Link => ({
		path: 'machines',
		query: queryOfMachines({ state, search: '' })
	})
};

/** What the detail of Home shows. */
export interface Choice {
	kind: 'cve' | 'machine';
	id: string;
}

/** The address names it, so that Back and a copied address work. */
export function readChoice(query: Pick<URLSearchParams, 'get'>): Choice | undefined {
	for (const kind of ['cve', 'machine'] as const) {
		const id = query.get(kind);
		if (id) return { kind, id };
	}
	return undefined;
}

export const linkTo = ({ kind, id }: Choice): Link => ({
	path: '',
	query: `${new URLSearchParams({ [kind]: id })}`
});

const IDS: Record<Choice['kind'], RegExp> = {
	cve: /^[a-z0-9][a-z0-9:._-]{0,99}$/i,
	machine: /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i
};
/** NOTE: an ID from an address goes into the addresses of the tabs, so one with other signs opens nothing. */
export const isPossible = ({ kind, id }: Choice): boolean => IDS[kind].test(id);

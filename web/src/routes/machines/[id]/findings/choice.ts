// Which Findings of a Machine the tab shows: the ones that it has now, or the ones that ended.
import type { EndedOnMachine } from '#lib/api/client.js';

export type Choice = 'now' | EndedOnMachine;

/** In the address of the tab. NOTE: not `state`, which is the filter of the list of the Machines there. */
export const CHOICE = 'findings';

export function readChoice(query: Pick<URLSearchParams, 'get'>): Choice {
	const choice = query.get(CHOICE);
	return choice === 'fixed' || choice === 'confirmed' ? choice : 'now';
}

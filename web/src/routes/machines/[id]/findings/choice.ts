// Which Findings of a Machine the tab shows: the ones that it has now, or the ones that ended.
import type { EndedOnMachine } from '#lib/api/client.js';

export type Choice = 'now' | EndedOnMachine;

/** In the address of the tab. NOTE: not `state`, which is the filter of the list of the Machines there. */
export const CHOICE = 'findings';

const isEnded = (word: string | null | undefined): word is EndedOnMachine =>
	word === 'fixed' || word === 'confirmed' || word === 'closed';

/** The part of the address after `?` that opens the list with a Finding in this state. */
export const queryOfState = (state: string | undefined): string =>
	isEnded(state) ? `${CHOICE}=${state}` : '';

export function readChoice(query: Pick<URLSearchParams, 'get'>): Choice {
	const choice = query.get(CHOICE);
	return isEnded(choice) ? choice : 'now';
}

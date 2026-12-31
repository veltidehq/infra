// Which Findings of a Machine the tab shows: the ones that it has now, the accepted ones, or the ones that ended.
import type { AffectedMachine, ListOnMachine } from '#lib/api/client.js';

export type Choice = 'now' | ListOnMachine;

/** In the address of the tab. NOTE: not `state`, which is the filter of the list of the Machines there. */
export const CHOICE = 'findings';

const isOther = (word: string | null | undefined): word is ListOnMachine =>
	word === 'accepted' || word === 'fixed' || word === 'confirmed' || word === 'closed';

/** The part of the address after `?` that opens the list with a Finding in this state, or with an accepted one. */
export const queryOfState = (state: string | undefined): string =>
	isOther(state) ? `${CHOICE}=${state}` : '';

/** The same for a Machine of one CVE. */
export const queryOfAffected = ({
	state,
	accepted_risk
}: Pick<AffectedMachine, 'state' | 'accepted_risk'>): string =>
	queryOfState(accepted_risk ? 'accepted' : state);

export function readChoice(query: Pick<URLSearchParams, 'get'>): Choice {
	const choice = query.get(CHOICE);
	return isOther(choice) ? choice : 'now';
}

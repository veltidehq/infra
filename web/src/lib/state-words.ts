// The words for the state of a Finding: its chip, what a fixed one still waits for, and how a Machine got it back.
import type { AffectedMachine, Finding, VulnerabilityDetail } from './api/client.js';
import { countInWords } from './report-words.js';
import { restartWords } from './restart-words.js';
import type { IconName } from './shell/Icon.svelte';
import { shortDayInWords } from './text.js';

export type State = Finding['state'];
type Confirmation = NonNullable<Finding['confirmation']>;
type Known = Pick<
	Finding | AffectedMachine,
	'state' | 'since' | 'came_back' | 'confirmation' | 'closed_by'
>;

export const stateWords: Record<State, string> = {
	open: 'Open',
	restart_needed: restartWords.state,
	fixed: 'Fixed',
	confirmed: 'Confirmed',
	closed: 'Closed'
};
export const stateIcons: Record<State, IconName> = {
	open: 'open',
	restart_needed: 'restart',
	fixed: 'tick',
	confirmed: 'shield',
	closed: 'minus'
};

/** The states after the end of a Finding. */
export const hasEnded = (state: State): boolean => !['open', 'restart_needed'].includes(state);

export const cameBack = 'It came back';
const noLongerApplies = 'No longer applies: the Vulnerability Data changed';

/** "Open since 23 Dec", "Fixed on 24 Dec" */
export function chipInWords({ state, since, came_back, closed_by }: Known): string {
	const day = shortDayInWords(since);
	switch (state) {
		case 'open':
			return came_back ? `${cameBack} on ${day}` : `Open since ${day}`;
		case 'restart_needed':
			return stateWords.restart_needed;
		case 'fixed':
			return `Fixed on ${day}`;
		case 'confirmed':
			return `Confirmed on ${day}`;
		case 'closed':
			return closed_by === 'new_data' ? `Closed on ${day}` : 'Closed: Machine removed';
	}
}

/** Why no report confirms the fix now. The name is text of a Machine. */
const stops: Record<NonNullable<Confirmation['stopped_by']>, (machine: string) => string> = {
	not_reporting: (machine) => `Not confirmed: ${machine} stopped reporting`,
	agent_revoked: () => 'Not confirmed: its Agent was revoked',
	identity_conflict: () => 'Not confirmed: two Agents use its identity',
	not_assessed: () => 'Not confirmed: Infra does not assess the installed package'
};

/** What the chip does not say: the wait of a fixed Finding, why new data closed one, and that one which needs a restart came back. */
export function noteInWords(
	{ state, since, came_back, confirmation, closed_by }: Known,
	machine: string
): string | undefined {
	if (state === 'restart_needed' && came_back) return `${cameBack} on ${shortDayInWords(since)}`;
	if (closed_by === 'new_data') return noLongerApplies;
	if (!confirmation) return undefined;
	const { waits_since, stopped_by } = confirmation;
	if (stopped_by) return stops[stopped_by](machine);
	// The times have one form, so the order of the texts is the one of the times.
	return waits_since > since
		? `The 24 hours began again on ${shortDayInWords(waits_since)}`
		: 'Confirmed after 24 hours if it stays so';
}

/** "Open on 1, Fixed on 19" */
export function statesInWords(states: VulnerabilityDetail['states']): string {
	const all = Object.keys(stateWords) as State[];
	const found = all.filter((state) => states[state]);
	return found.map((state) => `${stateWords[state]} on ${countInWords(states[state])}`).join(', ');
}

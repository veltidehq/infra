// What Home knows, and its one sentence about it. Unknown is never good.
import type { Machine, VulnerabilityData } from '#lib/api/client.js';
import type { FindingSummary } from '#lib/api/finding-summary.js';
import { homeWords as words } from '#lib/home-words.js';
import { hasNumbers } from '../findings/findings-list.svelte.js';
import { type State, fits } from '../machines/rows';
import { type Link, lists } from './links';

/** The last useful answers. `undefined` for one that did not come. */
export interface Answers {
	findings: FindingSummary | undefined;
	machines: Machine[] | undefined;
	/** `null` when Infra has no data. */
	data: VulnerabilityData['active'] | undefined;
}

export interface Facts {
	/** Infra has no data or no Machine. */
	isNew: boolean;
	/** The vulnerabilities that need attention. `undefined` while no answer about any Machine is there. */
	attention: number | undefined;
	toCheck: number | undefined;
	all: number;
	assessed: number;
	isAllClear: boolean;
}

/** A text, or a link whose name has the number. */
export type Part = string | { words: string; link: Link };

/** With the condition of the page Machines, so that the number is the one of its list. */
export const withState = (machines: Machine[], state: State): Machine[] =>
	machines.filter((machine) => fits(machine, { state, search: '' }));

export function factsOf({ findings, machines, data }: Answers): Facts {
	const all = machines?.length ?? 0;
	const assessed = machines?.filter(({ assessment }) => assessment.state === 'assessed').length;
	const isNew = data === null || machines?.length === 0;
	const isKnown = findings !== undefined && !isNew && hasNumbers(findings);
	const attention = isKnown ? findings.counts.need_attention : undefined;
	const toCheck = machines && withState(machines, 'to-check').length;
	return {
		isNew,
		attention,
		toCheck,
		all,
		assessed: assessed ?? 0,
		// Without the age of the data, nobody knows what is missing.
		isAllClear: Boolean(data) && attention === 0 && toCheck === 0 && Boolean(assessed)
	};
}

const counted = ([name, rest]: [string, string], link: Link): Part[] => [
	{ words: name, link },
	rest
];

export function summaryOf(facts: Facts): Part[] {
	const { isNew, attention, toCheck, all, assessed, isAllClear } = facts;
	if (isAllClear)
		return [
			`${words.allClear.sentence} ${words.allClear.covers} `,
			{ words: words.allClear.machines(assessed, all), link: lists.machines('all') },
			'.'
		];
	const sentences: Part[][] = [];
	if (attention) sentences.push(counted(words.needAttention(attention), lists.needsAttention));
	else if (attention === 0) sentences.push([words.noneNeedsAttention]);
	else if (!isNew && all && !assessed)
		sentences.push(counted(words.notAssessed(all), lists.machines('not-assessed')));
	if (toCheck) sentences.push(counted(words.needCheck(toCheck), lists.machines('to-check')));
	else if (toCheck === 0 && attention !== undefined) sentences.push([words.noneNeedsCheck]);
	if (!sentences.length) return [isNew ? words.start : words.summary];
	return sentences.flatMap((parts, place) => (place ? [' ', ...parts] : parts));
}

// The answers of the form "Accept the risk", and the first one that is missing or wrong.
import { riskWords } from '#lib/risk-words.js';

export interface Answers {
	/** `undefined` until the person chooses, because Infra chooses nothing. */
	where: 'all' | 'some' | undefined;
	/** The IDs of the Machines with a tick. */
	chosen: string[];
	/** A day in UTC as the field has it, for example `2027-01-31`. */
	until: string;
	reason: string;
}
/** The answers in the order of the form. */
export type Field = 'where' | 'machines' | 'until' | 'reason';
export interface Problem {
	field: Field;
	words: string;
}

const LONGEST_REASON = 1000;
const DAY_MS = 86_400_000;
const toDay = (time: number) => new Date(time).toISOString().slice(0, 10);

/** Tomorrow in UTC. */
export const firstDay = (now: number): string => toDay(now + DAY_MS);

/** The first answer that stops the button. `undefined` when the form is complete. The last day comes from the Server. */
export function firstProblem(answers: Answers, now: number, last: string): Problem | undefined {
	const words = riskWords.form.problems;
	const { where, chosen, until, reason } = answers;
	const first = firstDay(now);
	// Signs count as the Server counts them, and not code units.
	const length = [...reason.trim()].length;
	if (!where) return { field: 'where', words: words.where };
	if (where === 'some' && !chosen.length) return { field: 'machines', words: words.machines };
	if (!until) return { field: 'until', words: words.noDay };
	// The days have one form, so the order of the texts is the one of the days.
	if (until < first || until > last) return { field: 'until', words: words.wrongDay(last) };
	if (!length) return { field: 'reason', words: words.noReason };
	if (length > LONGEST_REASON) return { field: 'reason', words: words.longReason(length) };
	return undefined;
}

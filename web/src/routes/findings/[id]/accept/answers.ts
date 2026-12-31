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

/** From tomorrow to the same day of the next year, in UTC. After 29 February, this is 28 February. */
export function daysFrom(now: number): { first: string; last: string } {
	const [year = '', ...rest] = toDay(now).split('-');
	const sameDay = rest.join('-');
	return {
		first: toDay(now + DAY_MS),
		last: `${Number(year) + 1}-${sameDay === '02-29' ? '02-28' : sameDay}`
	};
}

/** The first answer that stops the button. `undefined` when the form is complete. */
export function firstProblem(answers: Answers, now: number): Problem | undefined {
	const words = riskWords.form.problems;
	const { where, chosen, until, reason } = answers;
	const { first, last } = daysFrom(now);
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

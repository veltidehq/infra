// The end date of a proof to join, between the field of the form and the instant that the Server gets.
import { text } from '#lib/text.js';

const DAY_MS = 86_400_000;
const LONGEST_MS = 365 * DAY_MS;

/** `2026-03-17T09:12`, as the field has it: the time of the browser, without seconds. */
function toField(time: number): string {
	const date = new Date(time);
	const digits = (number: number, length = 2) => String(number).padStart(length, '0');
	const day = [digits(date.getFullYear(), 4), digits(date.getMonth() + 1), digits(date.getDate())];
	return `${day.join('-')}T${digits(date.getHours())}:${digits(date.getMinutes())}`;
}

export const inSevenDays = () => toField(Date.now() + 7 * DAY_MS);

/** The instant for the Server, or the sentence that says why there is none. */
export function readEnd(field: string): { expires_at: string } | { problem: string } {
	const { empty, notPermitted, skipped } = text.joining.form;
	if (field === '') return { problem: empty };
	const end = new Date(field).getTime();
	const now = Date.now();
	// Written so that a date that the browser cannot read is not permitted either.
	if (!(end > now && end <= now + LONGEST_MS)) return { problem: notPermitted };
	// `Date` moves a time that the clock change skips, and says nothing.
	if (toField(end) !== field.slice(0, 16)) return { problem: skipped };
	return { expires_at: new Date(end).toISOString() };
}

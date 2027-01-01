// The number of months that a person entered as the longest time for an accepted risk.
const MOST_MONTHS = 24;

/** A whole number from 1 to 24, as the Server takes it. `undefined` for each other text. */
export function readMonths(text: string): number | undefined {
	const trimmed = text.trim();
	const months = Number(trimmed);
	return /^\d{1,2}$/.test(trimmed) && months >= 1 && months <= MOST_MONTHS ? months : undefined;
}

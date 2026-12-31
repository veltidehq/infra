// The start of a long description.
const LONGEST_START = 600;
/** Fewer signs than this need no button. */
const SHORTEST_REST = 100;

/** The first words of a long text. `undefined` when the page can show all of it. */
export function startOf(text: string): string | undefined {
	// By whole signs, because a cut in the middle of one shows a wrong sign.
	const signs = [...text];
	if (signs.length <= LONGEST_START + SHORTEST_REST) return undefined;
	const start = signs.slice(0, LONGEST_START).join('');
	const end = start.search(/\s+\S*$/);
	return `${end > 0 ? start.slice(0, end) : start}…`;
}

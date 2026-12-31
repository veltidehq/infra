// The order of the table of Machines, and the versions in one cell. The order is only for reading, and decides nothing.
import type { AffectedMachine } from '#lib/api/client.js';

export const COLUMNS = ['name', 'state', 'installed', 'offered', 'fix'] as const;
export type Column = (typeof COLUMNS)[number];
export interface Order {
	column: Column;
	isDescending: boolean;
}

const FIXES: Record<AffectedMachine['fix'], number> = {
	installed: 0,
	available: 1,
	held: 2,
	not_in_sources: 3,
	not_released: 4,
	refused: 5
};
const { compare } = new Intl.Collator('en', { numeric: true });

/** Each installed version one time, with the names of its packages. */
export function versionsOf(
	installed: AffectedMachine['installed']
): { version: string; packages: string[] }[] {
	const versions = new Map<string, Set<string>>();
	for (const { name, version } of installed)
		versions.set(version, (versions.get(version) ?? new Set()).add(name));
	return [...versions]
		.map(([version, names]) => ({ version, packages: [...names].sort(compare) }))
		.sort((one, other) => compare(one.version, other.version));
}

/** What a column compares. `undefined` for a cell without a value. */
const values: Record<Column, (one: AffectedMachine) => string | number | undefined> = {
	name: ({ name }) => name,
	// Only an open one shows its date.
	state: ({ state, open_since }) => (state === 'open' ? Date.parse(open_since) : undefined),
	installed: ({ installed }) => textOf(versionsOf(installed).map(({ version }) => version)),
	offered: ({ offered_versions }) => textOf(offered_versions ?? []),
	fix: ({ fix }) => FIXES[fix]
};
const textOf = (versions: string[]) => (versions.length ? versions.join(' ') : undefined);

const inOrder = (one: string | number, other: string | number) =>
	typeof one === 'number' && typeof other === 'number'
		? one - other
		: compare(String(one), String(other));

/** The names decide a tie, and a row without a value is last in both directions. */
export function sorted(
	machines: AffectedMachine[],
	{ column, isDescending }: Order
): AffectedMachine[] {
	const rows = machines.map((one) => ({ one, value: values[column](one) }));
	rows.sort((one, other) => {
		const byName = compare(one.one.name, other.one.name) || (one.one.id < other.one.id ? -1 : 1);
		if (one.value === undefined || other.value === undefined)
			return Number(one.value === undefined) - Number(other.value === undefined) || byName;
		return inOrder(one.value, other.value) * (isDescending ? -1 : 1) || byName;
	});
	return rows.map(({ one }) => one);
}

/** Another set of Machines, and not only other values of the same ones. */
export function hasOthers(shown: AffectedMachine[], latest: AffectedMachine[]): boolean {
	const ids = new Set(shown.map(({ id }) => id));
	return shown.length !== latest.length || latest.some(({ id }) => !ids.has(id));
}

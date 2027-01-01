// Planted Findings of all Machines, and their rows and pages in the order of the real server, for the browser tests.
import type { components } from '#lib/api/generated/schema.js';
import { type Returned, type Risk, newestReturned, risksOf } from './pretend-acceptance';

type Schemas = components['schemas'];
type Severity = Schemas['Severity'];
type Vulnerability = NonNullable<Schemas['VulnerabilityRow']['vulnerability']>;

export const PAGE_SIZE = 25;
export const MOST_ROWS = 10;
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'negligible', 'unknown'] as const;
export const GROUPS = ['exploited', ...SEVERITIES] as const;
export const FIXES = [
	'installed',
	'available',
	'held',
	'not_in_sources',
	'not_released',
	'refused'
] as const;

export interface AssessedMachine {
	id: string;
	name: string;
	system: string;
	release: string;
	is_removed: boolean;
}

export type State = Schemas['FindingState'];

/** One vulnerability below one source package, with the same answer on these Machines. */
export interface Known {
	id: string;
	severity: Severity;
	score: number | null;
	is_exploited: boolean;
	fix: (typeof FIXES)[number];
	source: string;
	/** The installed packages, for the search. */
	packages: string[];
	/** The names of the Machines. */
	on: string[];
	/** The installed version of each package. */
	version: string;
	/** The versions that close it. `null` when nobody knows the updates. */
	offered: string[] | null;
	since: string;
	/** Without one, the fix says it: open, or a restart is needed. */
	state: State | undefined;
	came_back: boolean;
	/** When the 24 hours began again, and why nothing confirms it now. Only for a fixed one. */
	waits_since: string | undefined;
	stopped_by: NonNullable<Schemas['FindingConfirmation']>['stopped_by'];
	/** Without one, a closed one ended with its Machine. */
	closed_by: Schemas['ClosedBy'];
	/** What must restart, only with the fix `installed`. */
	restart: Schemas['Restart'];
	/** The old versions in use, only with the fix `installed`. */
	old: string[];
	/** The accepted risk by the name of each Machine that has one. */
	accepted: Record<string, Risk>;
	/** Why it is back, by the name of each Machine whose acceptance ended. */
	returned: Record<string, Returned>;
}

export const known = (id: string, change: Partial<Known> = {}): Known => ({
	id,
	severity: 'high',
	score: 7.8,
	is_exploited: false,
	fix: 'available',
	source: 'openssl',
	packages: ['libssl3t64'],
	on: ['web-01'],
	version: '3.0.13-0ubuntu3',
	offered: ['available', 'held'].includes(change.fix ?? 'available') ? ['3.0.13-0ubuntu3.7'] : [],
	since: '2026-12-23T08:14:00.000000Z',
	state: undefined,
	came_back: false,
	waits_since: undefined,
	stopped_by: null,
	closed_by: null,
	restart: { needs: 'service_restart', services: ['nginx'], others: [], is_old_kernel: false },
	old: ['3.0.13-0ubuntu3'],
	accepted: {},
	returned: {},
	...change
});

/** So many vulnerabilities with IDs in their order. */
export const many = (count: number, change: Partial<Known> = {}, first = 1): Known[] =>
	Array.from({ length: count }, (_, place) =>
		known(`CVE-2024-${String(place + first).padStart(5, '0')}`, change)
	);

export const assessed = (name: string, system = 'ubuntu', release = '24.04'): AssessedMachine => ({
	id: crypto.randomUUID(),
	name,
	system,
	release,
	is_removed: false
});

export const STATES = ['open', 'restart_needed', 'fixed', 'confirmed', 'closed'] as const;
export const stateOf = ({ state, fix }: Known): State =>
	state ?? (fix === 'installed' ? 'restart_needed' : 'open');
export const isNow = (one: Known) => ['open', 'restart_needed'].includes(stateOf(one));

export const unique = <T>(all: T[]) => [...new Set(all)];
export const highest = (all: Severity[]) =>
	SEVERITIES.find((one) => all.includes(one)) ?? 'unknown';
export const highestScore = (all: (number | null)[]) =>
	all.reduce((one, other) => (one === null || (other !== null && other > one) ? other : one), null);
export const groupOf = (one: { is_exploited: boolean; severity: Severity }) =>
	one.is_exploited ? 'exploited' : one.severity;
export const needsAttention = (one: { is_exploited: boolean; severity: Severity }) =>
	['exploited', 'critical'].includes(groupOf(one));
const noFixes = () => ({
	installed: 0,
	available: 0,
	held: 0,
	not_in_sources: 0,
	not_released: 0,
	refused: 0
});

/** One row for each vulnerability, in the order of the list. */
export function rowsOf(findings: Known[]): Vulnerability[] {
	const rows = unique(findings.map(({ id }) => id)).map((id) => {
		const own = findings.filter((one) => one.id === id);
		const machines = unique(own.flatMap(({ on }) => on));
		const fixes = noFixes();
		for (const name of machines) {
			const words = own.filter((one) => isNow(one) && one.on.includes(name)).map(({ fix }) => fix);
			if (words.length) fixes[FIXES.findLast((fix) => words.includes(fix)) ?? 'available'] += 1;
		}
		const risks = risksOf(own);
		const countOf = (source: string) =>
			own.filter((one) => one.source === source).flatMap(({ on }) => on).length;
		return {
			id,
			severity: highest(own.map(({ severity }) => severity)),
			score: highestScore(own.map(({ score }) => score)),
			is_exploited: own.some(({ is_exploited }) => is_exploited),
			source_packages: unique(own.map(({ source }) => source))
				.sort()
				.sort((one, other) => countOf(other) - countOf(one)),
			machine_count: machines.length,
			fixes,
			accepted_risk: risks[0] ?? null,
			accepted_risk_count: risks.length,
			...newestReturned(own)
		};
	});
	const placeOf = (one: Vulnerability) =>
		GROUPS.indexOf(groupOf(one)) * 10 + SEVERITIES.indexOf(one.severity);
	const textOf = (one: Vulnerability) => `${one.source_packages[0]} ${one.id}`;
	return rows.sort(
		(one, other) =>
			placeOf(one) - placeOf(other) ||
			other.machine_count - one.machine_count ||
			(textOf(one) < textOf(other) ? -1 : 1)
	);
}

/** NOTE: each test has the same Machines for all of them, so the largest number is the one of all together. */
export function collapsed(
	source_package: string,
	all: Vulnerability[]
): Schemas['VulnerabilityRow'] {
	const fixes = noFixes();
	for (const { fixes: own } of all.filter((one) => FIXES.some((fix) => one.fixes[fix])))
		fixes[FIXES.reduce((most, fix) => (own[fix] > own[most] ? fix : most))] += 1;
	const machine_count = Math.max(...all.map((one) => one.machine_count));
	return { source_package, vulnerability: null, many: { count: all.length, machine_count, fixes } };
}

/** Where a page is, and the place of its first row in the list. */
export function pageOf(row_count: number, query: URLSearchParams) {
	const page_count = Math.max(1, Math.ceil(row_count / PAGE_SIZE));
	const page = Math.min(Number(query.get('page') ?? 1), page_count);
	const first = (page - 1) * PAGE_SIZE;
	return { place: { page, page_count, row_count, first_row: row_count ? first + 1 : 0 }, first };
}

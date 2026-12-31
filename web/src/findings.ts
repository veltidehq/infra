// Pretend Findings and updates of a Machine, with the pages and the refusals of the real server, for the browser tests.
import type { Route } from '@playwright/test';
import type { components } from '#lib/api/generated/schema.js';
import type { Answer } from './built-interface';
import { refuse } from './join-proofs';
import { done, refusals } from './server-answers';

type Schemas = components['schemas'];
export type Assessment = Schemas['Assessment'];
type Restart = Schemas['Restart'];
export type Finding = Schemas['Finding'];
export type Group = Schemas['FindingGroup'];
export type PackageFindings = Schemas['PackageFindings'];
export type OfferedUpdate = Schemas['OfferedUpdate'];
type Updates = Schemas['MachineUpdates'];

const PAGE_SIZE = 25;
const MOST_ROWS = 10;

export const assessment = (change: Partial<Assessment> = {}): Assessment => ({
	state: 'assessed',
	is_release_ended: false,
	finding_count: 0,
	update_count: 0,
	not_assessed: [],
	system: 'ubuntu',
	release: '24.04',
	restart: null,
	...change
});

/** What must restart, which is only `nginx` without a change. */
export const restartOf = (change: Partial<Restart> = {}): Restart => ({
	needs: 'service_restart',
	services: ['nginx'],
	others: [],
	is_old_kernel: false,
	...change
});

export const oldKernel = restartOf({ needs: 'reboot', services: [], is_old_kernel: true });

export const waiting = assessment({
	state: 'waiting',
	finding_count: null,
	update_count: null,
	system: null,
	release: null
});

export const finding = (id: string, change: Partial<Finding> = {}): Finding => ({
	id,
	severity: 'high',
	score: 7.8,
	is_exploited: false,
	fix: 'available',
	state: 'open',
	open_since: '2025-12-23T08:14:00.123456Z',
	packages: [{ name: 'openssl', version: '3.0.13-0ubuntu3', architecture: 'amd64' }],
	restart: null,
	old_versions: [],
	...change
});

/** A Finding whose fix is installed, while these services and processes still use the old version. */
export const waitingForRestart = (
	id: string,
	restart: Partial<NonNullable<Finding['restart']>> = {},
	change: Partial<Finding> = {}
): Finding =>
	finding(id, {
		fix: 'installed',
		state: 'restart_needed',
		packages: [{ name: 'openssl', version: '3.0.13-0ubuntu3.7', architecture: 'amd64' }],
		restart: restartOf(restart),
		old_versions: ['3.0.13-0ubuntu3'],
		...change
	});

/** So many Findings with IDs in their order. */
export const findings = (count: number, change: Partial<Finding> = {}): Finding[] =>
	Array.from({ length: count }, (_, place) =>
		finding(`CVE-2024-${String(place + 1).padStart(5, '0')}`, change)
	);

export const update = (name: string, change: Partial<OfferedUpdate> = {}): OfferedUpdate => ({
	name,
	architecture: 'amd64',
	installed_versions: ['1.0-1'],
	offered_version: '1.0-2',
	is_held: false,
	is_assessed: true,
	finding_count: 0,
	findings: [],
	...change
});

/** The Findings of one Machine by their group and their source package. */
export type OfMachine = Partial<Record<Group, Record<string, Finding[]>>>;

function ofPackage(source_package: string, all: Finding[]): PackageFindings {
	const fixes = {
		installed: 0,
		available: 0,
		held: 0,
		not_in_sources: 0,
		not_released: 0,
		refused: 0
	};
	for (const { fix } of all) fixes[fix] += 1;
	return {
		source_package,
		count: all.length,
		fixes,
		packages: all[0]?.packages ?? [],
		findings: all.length > MOST_ROWS ? null : all
	};
}

export class PretendFindings {
	/** By the ID of the Machine. */
	readonly findings = new Map<string, OfMachine>();
	readonly updates = new Map<string, Partial<Updates>>();
	/** The Findings of an update with more than 10, by its name. */
	readonly closed = new Map<string, Finding[]>();
	/** The end of each address, with its query, also without success. */
	readonly asked: string[] = [];
	/** Each of these takes the place of the answer. */
	answer: Answer | undefined;
	pageAnswer: Answer | undefined;

	/** `refusal` is the one of the list. The Machine is there when `isKnown`. */
	handle(route: Route, isKnown: boolean, refusal: Answer | undefined): Promise<void> {
		const { pathname, searchParams } = new URL(route.request().url());
		const [id = '', ...rest] = pathname.split('/').slice(4);
		const kind = rest.join('/');
		this.asked.push(`${kind}?${searchParams}`);
		const isPage = rest.length > 1;
		const planted = isPage ? this.pageAnswer : this.answer;
		if (planted) return planted(route);
		if (refusal) return refusal(route);
		if (!isKnown) return refuse(refusals.noMachine)(route);
		const good = (status: number, json: unknown) =>
			route.fulfill({ status, json, headers: { 'cache-control': 'no-store' } });
		const of = this.findings.get(id) ?? {};
		switch (kind) {
			case 'findings': {
				const groups = Object.entries(of).map(([group, packages]) => ({
					group: group as Group,
					count: Object.values(packages).flat().length,
					packages: Object.entries(packages).map(([source, all]) => ofPackage(source, all))
				}));
				const json = { groups } satisfies Schemas['MachineFindings'];
				return good(done['GET /api/v1/machines/{id}/findings'], json);
			}
			case 'findings/page': {
				const group = of[searchParams.get('group') as Group];
				const all = group?.[searchParams.get('source_package') ?? ''];
				const json = page(all ?? [], searchParams.get('cursor'));
				return good(done['GET /api/v1/machines/{id}/findings/page'], json);
			}
			case 'updates': {
				const json = {
					updates: [],
					missing: null,
					lists_from: null,
					are_lists_old: false,
					...this.updates.get(id)
				} satisfies Updates;
				return good(done['GET /api/v1/machines/{id}/updates'], json);
			}
			default: {
				const all = this.closed.get(searchParams.get('name') ?? '') ?? [];
				const json = page(all, searchParams.get('cursor'));
				return good(done['GET /api/v1/machines/{id}/updates/findings'], json);
			}
		}
	}
}

function page(all: Finding[], cursor: string | null): Schemas['FindingPage'] {
	// The real cursor also has the severity.
	const start = cursor === null ? 0 : all.findIndex(({ id }) => id === cursor.slice(2)) + 1;
	const findings = all.slice(start, start + PAGE_SIZE);
	const hasMore = start + PAGE_SIZE < all.length;
	return { findings, next_cursor: hasMore ? `4.${findings.at(-1)?.id}` : null };
}

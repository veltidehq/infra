// The pretend answers of the page Findings and of the badge, with the filter and the checks of the real server, for the browser tests.
import type { Route } from '@playwright/test';
import type { components, paths } from '#lib/api/generated/schema.js';
import type { Answer } from './built-interface';
import { refuse } from './join-proofs';
import {
	type AssessedMachine,
	GROUPS,
	type Known,
	MOST_ROWS,
	PAGE_SIZE,
	SEVERITIES,
	collapsed,
	groupOf,
	highest,
	highestScore,
	needsAttention,
	pageOf,
	rowsOf,
	unique
} from './listed-findings';
import { type Change, type Description, affectedOf, pageOfChanges } from './one-vulnerability';
import { done, refusals } from './server-answers';

export { type Known, assessed, known, many } from './listed-findings';
export { change } from './one-vulnerability';

type Schemas = components['schemas'];
type Session = Schemas['Session'];
type Vendor = Schemas['VulnerabilityDetail']['vendors'][number];
type Parameters = keyof NonNullable<
	paths['/api/v1/findings/by-vulnerability']['get']['parameters']['query']
>;

const VENDORS: Record<string, Vendor['vendor']> = {
	ubuntu: 'ubuntu',
	debian: 'debian',
	rhel: 'red_hat',
	rocky: 'red_hat',
	almalinux: 'red_hat',
	ol: 'oracle',
	amzn: 'amazon'
};
/** What each parameter can be. The real server refuses each other one. */
const PERMITTED: Record<Parameters, RegExp> = {
	state: /^(main_list|needs_attention|restart_needed)$/,
	severity: new RegExp(`^(${SEVERITIES.join('|')})$`),
	is_exploited: /^(true|false)$/,
	system: new RegExp(`^(${Object.keys(VENDORS).join('|')})-\\d+(\\.\\d+)*$`),
	search: /^.{0,100}$/u,
	group: new RegExp(`^(${GROUPS.join('|')})$`),
	source_package: /./,
	page: /^[1-9]\d*$/
};

const systemOf = (one: AssessedMachine) => `${one.system}-${one.release}`;
/** The name first, and then 9 before 10. */
const inOrder = new Intl.Collator('en', { numeric: true }).compare;

export class PretendAllFindings {
	machines: AssessedMachine[] = [];
	findings: Known[] = [];
	/** Machines without an answer, besides `machines`. */
	notAssessed = 0;
	waiting = 0;
	/** The end of each address with its query, also without success, for example `by-machine?page=2`. */
	readonly asked: string[] = [];
	/** Each of these takes the place of an answer: of both lists, of the ones for an open row, and of a detail. */
	answer: Answer | undefined;
	openedAnswer: Answer | undefined;
	detailAnswer: Answer | undefined;
	/** The same for the parts of a detail. */
	descriptionAnswer: Answer | undefined;
	affectedAnswer: Answer | undefined;
	changesAnswer: Answer | undefined;
	/** What the data says about each CVE. */
	description: Description | null = {
		text: 'A flaw in a library.',
		source: 'nvd',
		is_shortened: false
	};
	/** The changes of each CVE, the newest first. */
	changes: Change[] = [];

	handle(route: Route, session: Session | undefined): Promise<void> {
		const { pathname, searchParams } = new URL(route.request().url());
		const [, , , group, kind = '', part = ''] = pathname.split('/').map(decodeURIComponent);
		this.asked.push(`${kind}${part && `/${part}`}?${searchParams}`);
		const isList = group === 'findings';
		const isOpened = searchParams.has('source_package');
		const ofParts: Record<string, Answer | undefined> = {
			description: this.descriptionAnswer,
			machines: this.affectedAnswer,
			changes: this.changesAnswer,
			'': this.detailAnswer
		};
		const planted = isList ? (isOpened ? this.openedAnswer : this.answer) : ofParts[part];
		if (planted) return planted(route);
		if (!session) return refuse(refusals.signedOut)(route);
		// Each Role has the permission `view`, and without a Role there is none.
		if (!session.roles.length) return refuse(refusals.forbidden)(route);
		const good = (status: number, json: unknown) =>
			route.fulfill({ status, json, headers: { 'cache-control': 'no-store' } });
		if (part === 'description')
			return good(done['GET /api/v1/vulnerabilities/{id}/description'], {
				description: this.description
			} satisfies Schemas['VulnerabilityDescription']);
		if (part === 'changes') {
			const json = pageOfChanges(this.changes, searchParams);
			if (!json) return refuse(refusals.invalidRequest)(route);
			return good(done['GET /api/v1/vulnerabilities/{id}/changes'], json);
		}
		if (part === 'machines') {
			const machines = affectedOf(kind, this.findings, this.machines);
			if (!machines.length) return refuse(refusals.noVulnerability)(route);
			const json = { machines } satisfies Schemas['VulnerabilityMachines'];
			return good(done['GET /api/v1/vulnerabilities/{id}/machines'], json);
		}
		if (!isList) {
			const json = this.#detail(kind);
			if (!json) return refuse(refusals.noVulnerability)(route);
			return good(done['GET /api/v1/vulnerabilities/{id}'], json);
		}
		const isGood =
			unique([...searchParams.keys()]).length === searchParams.size &&
			[...searchParams].every(([name, value]) => PERMITTED[name as Parameters]?.test(value)) &&
			(!isOpened || searchParams.has('group')) &&
			(kind === 'by-vulnerability' || !searchParams.has('group'));
		if (!isGood) return refuse(refusals.invalidFilter)(route);
		return kind === 'by-machine'
			? good(done['GET /api/v1/findings/by-machine'], this.#byMachine(searchParams))
			: good(done['GET /api/v1/findings/by-vulnerability'], this.#byVulnerability(searchParams));
	}

	/** The Findings that fit, each one only with the Machines that fit. */
	#fitting(query: URLSearchParams): Known[] {
		const [severity, system] = [query.get('severity'), query.get('system')];
		const search = query.get('search')?.trim().toLowerCase() ?? '';
		const isExploited = query.get('is_exploited');
		const own = this.machines.filter((one) => !system || systemOf(one) === system);
		const isWhole = this.findings.some(({ id }) => id.toLowerCase() === search);
		const fitsId = (id: string) =>
			isWhole ? id.toLowerCase() === search : id.toLowerCase().includes(search);
		return this.findings
			.map((one) => ({ ...one, on: one.on.filter((name) => own.some((own) => own.name === name)) }))
			.filter(
				(one) =>
					one.on.length > 0 &&
					(query.get('state') !== 'restart_needed' || one.fix === 'installed') &&
					(!severity || one.severity === severity) &&
					(!isExploited || `${one.is_exploited}` === isExploited) &&
					(fitsId(one.id) ||
						[one.source, ...one.packages].some((name) => name.toLowerCase().includes(search)))
			);
	}

	/** The rows of the list, and what both lists say about it. */
	#list(query: URLSearchParams) {
		const [group, source] = [query.get('group'), query.get('source_package')];
		const fitting = this.#fitting(query);
		const rows = rowsOf(fitting).filter(
			(one) =>
				(query.get('state') !== 'needs_attention' || needsAttention(one)) &&
				(!group || groupOf(one) === group) &&
				(!source || one.source_packages[0] === source)
		);
		const findings = fitting.filter(({ id }) => rows.some((row) => row.id === id));
		const systems = unique(this.machines.map(systemOf)).sort(inOrder);
		const start = {
			counts: {
				vulnerabilities: rows.length,
				findings: findings.flatMap(({ on }) => on).length,
				machines: unique(findings.flatMap(({ on }) => on)).length,
				need_attention: rows.filter(needsAttention).length
			},
			systems: systems.map((id) => {
				const [system = '', release = ''] = id.split('-');
				const own = this.machines.filter((one) => systemOf(one) === id);
				return { id, system, release, machine_count: own.length };
			}),
			machines: {
				all: this.machines.length + this.notAssessed + this.waiting,
				not_assessed: this.notAssessed,
				waiting: this.waiting
			}
		};
		return { rows, findings, start };
	}

	#byVulnerability(query: URLSearchParams): Schemas['FindingsByVulnerability'] {
		const { rows, start } = this.#list(query);
		const all = GROUPS.flatMap((group) => {
			const own = rows.filter((one) => groupOf(one) === group);
			return own.flatMap((one, place) => {
				const [source_package = ''] = one.source_packages;
				const same = own.filter(({ source_packages: [source] }) => source === source_package);
				if (query.has('source_package') || same.length <= MOST_ROWS)
					return { group, count: 1, row: { source_package, vulnerability: one, many: null } };
				// One row in the place of the first one.
				if (own.indexOf(same[0]!) !== place) return [];
				return { group, count: same.length, row: collapsed(source_package, same) };
			});
		});
		const { place, first } = pageOf(all.length, query);
		const [shown, after] = [all.slice(first, first + PAGE_SIZE), all.slice(first + PAGE_SIZE)];
		const countOf = (some: typeof all, group: string) =>
			some.filter((one) => one.group === group).reduce((sum, { count }) => sum + count, 0);
		const groups = unique(shown.map(({ group }) => group)).map((group) => ({
			group,
			count: countOf(all, group),
			more: countOf(after, group),
			rows: shown.filter((one) => one.group === group).map(({ row }) => row)
		}));
		return { ...start, ...place, groups };
	}

	#byMachine(query: URLSearchParams): Schemas['FindingsByMachine'] {
		const { findings, start } = this.#list(query);
		const all = this.machines
			.map((one) => {
				const own = findings.filter(({ on }) => on.includes(one.name));
				const attention_count = own.filter(needsAttention).length;
				return { ...one, finding_count: own.length, attention_count };
			})
			.filter(({ finding_count }) => finding_count)
			.sort(
				(one, other) =>
					other.attention_count - one.attention_count ||
					other.finding_count - one.finding_count ||
					(one.name < other.name ? -1 : 1)
			);
		const { place, first } = pageOf(all.length, query);
		return { ...start, ...place, rows: all.slice(first, first + PAGE_SIZE) };
	}

	#detail(id: string): Schemas['VulnerabilityDetail'] | undefined {
		const own = this.findings.filter((one) => one.id === id);
		const [row] = rowsOf(own);
		if (!row) return undefined;
		const vendorOf = (name: string) =>
			VENDORS[this.machines.find((one) => one.name === name)?.system ?? ''];
		const vendors = unique(own.flatMap(({ on }) => on.flatMap((name) => vendorOf(name) ?? [])));
		const shown = vendors.map((vendor) => {
			const known = own.filter(({ on }) => on.some((name) => vendorOf(name) === vendor));
			const names = known.flatMap(({ on }) => on.filter((name) => vendorOf(name) === vendor));
			return {
				vendor,
				severity: highest(known.map(({ severity }) => severity)),
				score: highestScore(known.map(({ score }) => score)),
				machine_count: unique(names).length
			};
		});
		const placeOf = ({ severity }: Vendor) => SEVERITIES.indexOf(severity);
		return { ...row, vendors: shown.sort((one, other) => placeOf(one) - placeOf(other)) };
	}
}

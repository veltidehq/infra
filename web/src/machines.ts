// Pretend Machines, the answer of their list, the Inventory and the end of each one, for the browser tests.
import type { Page, Route } from '@playwright/test';
import type { components } from '#lib/api/generated/schema.js';
import type { Answer } from './built-interface';
import { refuse } from './join-proofs';
import { done, refusals } from './server-answers';

type Session = components['schemas']['Session'];

export type Machine = components['schemas']['Machine'];
export type Report = NonNullable<components['schemas']['Inventory']['report']>;
type Package = components['schemas']['Package'];

/** A Machine without a report that joined at `joined_at`, which is in UTC with microseconds, as the real server gives it. */
export function machine(name: string, joined_at = '2026-03-09T14:30:00.123456Z'): Machine {
	return {
		id: crypto.randomUUID(),
		name,
		joined_at,
		last_reported_at: null,
		seconds_since_report: null,
		is_reporting: true,
		revoked_at: null,
		conflict_since: null,
		possible_replacement_of: null
	};
}

const HOUR = 3600;
/** The same Machine with a last report so many hours ago. After 3 h, it is "Not reporting", as the real server decides. */
export const reportedAgo = (one: Machine, hours: number): Machine => ({
	...one,
	last_reported_at: '2026-03-10T06:12:00.123456Z',
	seconds_since_report: Math.floor(hours * HOUR),
	is_reporting: hours < 3
});

/** The same Machine after somebody revoked its Agent. It is "Not reporting" at once, as the real server decides. */
export const revoked = (one: Machine, revoked_at = '2026-03-10T09:12:00.123456Z'): Machine => ({
	...one,
	revoked_at: one.revoked_at ?? revoked_at,
	is_reporting: false,
	conflict_since: null
});

/** The same Machine after Infra found a second Agent with its identity. It still counts as reporting until 3 h passed. */
export const inConflict = (
	one: Machine,
	conflict_since = '2026-03-10T09:12:00.123456Z'
): Machine => ({ ...one, conflict_since });

/** The same Machine when Infra asks whether it is the new `old`. */
export const askedAbout = (one: Machine, old: Machine): Machine => ({
	...one,
	possible_replacement_of: old.id
});

export function installed(name: string, change: Partial<Package> = {}): Package {
	return {
		name,
		version: '1.0-1',
		architecture: 'amd64',
		source: name,
		module_stream: null,
		origins: ['Ubuntu'],
		is_held: false,
		offered_version: null,
		not_assessed: null,
		...change
	};
}

/** The report of a small Machine with Ubuntu. */
export function report(change: Partial<Report> = {}): Report {
	return {
		reported_at: '2026-03-10T09:10:00.123456Z',
		agent_version: '0.1.0',
		system: {
			id: 'ubuntu',
			version: '24.04',
			name: 'Ubuntu 24.04.3 LTS',
			architecture: 'x86_64',
			is_image_based: false
		},
		boot_id: '337a9d79-6201-46d3-a4f3-c66113d57a95',
		running_kernel: '6.8.0-88-generic',
		next_kernel: '6.8.0-90-generic',
		virtual_machines: 0,
		managed_node: null,
		repository_version: null,
		cannot_update: null,
		services: [
			{ name: 'cron.service', state: 'active', sub_state: 'running' },
			{ name: 'backup.service', state: 'failed', sub_state: 'failed' }
		],
		packages: [installed('bash')],
		snaps: [],
		gaps: [],
		not_assessed: [],
		...change
	};
}

/** An answer that the contract does not permit, so it is not from this version of Infra. */
export const badMachine =
	(change: Record<string, unknown>): Answer =>
	(route) =>
		route.fulfill({ json: { machines: [{ ...machine('web-01'), ...change }] } });

/** A page shows a Machine that joined after at most this time. */
export const LONGEST_WAIT_MS = 6000;

/**
 * Lets time pass on the clock of the browser. NOTE: in steps, because that clock also ends a question after 5 s,
 * and one long step ends it before the pretend server can answer.
 */
export async function letTimePass(page: Page, time = LONGEST_WAIT_MS) {
	for (let passed = 0; passed < time; passed += 1000) {
		await page.clock.runFor(1000);
		// Each question from this step is at the server before this one.
		await page.evaluate(() => fetch('/api/v1/sessions/current').then(() => undefined));
	}
}

/** Stops the clock of the browser. Each question that the page asked by itself is at the server then, and no other one comes. */
export async function stopAsking(page: Page) {
	await page.clock.pauseAt((await page.evaluate(() => Date.now())) + 1000);
	await letTimePass(page, 1000);
}

/** The list of Machines, with the checks of the real server. */
export class Machines {
	/** Each Machine, the first that joined first. A test adds one here when it joins. */
	all: Machine[] = [];
	/** How many times the page asked for the list, also without success. */
	asked = 0;
	/** Takes the place of the answer of the list, also of a refusal. */
	answer: Answer | undefined;

	/** The last report of a Machine, by its ID. A Machine without one here did not report yet. */
	readonly reports = new Map<string, Report>();
	/** The ID of each question for an Inventory, also without success. */
	readonly inventoriesAsked: string[] = [];
	/** Takes the place of the answer of each Inventory. */
	inventoryAnswer: Answer | undefined;

	/** The ID of each Machine that the page asked to revoke or to remove, also without success. */
	readonly revocations: string[] = [];
	readonly removals: string[] = [];
	/** Each of these takes the place of the answer of one operation, and then nothing changes. */
	revokeAnswer: Answer | undefined;
	removeAnswer: Answer | undefined;
	/** Each answer about a reinstalled Machine, also without success: the ID in the address, and for Yes the body. */
	readonly continuations: { id: string; body: unknown }[] = [];
	readonly refusedReplacements: string[] = [];
	continueAnswer: Answer | undefined;
	declineAnswer: Answer | undefined;
	/** The real server knows a removed Machine too, and only the lists do not have it. */
	readonly #removed = new Set<string>();
	/** The older record of each extra Machine after Yes. */
	readonly #continued = new Map<string, string>();

	/** The answer of a server that has a list for everybody. */
	readonly list: Answer = (route) =>
		route.fulfill({
			status: done['GET /api/v1/machines'],
			json: { machines: this.all.map((one) => this.#listed(one)) },
			headers: { 'cache-control': 'no-store' }
		});

	handle(route: Route, session: Session | undefined): Promise<void> {
		this.asked += 1;
		return (this.answer ?? this.#refusalOf(session) ?? this.list)(route);
	}

	/** The Inventory of one Machine. */
	handleOne(route: Route, session: Session | undefined): Promise<void> {
		const { pathname } = new URL(route.request().url());
		const id = decodeURIComponent(pathname.split('/').at(-2) ?? '');
		this.inventoriesAsked.push(id);
		const isKnown = this.all.some((machine) => machine.id === id);
		const refusal = this.#refusalOf(session) ?? (isKnown ? undefined : refuse(refusals.noMachine));
		const json = { report: this.reports.get(id) ?? null };
		const status = done['GET /api/v1/machines/{id}/inventory'];
		const answer: Answer = (route) =>
			route.fulfill({ status, json, headers: { 'cache-control': 'no-store' } });
		return (this.inventoryAnswer ?? refusal ?? answer)(route);
	}

	/** Revoke and Remove, with the checks of the real server. */
	end(route: Route, session: Session | undefined): Promise<void> {
		const { pathname } = new URL(route.request().url());
		const isRevocation = pathname.endsWith('/identity');
		const id = decodeURIComponent(pathname.split('/').at(isRevocation ? -2 : -1) ?? '');
		(isRevocation ? this.revocations : this.removals).push(id);
		const answer = isRevocation ? this.revokeAnswer : this.removeAnswer;
		const refusal = answer ?? this.#refusalOf(session);
		if (refusal) return refusal(route);
		if (!session?.roles.includes('administrator')) return refuse(refusals.forbidden)(route);
		const isKnown = isRevocation ? this.revoke(id) : this.remove(id) || this.#removed.has(id);
		if (!isKnown) return refuse(refusals.noMachine)(route);
		const operation = isRevocation ? '/api/v1/machines/{id}/identity' : '/api/v1/machines/{id}';
		return route.fulfill({ status: done[`DELETE ${operation}`] });
	}

	/** Yes and No, with the checks of the real server. */
	decide(route: Route, session: Session | undefined): Promise<void> {
		const request = route.request();
		const id = decodeURIComponent(new URL(request.url()).pathname.split('/').at(-2) ?? '');
		const isYes = request.method() === 'POST';
		const body: unknown = isYes ? request.postDataJSON() : undefined;
		if (isYes) this.continuations.push({ id, body });
		else this.refusedReplacements.push(id);
		const refusal = (isYes ? this.continueAnswer : this.declineAnswer) ?? this.#refusalOf(session);
		if (refusal) return refusal(route);
		if (!session?.roles.includes('administrator')) return refuse(refusals.forbidden)(route);
		const status = done[`${isYes ? 'POST' : 'DELETE'} /api/v1/machines/{id}/replacement`];
		const { machine_id } = (body ?? {}) as { machine_id?: string };
		// A second Yes changes nothing and gets the same answer.
		if (machine_id && this.#continued.get(id) === machine_id) return route.fulfill({ status });
		const machine = this.all.find((one) => one.id === id);
		if (!machine) return refuse(refusals.noMachine)(route);
		if (isYes) {
			const isOpen = this.#listed(machine).possible_replacement_of === machine_id;
			if (!isOpen || !this.continueRecord(id)) return refuse(refusals.notOpen)(route);
		} else this.decline(id);
		return route.fulfill({ status });
	}

	/** What another person can do too. False when no question is open. */
	continueRecord(id: string): boolean {
		const machine = this.all.find((one) => one.id === id);
		const old = this.all.find((one) => one.id === machine?.possible_replacement_of);
		if (!machine || !old) return false;
		const report = this.reports.get(id);
		if (report) this.reports.set(old.id, report);
		else this.reports.delete(old.id);
		// The record keeps its ID, the date of its join and its own question.
		const { joined_at, possible_replacement_of } = old;
		// Without a report, the real server counts from the old join, which was more than 3 h ago.
		const is_reporting = report !== undefined && machine.is_reporting;
		const record = { ...machine, id: old.id, joined_at, is_reporting, possible_replacement_of };
		this.all = this.all.map((one) => {
			if (one.id === old.id) return record;
			// A third Machine that asks about the extra one asks about the record that goes on.
			return one.possible_replacement_of === id ? askedAbout(one, old) : one;
		});
		this.#continued.set(id, old.id);
		return this.remove(id);
	}

	decline(id: string) {
		this.all = this.all.map((one) =>
			one.id === id ? { ...one, possible_replacement_of: null } : one
		);
	}

	/** What another person can do too. False when the list does not have the Machine. */
	revoke(id: string): boolean {
		const isKnown = this.all.some((one) => one.id === id);
		this.all = this.all.map((one) => (one.id === id ? revoked(one) : one));
		return isKnown;
	}

	remove(id: string): boolean {
		const isKnown = this.all.some((one) => one.id === id);
		if (isKnown) this.#removed.add(id);
		this.all = this.all.filter((one) => one.id !== id);
		return isKnown;
	}

	/** A question is only there while an answer is possible. */
	#listed(one: Machine): Machine {
		const isAnswerable =
			!one.revoked_at &&
			!one.conflict_since &&
			this.all.some(({ id }) => id === one.possible_replacement_of);
		return this.#withReport(isAnswerable ? one : { ...one, possible_replacement_of: null });
	}

	/** The list has the time of the same report as the Inventory. */
	#withReport(one: Machine): Machine {
		const reported_at = this.reports.get(one.id)?.reported_at;
		if (!reported_at) return one;
		return {
			...one,
			last_reported_at: reported_at,
			seconds_since_report: one.seconds_since_report ?? 0
		};
	}

	/** Why the real server does not give the list to this session. */
	#refusalOf(session: Session | undefined): Answer | undefined {
		if (!session) return refuse(refusals.signedOut);
		// Each Role has the permission `view`, and without a Role there is none.
		return session.roles.length ? undefined : refuse(refusals.forbidden);
	}
}

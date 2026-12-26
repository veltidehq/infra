// Pretend Machines and the answer of their list, for the browser tests.
import type { Page, Route } from '@playwright/test';
import type { components } from '#lib/api/generated/schema.js';
import type { Answer } from './built-interface';
import { refuse } from './join-proofs';
import { done, refusals } from './server-answers';

type Session = components['schemas']['Session'];

/** TODO: take it from `components['schemas']` as soon as `api/openapi.yaml` has `Machine`. */
export type Machine = { id: string; name: string; joined_at: string };

/** A Machine that joined at `joined_at`, which is in UTC with microseconds, as the real server gives it. */
export function machine(name: string, joined_at = '2026-03-09T14:30:00.123456Z'): Machine {
	return { id: crypto.randomUUID(), name, joined_at };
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

/** The list of Machines, with the checks of the real server. */
export class Machines {
	/** Each Machine, the first that joined first. A test adds one here when it joins. */
	all: Machine[] = [];
	/** How many times the page asked for the list, also without success. */
	asked = 0;
	/** Takes the place of the answer of the list, also of a refusal. */
	answer: Answer | undefined;

	/** The answer of a server that has a list for everybody. */
	readonly list: Answer = (route) =>
		route.fulfill({
			status: done['GET /api/v1/machines'],
			json: { machines: this.all },
			headers: { 'cache-control': 'no-store' }
		});

	handle(route: Route, session: Session | undefined): Promise<void> {
		this.asked += 1;
		return (this.answer ?? this.#refusalOf(session) ?? this.list)(route);
	}

	/** Why the real server does not give the list to this session. */
	#refusalOf(session: Session | undefined): Answer | undefined {
		if (!session) return refuse(refusals.signedOut);
		// Each Role has the permission `view`, and without a Role there is none.
		return session.roles.length ? undefined : refuse(refusals.forbidden);
	}
}

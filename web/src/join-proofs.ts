// Pretend proofs to join and the answers of their three operations, for the browser tests.
import { type Page, type Route, expect } from '@playwright/test';
import type { components } from '#lib/api/generated/schema.js';
import type { Answer } from './built-interface';
import { done, refusals } from './server-answers';

type Session = components['schemas']['Session'];

export type JoinProof = components['schemas']['JoinProof'];

/** The clock of the pretend server. With seconds, so that a test sees how the page rounds them. */
export const NOW = '2026-03-10T09:12:30.500Z';
const DAY_MS = 86_400_000;
const noStore = { 'cache-control': 'no-store' };
const LONGEST_MS = 365 * DAY_MS;
/** The address of the Agent port. Not the one of the page, so a test sees which one a command has. */
export const AGENT_ADDRESS = 'infra.example:8443';

/** The one command that joins a Machine with this proof. NOTE: it has the proof, so never print it. */
export const joinCommand = (token: string) =>
	`echo '${token}' | sudo infra-agent join ${AGENT_ADDRESS}`;

/** Gives the browser the clock of the pretend server. Timers still run. */
export const useServerClock = (page: Page) => page.clock.setFixedTime(new Date(NOW));

/** A time in UTC with microseconds, as the real server gives it. */
const inMicroseconds = (time: number) => new Date(time).toISOString().replace('Z', '000Z');
/** The time `days` after the clock of the pretend server, or before it. */
export const daysFromNow = (days: number) => inMicroseconds(Date.parse(NOW) + days * DAY_MS);

/** A proof with this end. With `withdrawn_at`, or with an end before `NOW`, it is not valid. */
export function joinProof(
	expires_at: string,
	created_at: string,
	machine_count = 0,
	withdrawn_at: string | null = null
): JoinProof {
	const is_valid = withdrawn_at === null && Date.parse(expires_at) > Date.parse(NOW);
	const id = crypto.randomUUID();
	return { id, kind: 'agent', created_at, expires_at, withdrawn_at, is_valid, machine_count };
}

/** NOTE: random at each run, because CodeQL refuses a secret that is written in a test. */
function newToken(): string {
	const base64url = (bytes: Uint8Array) =>
		btoa(String.fromCharCode(...bytes)).replace(
			/[+/=]/g,
			(sign) => ({ '+': '-', '/': '_' })[sign] ?? ''
		);
	const part = () => base64url(crypto.getRandomValues(new Uint8Array(32)));
	return `infra-agent.${part()}.${part()}`;
}

/** A refusal with this code. The page must show its own sentence, so the message is not for a person. */
export const refuse =
	({ status, code }: { status: number; code: string }): Answer =>
	(route) => {
		const error = { code, message: 'message-of-the-server', details: {} };
		return route.fulfill({ status, json: { error } });
	};

/** The refusal of an end date that only the clock of the server does not permit. */
export const endNotPermitted = refuse(refusals.endNotPermitted);

const endOf = (proof: JoinProof) =>
	Math.min(Date.parse(proof.withdrawn_at ?? proof.expires_at), Date.parse(proof.expires_at));

/** The three operations, with the checks of the real server. */
export class JoinProofs {
	/** Each proof that the server has. The list gives them in the order of the real server. */
	all: JoinProof[] = [];
	listAsked = 0;
	/** The end date of each proof that the page asked for, also without success. */
	created: string[] = [];
	/** The ID of each proof that the page asked to withdraw, also without success. */
	withdrawn: string[] = [];
	/** Each proof that the server gave. A test compares with it and never prints it. */
	tokens: string[] = [];
	/** Each of these takes the place of the answer of one operation. */
	listAnswer: Answer | undefined;
	createAnswer: Answer | undefined;
	withdrawAnswer: Answer | undefined;

	/** First each valid proof, the earliest end first. Then each ended one, the newest end first. */
	get list(): JoinProof[] {
		const valid = this.all.filter((proof) => proof.is_valid);
		const ended = this.all.filter((proof) => !proof.is_valid);
		valid.sort((one, other) => endOf(one) - endOf(other));
		ended.sort((one, other) => endOf(other) - endOf(one));
		return [...valid, ...ended];
	}

	handle(route: Route, session: Session | undefined): Promise<void> {
		const request = route.request();
		const [, id] =
			/^\/api\/v1\/join-proofs(?:\/([^/]+))?$/.exec(new URL(request.url()).pathname) ?? [];
		if (request.method() === 'DELETE' && id) {
			this.withdrawn.push(id);
			return (this.withdrawAnswer ?? this.#withdraw(id, session))(route);
		}
		if (request.method() === 'POST' && !id) return this.#create(route, session);
		if (request.method() === 'GET' && !id) {
			this.listAsked += 1;
			const json = { join_proofs: this.list };
			const status = done['GET /api/v1/join-proofs'];
			const answer: Answer = (route) => route.fulfill({ status, json, headers: noStore });
			return (this.listAnswer ?? this.#refusalOf(session, false) ?? answer)(route);
		}
		return refuse({ status: 404, code: 'not_found' })(route);
	}

	/** Why the real server does not do what this session asks. */
	#refusalOf(session: Session | undefined, isChange: boolean): Answer | undefined {
		if (!session) return refuse(refusals.signedOut);
		if (!session.roles.includes('administrator')) return refuse(refusals.forbidden);
		return isChange && !session.is_recent ? refuse(refusals.signInTooOld) : undefined;
	}

	#create(route: Route, session: Session | undefined): Promise<void> {
		const request = route.request();
		expect(request.headers()['content-type']).toBe('application/json');
		const body: unknown = request.postDataJSON();
		expect(body, 'the real server refuses each other body').toEqual({
			expires_at: expect.stringMatching(/(Z|[+-]\d\d:\d\d)$/)
		});
		const { expires_at } = body as { expires_at: string };
		this.created.push(expires_at);
		const refusal = this.createAnswer ?? this.#refusalOf(session, true);
		if (refusal) return refusal(route);
		const [now, end] = [Date.parse(NOW), Date.parse(expires_at)];
		if (Number.isNaN(end)) return refuse(refusals.invalidRequest)(route);
		if (end <= now || end > now + LONGEST_MS) return endNotPermitted(route);
		const join_proof = joinProof(inMicroseconds(end), inMicroseconds(now));
		const token = newToken();
		this.all.push(join_proof);
		this.tokens.push(token);
		const status = done['POST /api/v1/join-proofs'];
		const json = { join_proof, token, agent_address: AGENT_ADDRESS };
		return route.fulfill({ status, json, headers: noStore });
	}

	#withdraw(id: string, session: Session | undefined): Answer {
		const refusal = this.#refusalOf(session, true);
		if (refusal) return refusal;
		const proof = this.all.find((one) => one.id === id);
		if (!proof) return refuse({ status: 404, code: 'not_found' });
		// A second withdrawal changes nothing, as on the real server.
		if (proof.is_valid) Object.assign(proof, { withdrawn_at: daysFromNow(0), is_valid: false });
		return (route) => route.fulfill({ status: done['DELETE /api/v1/join-proofs/{id}'] });
	}
}

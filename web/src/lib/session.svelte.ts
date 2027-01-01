// Who uses the page, and whether the session is open.
import { createContext } from 'svelte';
import { getSession, type Session, signIn, signOut } from '#lib/api/client.js';
import type { Cause } from '#lib/server-status.svelte.js';

/** Why the page shows no data: `new` is a first visit, `ended` and `left` had a session before. */
export type Closed = 'new' | 'ended' | 'left';

export type SignInProblem =
	{ kind: 'refused' | 'wrongOrigin' | Cause } | { kind: 'tooMany'; waitSeconds?: number };

/** Why there is no useful answer. */
export function causeOf(refusal: string | undefined): Cause {
	return refusal === 'not_ready' ? 'database' : 'unreachable';
}

/** The layout gives it to each page, so that a refused answer can close the page. */
export const [getSessionStatus, setSessionStatus] = createContext<SessionStatus>();

/** Knows who uses the page. The server decides again at each request what this person may do. */
export class SessionStatus {
	current = $state<Session>();
	closed = $state<Closed>();
	/** Why nobody knows yet who uses the page. */
	cause = $state<Cause>();
	#request: Promise<void> | undefined;
	/** Counts the sign-ins and sign-outs of this page: an answer from before one is old. */
	#changes = 0;

	/** False before the first answer, when the page must show nothing. */
	get isKnown(): boolean {
		return Boolean(this.current ?? this.closed ?? this.cause);
	}

	/** Without an answer about the session nobody knows the Roles, and the Server decides in all cases. */
	get canManageMachines(): boolean {
		return !this.current || this.current.roles.includes('administrator');
	}

	get canAcceptRisk(): boolean {
		return this.canManageMachines;
	}

	get canManageSettings(): boolean {
		return this.canManageMachines;
	}

	/** Asks one time also when several callers ask together. */
	ask(): Promise<void> {
		this.#request ??= this.#ask().finally(() => (this.#request = undefined));
		return this.#request;
	}

	/** Gives nothing when the session started. */
	async signIn(password: string): Promise<SignInProblem | undefined> {
		const answer = await signIn(password);
		if (answer && 'data' in answer) {
			this.#changes += 1;
			this.#open(answer.data);
			return undefined;
		}
		switch (answer?.refusal) {
			case 'sign_in_refused':
			case 'invalid_request':
				// The form sends good JSON, so only a password that is too long gives the second one.
				return { kind: 'refused' };
			case 'too_many_attempts':
				return { kind: 'tooMany', waitSeconds: answer.waitSeconds };
			case 'wrong_origin':
				return { kind: 'wrongOrigin' };
			default:
				return { kind: causeOf(answer?.refusal) };
		}
	}

	/** Says whether the session is over. */
	async signOut(): Promise<boolean> {
		const isOver = await signOut();
		if (isOver) {
			this.#changes += 1;
			this.#close('left');
		}
		return isOver;
	}

	async #ask(): Promise<void> {
		const changes = this.#changes;
		const answer = await getSession();
		if (changes !== this.#changes) return;
		if (answer && 'data' in answer) this.#open(answer.data);
		else if (answer?.refusal === 'signed_out') {
			this.#close(this.current ? 'ended' : (this.closed ?? 'new'));
		} else if (!this.current && !this.closed) this.cause = causeOf(answer?.refusal);
	}

	#open(session: Session) {
		this.current = session;
		this.closed = undefined;
		this.cause = undefined;
	}

	#close(closed: Closed) {
		this.current = undefined;
		this.cause = undefined;
		this.closed = closed;
	}
}

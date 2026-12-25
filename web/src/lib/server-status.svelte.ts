// Whether the server answers, for the band and the times of the data.
export type Cause = 'unreachable' | 'database';

const ANSWER_LIMIT_MS = 5000;

/** Knows if the server answers, and since when the data on the screen can be old. */
export class ServerStatus {
	cause = $state<Cause>();
	/** True from the answer that ends a failure until the next answer. */
	hasReturned = $state(false);
	/** Times in milliseconds, as Date.now() gives them. */
	answeredAt = $state<number>();
	checkedAt = $state(Date.now());
	#request: Promise<void> | undefined;

	/** Asks one time also when several callers ask together, so an old answer never replaces a new one. */
	ask(): Promise<void> {
		this.#request ??= this.#ask().finally(() => (this.#request = undefined));
		return this.#request;
	}

	async #ask(): Promise<void> {
		const cause = await findCause();
		this.hasReturned = !cause && this.cause !== undefined;
		this.cause = cause;
		this.checkedAt = Date.now();
		if (!cause) this.answeredAt = this.checkedAt;
	}
}

async function findCause(): Promise<Cause | undefined> {
	try {
		const response = await fetch('/readyz', {
			cache: 'no-store',
			signal: AbortSignal.timeout(ANSWER_LIMIT_MS)
		});
		const body = await response.json();
		if (response.status === 200 && body?.status === 'ready') return undefined;
		if (response.status === 503 && body?.error?.code === 'not_ready') return 'database';
	} catch {
		// No answer in time, or an answer that is not JSON and so not from Infra.
	}
	return 'unreachable';
}

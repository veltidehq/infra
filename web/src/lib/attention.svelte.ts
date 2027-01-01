// The number of vulnerabilities that need attention, for the badge on each page.
import { createContext } from 'svelte';
import { getFindingsByVulnerability, refusalOf } from './api/client.js';

/** The layout gives it to Home and to the page Findings, whose answers have the number too. */
export const [getAttentionStatus, setAttentionStatus] = createContext<AttentionStatus>();

/** Each question reads the Findings of all Machines, so a new page alone does not ask for a number that is this new. */
const FRESH_MS = 30_000;

export class AttentionStatus {
	/** The last useful number. It stays when a later question fails. 0 also when nobody knows it. */
	count = $state(0);
	#isAsking = false;
	#knownAt = 0;
	/** Counts what makes an answer from before useless: the end of a session, and a newer number. */
	#changes = 0;

	async ask(): Promise<void> {
		if (this.#isAsking || Date.now() - this.#knownAt < FRESH_MS) return;
		this.#isAsking = true;
		const changes = this.#changes;
		const answer = await getFindingsByVulnerability({ state: 'needs_attention' });
		if (changes !== this.#changes) return;
		this.#isAsking = false;
		const refusal = refusalOf(answer);
		if (answer && 'data' in answer) this.take(answer.data.counts.need_attention);
		else if (refusal === 'signed_out' || refusal === 'forbidden') this.count = 0;
	}

	/** After an own change, the number from before is wrong. */
	askAtOnce(): Promise<void> {
		this.#changes += 1;
		this.#isAsking = false;
		this.#knownAt = 0;
		return this.ask();
	}

	/** Home or the page Findings asked for the whole list a moment ago. */
	take(count: number) {
		this.#changes += 1;
		this.#isAsking = false;
		this.#knownAt = Date.now();
		this.count = count;
	}

	/** Without a session, nobody may see a number. */
	forget() {
		this.take(0);
		this.#knownAt = 0;
	}
}

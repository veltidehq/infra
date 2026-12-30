// The answer about one Machine for a tab: asks again from time to time, and keeps the last good answer.
import { onMount, tick, untrack } from 'svelte';
import { type Answer, type Machine, refusalOf } from '#lib/api/client.js';
import { getMachineStatus } from '#lib/machines.svelte.js';
import { getSessionStatus } from '#lib/session.svelte.js';
import { DETAIL_TITLE, focusTitle } from '#lib/shell/titles.js';
import { getOpenMachine } from '../open-machine.svelte.js';

const ASK_AGAIN_MS = 60_000;

/** NOTE: make it while a component starts, because it asks as long as this component is there. */
export class MachineAnswer<T> {
	latest = $state.raw<T>();
	isAsking = $state(false);
	failures = $state(0);
	/** The element with all that this answer shows. */
	box = $state<HTMLElement>();
	readonly #id: string;
	readonly #question: (id: string) => Promise<Answer<T>>;
	readonly #session = getSessionStatus();
	readonly #opened = getOpenMachine();
	readonly #machines = getMachineStatus();
	/** This Machine in the last list. The list knows a new evaluation some seconds before this answer. */
	readonly machine = $derived<Machine | undefined>(
		this.#machines.latest?.find(({ id }) => id === this.#id)
	);
	/** Another text after a report or an evaluation, and when the Machine left the list. */
	readonly #news = $derived(
		this.#machines.latest &&
			JSON.stringify([this.machine?.last_reported_at, this.machine?.assessment])
	);
	#isAlive = true;
	/** Something new came while a question was on its way. */
	#isLate = false;

	constructor(id: string, question: (id: string) => Promise<Answer<T>>) {
		this.#id = id;
		this.#question = question;
		$effect(() => {
			if (this.#news) untrack(() => this.#askAgain());
		});
		onMount(() => {
			this.ask();
			const timer = setInterval(() => this.#askAgain(), ASK_AGAIN_MS);
			return () => {
				clearInterval(timer);
				this.#isAlive = false;
			};
		});
	}

	readonly ask = async (): Promise<void> => {
		if (this.isAsking) {
			this.#isLate = true;
			return;
		}
		this.isAsking = true;
		this.#isLate = false;
		const answer = await this.#question(this.#id);
		const refusal = refusalOf(answer);
		if (refusal === 'signed_out' || refusal === 'forbidden') await this.#session.ask();
		if (!this.#isAlive) return;
		this.isAsking = false;
		// The answer to Confirm says itself what comes next, and so does the second try of a lost Yes.
		if (refusal === 'not_found' && !this.#opened.isEnding && !this.#opened.hasLostYes)
			this.#opened.lose(this.#id, Boolean(this.latest) || this.failures > 0);
		if (answer && 'data' in answer) await this.#take(answer.data);
		// With an answer, the page keeps it, and the band of the layout says that Infra is away.
		else if (!this.latest) this.failures += 1;
		if (this.#isLate && this.latest) await this.ask();
	};

	async #take(data: T) {
		const hadFocus = this.box?.contains(document.activeElement);
		this.latest = data;
		await tick();
		// The control with the focus went away.
		if (hadFocus && document.activeElement === document.body) focusTitle(DETAIL_TITLE);
	}

	/** After a first answer that failed, only a person asks again. */
	#askAgain() {
		const canAsk = this.latest || this.isAsking;
		if (canAsk && !this.#opened.isEnding && document.visibilityState === 'visible') this.ask();
	}
}

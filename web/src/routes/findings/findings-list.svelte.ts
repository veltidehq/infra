// The list of the page Findings: asks again from time to time, and keeps the rows that the person has open.
import {
	type FindingsByMachine,
	type FindingsByVulnerability,
	type VulnerabilityRow,
	getFindingsByMachine,
	getFindingsByVulnerability,
	refusalOf
} from '#lib/api/client.js';
import { getAttentionStatus } from '#lib/attention.svelte.js';
import { getSessionStatus } from '#lib/session.svelte.js';
import { type Filter, isWhole, queryOf, questionOf } from './filter';

/** One of the two lists, with the filter that made it. */
export type Shown =
	| { by: 'cve'; filter: Filter; answer: FindingsByVulnerability }
	| { by: 'machine'; filter: Filter; answer: FindingsByMachine };

/** Without an answer about any Machine, a zero would look good. */
export const hasNumbers = ({
	counts,
	machines
}: Pick<FindingsByVulnerability, 'counts' | 'machines'>): boolean =>
	counts.vulnerabilities > 0 || machines.all > machines.not_assessed + machines.waiting;

/** The same row has the same text here, also with other numbers. A collapsed row is one of its group. */
export const keyOf = (row: VulnerabilityRow, group: string): string =>
	row.vulnerability?.id ?? `${group} ${row.source_package}`;

/** The rows in their order. Two lists with the same text differ only in numbers. */
function orderOf(list: Shown): string {
	if (list.by === 'machine') return JSON.stringify(list.answer.rows.map(({ id }) => id));
	const { groups } = list.answer;
	return JSON.stringify(
		groups.map(({ group, rows }) => [group, rows.map((row) => keyOf(row, group))])
	);
}

async function askFor(filter: Filter) {
	if (filter.by === 'machine') {
		const answer = await getFindingsByMachine(questionOf(filter));
		const list = answer && 'data' in answer ? answer.data : undefined;
		return {
			refusal: refusalOf(answer),
			list: list && ({ by: 'machine', filter, answer: list } as const)
		};
	}
	const answer = await getFindingsByVulnerability(questionOf(filter));
	const list = answer && 'data' in answer ? answer.data : undefined;
	return {
		refusal: refusalOf(answer),
		list: list && ({ by: 'cve', filter, answer: list } as const)
	};
}

export class FindingsList {
	/** The list that the person opened or updated last. It decides the place of each row. */
	shown = $state.raw<Shown>();
	/** The last useful answer to the same question. It gives the numbers. */
	latest = $state.raw<Shown>();
	/** The last useful answer to any question. What it says about the whole install stays when a later one fails. */
	last = $state.raw<Shown>();
	/** The person waits for another list. */
	isOpening = $state(false);
	/** The tries for the list that the person wants, which all failed. */
	failures = $state(0);
	readonly hasChanged = $derived(
		Boolean(this.shown && this.latest && orderOf(this.shown) !== orderOf(this.latest))
	);
	readonly #session = getSessionStatus();
	readonly #attention = getAttentionStatus();
	/** The filter that the person wants to see now. */
	#wanted: Filter | undefined;
	/** The number of the last question. An answer to an older one is useless. */
	#questions = 0;
	#isAsking = false;
	#isAlive = true;

	/** Asks for the list of this filter. Gives it when it is the one that the person still wants. */
	async open(filter: Filter): Promise<Shown | undefined> {
		if (this.#wanted && queryOf(this.#wanted) !== queryOf(filter)) this.failures = 0;
		this.#wanted = filter;
		this.isOpening = true;
		const question = ++this.#questions;
		const list = await this.#ask(filter, question);
		if (question !== this.#questions || !this.#isAlive) return undefined;
		this.isOpening = false;
		if (list) {
			this.shown = this.latest = this.last = list;
			this.failures = 0;
		} else {
			// The rows from before belong to another filter.
			this.shown = this.latest = undefined;
			this.failures += 1;
			// The layout leaves the number of the whole list to this page.
			if (isWhole(filter) && this.#session.current) this.#attention.ask();
		}
		return list;
	}

	/** Whether this is the list that the page shows, or for which it waits. */
	isOpen(filter: Filter): boolean {
		return Boolean(this.#wanted && queryOf(this.#wanted) === queryOf(filter));
	}

	/** New numbers for the same list. After an answer that failed, only a person asks again. */
	async askAgain(): Promise<void> {
		if (!this.shown || this.#isAsking || this.isOpening) return;
		const question = ++this.#questions;
		const list = await this.#ask(this.shown.filter, question);
		if (!list || question !== this.#questions || !this.#isAlive) return;
		this.latest = this.last = list;
		// An empty list has no row that can move.
		if (!list.answer.row_count || !this.shown?.answer.row_count || !this.hasChanged)
			this.shown = list;
	}

	/** After an own change: the list of now takes the place of the open one. */
	async renew(): Promise<void> {
		if (!this.#wanted) return;
		if (!this.shown || this.isOpening) {
			await this.open(this.#wanted);
			return;
		}
		const question = ++this.#questions;
		const list = await this.#ask(this.shown.filter, question);
		if (list && question === this.#questions && this.#isAlive)
			this.shown = this.latest = this.last = list;
	}

	update() {
		this.shown = this.latest;
	}

	stop() {
		this.#isAlive = false;
	}

	async #ask(filter: Filter, question: number): Promise<Shown | undefined> {
		this.#isAsking = true;
		const { refusal, list } = await askFor(filter);
		if (question !== this.#questions) return undefined;
		this.#isAsking = false;
		// The sign-in page then takes the place of this one.
		if (refusal === 'signed_out' || refusal === 'forbidden') await this.#session.ask();
		else if (list && isWhole(filter) && this.#session.current)
			this.#attention.take(list.answer.counts.need_attention);
		return list;
	}
}

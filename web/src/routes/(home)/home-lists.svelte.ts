// The two lists of Home: asks again from time to time, and keeps the rows that the person has open.
import { onMount, untrack } from 'svelte';
import { type Machine, type VulnerabilityRow, refusalOf } from '#lib/api/client.js';
import {
	type FindingSummary,
	type VulnerabilityGroup,
	getFindingSummary
} from '#lib/api/finding-summary.js';
import { getAttentionStatus } from '#lib/attention.svelte.js';
import { getMachineStatus } from '#lib/machines.svelte.js';
import { getSessionStatus } from '#lib/session.svelte.js';
import { keyOf } from '../findings/findings-list.svelte.js';
import type { Choice } from './links';
import { withState } from './summary';

/** The page is for one minute, and a link opens the rest. */
export const MOST_ROWS = 5;
const ASK_EVERY_MS = 60_000;

/** A row of "Needs attention" with its group, which a collapsed row needs for its pages. */
export interface Row {
	group: VulnerabilityGroup['group'];
	row: VulnerabilityRow;
}

const rowsOf = ({ groups }: FindingSummary): Row[] =>
	groups.flatMap(({ group, rows }) => rows.map((row) => ({ group, row })));
export const idOf = ({ group, row }: Row): string => keyOf(row, group);

const isSameOrder = <T>(one: T[], other: T[], id: (row: T) => string) =>
	JSON.stringify(one.map(id)) === JSON.stringify(other.map(id));
const idOfMachine = ({ id }: Machine) => id;

/** NOTE: make it while a component starts, because it asks as long as this component is there. */
export class HomeLists {
	/** The last useful answer. It gives the numbers, and stays when a later question fails. */
	latest = $state.raw<FindingSummary>();
	/** The rows that the person opened or updated last. They decide the place of each row. */
	rows = $state.raw<Row[]>();
	machines = $state.raw<Machine[]>();
	/** What is open without a choice. It stays while only the order of the rows changes. */
	first = $state.raw<Choice>();
	isAsking = $state(false);
	isAskingMachines = $state(false);
	/** The tries for a first answer, which all failed. */
	failures = $state(0);
	machineFailures = $state(0);
	readonly #session = getSessionStatus();
	readonly #attention = getAttentionStatus();
	readonly #status = getMachineStatus();
	/** All rows that the last answer has. */
	readonly newest = $derived(this.latest ? rowsOf(this.latest) : []);
	readonly #newestRows = $derived(this.latest && this.newest.slice(0, MOST_ROWS));
	readonly #newestMachines = $derived(
		this.#status.latest && withState(this.#status.latest, 'to-check').slice(0, MOST_ROWS)
	);
	readonly hasChanged = $derived(
		Boolean(
			(this.rows && this.#newestRows && !isSameOrder(this.rows, this.#newestRows, idOf)) ||
			(this.machines &&
				this.#newestMachines &&
				!isSameOrder(this.machines, this.#newestMachines, idOfMachine))
		)
	);
	/** The number of the last question. An answer to an older one is useless. */
	#questions = 0;
	#isAlive = true;

	constructor() {
		$effect.pre(() => {
			const [rows, machines] = [this.#newestRows, this.#newestMachines];
			const hasFailed = this.failures > 0;
			untrack(() => this.#fill(rows, machines, hasFailed));
		});
		onMount(() => {
			this.ask();
			this.askForMachines();
			const timer = setInterval(this.#askAgain, ASK_EVERY_MS);
			document.addEventListener('visibilitychange', this.#askAgain);
			return () => {
				clearInterval(timer);
				document.removeEventListener('visibilitychange', this.#askAgain);
				this.#isAlive = false;
			};
		});
	}

	readonly ask = async (): Promise<void> => {
		if (this.isAsking) return;
		const isThere = await this.#renewNumbers();
		if (isThere === false && !this.latest) {
			this.failures += 1;
			// The layout leaves the number of the badge to this page.
			if (this.#session.current) this.#attention.ask();
		}
	};

	/** The layout asks for the list from time to time. This is for the first answer, and for a person who tries again. */
	readonly askForMachines = async (): Promise<void> => {
		if (this.isAskingMachines) return;
		this.isAskingMachines = true;
		await this.#askSession(refusalOf(await this.#status.ask()));
		if (!this.#isAlive) return;
		this.isAskingMachines = false;
		if (!this.#status.latest) this.machineFailures += 1;
	};

	/** The list of now takes the place of the open one. */
	update() {
		this.#take();
		this.first = this.#firstRow();
	}

	/** After an own change of a CVE, which stays open. */
	async renew(): Promise<void> {
		if (await this.#renewNumbers()) this.#take();
		else if (this.#isAlive) this.#attention.askAtOnce();
	}

	/** This person ended the Machine, so its row goes at once, and the Findings that it had. */
	async drop(id: string): Promise<void> {
		this.#status.drop(id);
		this.update();
		await Promise.all([this.renew(), this.#status.ask()]);
		if (this.#isAlive) this.update();
	}

	/** Rows that are there never move by themselves. */
	#fill(rows: Row[] | undefined, machines: Machine[] | undefined, hasFailed: boolean) {
		const isEmpty = !this.rows?.length && !this.machines?.length;
		if (rows && (!this.rows || isEmpty)) this.rows = rows;
		if (machines && (!this.machines || isEmpty)) this.machines = machines;
		// A Machine can be the first one only when the vulnerabilities are known.
		if (rows || hasFailed) this.first ??= this.#firstRow();
	}

	#take() {
		this.rows = this.#newestRows ?? this.rows;
		this.machines = this.#newestMachines ?? this.machines;
	}

	/** The first row with a detail. A collapsed one opens its CVEs in place, so it has none. */
	#firstRow(): Choice | undefined {
		const cve = this.rows?.find(({ row }) => row.vulnerability)?.row.vulnerability;
		if (cve) return { kind: 'cve', id: cve.id };
		const [machine] = this.machines ?? [];
		return machine && { kind: 'machine', id: machine.id };
	}

	/** `undefined` when a newer question took its place. */
	async #renewNumbers(): Promise<boolean | undefined> {
		const question = ++this.#questions;
		this.isAsking = true;
		const answer = await getFindingSummary();
		await this.#askSession(refusalOf(answer));
		if (question !== this.#questions || !this.#isAlive) return undefined;
		this.isAsking = false;
		if (!answer || !('data' in answer)) return false;
		this.latest = answer.data;
		if (this.#session.current) this.#attention.take(answer.data.counts.need_attention);
		return true;
	}

	/** The sign-in page then takes the place of this one. */
	async #askSession(refusal: string | undefined): Promise<void> {
		if (refusal === 'signed_out' || refusal === 'forbidden') await this.#session.ask();
	}

	/** After a first answer that failed, only a person asks again. */
	readonly #askAgain = () => {
		if (this.latest && document.visibilityState === 'visible') this.ask();
	};
}

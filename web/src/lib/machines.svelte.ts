// The last list of the Machines, which the sidebar and the page Machines share.
import { createContext } from 'svelte';
import {
	type Answer,
	type Machine,
	type MachineList,
	getMachines,
	refusalOf
} from './api/client.js';
import { needsCheck } from './needs-check.js';

/** The layout gives it to each page, so that the badge and the page never disagree. */
export const [getMachineStatus, setMachineStatus] = createContext<MachineStatus>();

/** ponytail: each page asks for the whole list, which is right for 1,000 Machines. Above this, give the number an operation of its own. */
export class MachineStatus {
	/** The last useful list. It stays when a later question fails. */
	latest = $state.raw<Machine[]>();
	readonly toCheck = $derived(this.latest?.filter(needsCheck).length ?? 0);
	#request: Promise<Answer<MachineList>> | undefined;
	/** Counts what makes an answer from before useless: the end of a session, and a change of this person. */
	#changes = 0;
	/** The question after the last change of this person. */
	#anew: Promise<Answer<MachineList>> | undefined;

	/** Asks one time also when several callers ask together, and gives each of them the answer. */
	ask(): Promise<Answer<MachineList>> {
		if (this.#request) return this.#request;
		const request = this.#ask().finally(() => {
			if (this.#request === request) this.#request = undefined;
		});
		this.#request = request;
		return request;
	}

	/** After a change: an answer that is on its way is from before it. Who waits for that one gets the new one too. */
	askAnew(): Promise<Answer<MachineList>> {
		this.#changes += 1;
		this.#request = undefined;
		this.#anew = this.ask();
		return this.#anew;
	}

	/** After this person removed a Machine, no list on the page has it, also when Infra gives no new one. */
	drop(id: string) {
		this.latest = this.latest?.filter((machine) => machine.id !== id);
		this.askAnew();
	}

	/** After an answer about a new Machine, no list on the page has its question, also when Infra gives no new one. */
	closeQuestion(id: string) {
		this.latest = this.latest?.map((machine) =>
			machine.id === id ? { ...machine, possible_replacement_of: null } : machine
		);
		this.askAnew();
	}

	/** Without a session, nobody may see a number. */
	forget() {
		this.#changes += 1;
		this.#request = this.#anew = undefined;
		this.latest = undefined;
	}

	async #ask(): Promise<Answer<MachineList>> {
		const changes = this.#changes;
		const answer = await getMachines();
		if (changes !== this.#changes) return this.#anew ?? answer;
		const refusal = refusalOf(answer);
		if (answer && 'data' in answer) this.latest = answer.data.machines;
		else if (refusal === 'signed_out' || refusal === 'forbidden') this.latest = undefined;
		return answer;
	}
}

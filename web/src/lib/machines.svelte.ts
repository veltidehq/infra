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
	/** Counts the sessions that ended: an answer from before is of another person. */
	#ended = 0;

	/** Asks one time also when several callers ask together, and gives each of them the answer. */
	ask(): Promise<Answer<MachineList>> {
		if (this.#request) return this.#request;
		const request = this.#ask().finally(() => {
			if (this.#request === request) this.#request = undefined;
		});
		this.#request = request;
		return request;
	}

	/** Without a session, nobody may see a number. */
	forget() {
		this.#ended += 1;
		this.#request = undefined;
		this.latest = undefined;
	}

	async #ask(): Promise<Answer<MachineList>> {
		const ended = this.#ended;
		const answer = await getMachines();
		if (ended !== this.#ended) return answer;
		const refusal = refusalOf(answer);
		if (answer && 'data' in answer) this.latest = answer.data.machines;
		else if (refusal === 'signed_out' || refusal === 'forbidden') this.latest = undefined;
		return answer;
	}
}

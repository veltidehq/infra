// What the page of a Machine and the frame around it tell each other.
import { createContext, tick } from 'svelte';
import type { Machine } from '#lib/api/client.js';
import { PAGE_TITLE, focusTitle, isControlFocused } from '#lib/shell/titles.js';

/** The layout gives it to the page, because the page that says "not found" takes the place of the whole frame. */
export const [getOpenMachine, setOpenMachine] = createContext<OpenMachine>();

export class OpenMachine {
	/** The ID in an address for which Infra has no Machine. */
	missing = $state<string>();
	/** While Infra revokes or removes the Machine, a list without it is no news. */
	isEnding = $state(false);
	/** The line that says when somebody revoked the Agent. */
	revokedLine = $state<HTMLElement>();
	/** Goes back to the list after the person removed the Machine. */
	readonly leave: (machine: Machine) => Promise<void>;

	constructor(leave: (machine: Machine) => Promise<void>) {
		this.leave = leave;
	}

	/** Infra has no such Machine. `wasOpen` says that the person already saw its page. */
	async lose(id: string, wasOpen: boolean) {
		const hadFocus = document.activeElement !== document.body;
		this.missing = id;
		await tick();
		if ((wasOpen || hadFocus) && !isControlFocused()) focusTitle(PAGE_TITLE);
	}
}

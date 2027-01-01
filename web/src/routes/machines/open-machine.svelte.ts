// What the page of a Machine and the frame around it tell each other.
import { createContext, tick } from 'svelte';
import type { Machine } from '#lib/api/client.js';
import type { Spoken } from '#lib/shell/SpokenWords.svelte';
import { DETAIL_TITLE, PAGE_TITLE, focusTitle, isControlFocused } from '#lib/shell/titles.js';

/** The layout gives it to the page, because the page that says "not found" takes the place of the whole frame. */
export const [getOpenMachine, setOpenMachine] = createContext<OpenMachine>();

export class OpenMachine {
	/** The ID in an address for which Infra has no Machine. */
	missing = $state<string>();
	/** While Infra revokes or removes the Machine, or takes an answer about it, a list without it is no news. */
	isEnding = $state(false);
	/** Infra gave no useful answer to Yes. Then a Machine that is gone possibly continues in the older record. */
	hasLostYes = $state(false);
	/** The line that says when somebody revoked the Agent. */
	revokedLine = $state<HTMLElement>();
	/** For a screen reader. The list has a region of its own, which a narrow window hides while a Machine is open. */
	spoken = $state.raw<Spoken>({ words: '', count: 0 });
	/** After the person ended the Machine: goes to the older one whose record continues, or else back to the list. */
	readonly leave: (machine: Machine, older?: Machine) => Promise<void>;

	constructor(leave: OpenMachine['leave']) {
		this.leave = leave;
	}

	say(words: string) {
		this.spoken = { words, count: this.spoken.count + 1 };
	}

	/** Infra has no such Machine. `wasOpen` says that the person already saw its page. */
	async lose(id: string, wasOpen: boolean) {
		const hadFocus = document.activeElement !== document.body;
		this.missing = id;
		await tick();
		// Home says it in the detail. The page Machines goes away, and then only the name of a page is there.
		if ((wasOpen || hadFocus) && !isControlFocused()) focusTitle(DETAIL_TITLE, PAGE_TITLE);
	}
}

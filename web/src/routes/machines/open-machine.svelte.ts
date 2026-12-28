// What the page of a Machine tells the frame around it.
import { createContext } from 'svelte';

/** The layout gives it to the page, because the page that says "not found" takes the place of the whole frame. */
export const [getOpenMachine, setOpenMachine] = createContext<OpenMachine>();

export class OpenMachine {
	/** The ID in an address for which Infra has no Machine. */
	missing = $state<string>();
}

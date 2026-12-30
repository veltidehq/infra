// The tabs of a Machine, as the end of their addresses.
export const TABS = ['', '/findings', '/updates'] as const;
export type Tab = (typeof TABS)[number];

/** The open tab, from the route. The Overview has no part of its own in the address. */
export const tabOf = (route: string | null): Tab =>
	TABS.find((tab) => tab && route?.endsWith(`[id]${tab}`)) ?? '';

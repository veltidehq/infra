// The tabs of a CVE, as the end of their addresses.
export const TABS = ['', '/machines', '/history'] as const;
export type Tab = (typeof TABS)[number];

/** The form has a tab only while it is open. */
export const ACCEPT = '/accept' as const;

/** The open tab, from the route. The Overview has no part of its own in the address. */
export const tabOf = (route: string | null): Tab | typeof ACCEPT =>
	([...TABS, ACCEPT] as const).find((tab) => tab && route?.endsWith(`[id]${tab}`)) ?? '';

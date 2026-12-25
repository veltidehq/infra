// Test that the page waits 5 s for each answer: the server ends each request before that.
import { afterEach, expect, test, vi } from 'vitest';
import { getHistoryPage, getSession, getSignInMethods, signIn, signOut } from './api/client';
import { ServerStatus } from './server-status.svelte';

afterEach(() => vi.restoreAllMocks());

test.each([
	['the session', getSession],
	['the state of sign-in', getSignInMethods],
	['a sign-in', () => signIn('')],
	['a sign-out', signOut],
	['the History', () => getHistoryPage(null)],
	['the state of the server', () => new ServerStatus().ask()]
])('%s has 5 s for its answer', async (_, ask) => {
	const limit = vi.spyOn(AbortSignal, 'timeout');
	// Without a server: Node refuses an address that has no host.
	await ask();
	expect(limit.mock.calls).toEqual([[5000]]);
});

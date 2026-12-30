// Test that the page waits 5 s for each answer: the server ends each request before that.
import { afterEach, expect, test, vi } from 'vitest';
import {
	continueRecord,
	createJoinProof,
	declineReplacement,
	getHistoryPage,
	getInventory,
	getJoinProofs,
	getMachines,
	getSession,
	getSignInMethods,
	getVulnerabilityData,
	removeMachine,
	revokeAgent,
	signIn,
	signOut,
	withdrawJoinProof
} from './api/client';
import { ServerStatus } from './server-status.svelte';

afterEach(() => vi.restoreAllMocks());

test.each([
	['the session', getSession],
	['the state of sign-in', getSignInMethods],
	['a sign-in', () => signIn('')],
	['a sign-out', signOut],
	['the History', () => getHistoryPage(null)],
	['the Vulnerability Data', getVulnerabilityData],
	['the proofs to join', getJoinProofs],
	['a new proof', () => createJoinProof('2026-03-17T09:12:00.000Z')],
	['a withdrawal', () => withdrawJoinProof('an-id')],
	['the Machines', getMachines],
	['an Inventory', () => getInventory('an-id')],
	['a revocation', () => revokeAgent('an-id')],
	['a removal', () => removeMachine('an-id')],
	['the answer Yes', () => continueRecord('an-id', 'another-id')],
	['the answer No', () => declineReplacement('an-id')],
	['the state of the server', () => new ServerStatus().ask()]
])('%s has 5 s for its answer', async (_, ask) => {
	const limit = vi.spyOn(AbortSignal, 'timeout');
	// Without a server: Node refuses an address that has no host.
	await ask();
	expect(limit.mock.calls).toEqual([[5000]]);
});

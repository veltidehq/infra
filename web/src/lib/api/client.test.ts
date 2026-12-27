// Test that the page takes only an answer with entries, proofs or Machines that it can show.
import { afterAll, expect, test, vi } from 'vitest';

let page: unknown;
// The client keeps the `fetch` and the `Request` of its creation, and Node refuses an address without a host.
vi.stubGlobal('fetch', async () => Response.json(page));
vi.stubGlobal(
	'Request',
	class extends Request {
		constructor(address: string, init?: RequestInit) {
			super(new URL(address, 'https://infra.test'), init);
		}
	}
);
const { createJoinProof, getHistoryPage, getJoinProofs, getMachines } = await import('./client');
afterAll(() => vi.unstubAllGlobals());

const entry = {
	id: '019b5000-0000-7000-8000-202603100912',
	occurred_at: '2026-03-10T09:12:00.000000Z',
	action: 'sign_in',
	person: 'local_account',
	result: 'done',
	refusal: null,
	is_limit_reached: false
};
const pageWith = (change: object) => ({
	history_entries: [entry, { ...entry, ...change }],
	next_cursor: null
});

test.each([
	['a change', pageWith({})],
	['a refusal', pageWith({ result: 'refused', refusal: 'a_later_code', is_limit_reached: true })],
	['a cursor', { ...pageWith({}), next_cursor: entry.id }],
	['no entry', { history_entries: [], next_cursor: null }]
])('the page takes %s', async (_, answer) => {
	page = answer;
	expect(await getHistoryPage(null)).toEqual({ data: answer });
});

test.each([
	['id', pageWith({ id: 1 })],
	['occurred_at', pageWith({ occurred_at: 'no time' })],
	['occurred_at that is no text', pageWith({ occurred_at: 1773133920000 })],
	['action', pageWith({ action: 'later' })],
	['person', pageWith({ person: 'later' })],
	['result', pageWith({ result: 'later' })],
	['refusal', pageWith({ refusal: undefined })],
	['is_limit_reached', pageWith({ is_limit_reached: 'false' })],
	['next_cursor', { ...pageWith({}), next_cursor: 25 }],
	['history_entries', { history_entries: entry, next_cursor: null }]
])('the page refuses an answer with a wrong %s', async (_, answer) => {
	page = answer;
	expect(await getHistoryPage(null)).toBeUndefined();
});

const proof = {
	id: '019b5000-0000-7000-8000-202603100912',
	kind: 'agent',
	created_at: '2026-03-10T09:12:00.000000Z',
	expires_at: '2026-03-17T09:12:00.000000Z',
	withdrawn_at: null,
	is_valid: true,
	machine_count: 0
};
const token = 'infra-agent.a.b';
const agent_address = 'infra.example:8443';

test('the page takes a list of proofs, and a new proof', async () => {
	page = { join_proofs: [proof, { ...proof, withdrawn_at: proof.created_at, is_valid: false }] };
	expect(await getJoinProofs()).toEqual({ data: page });
	page = { join_proof: proof, token, agent_address };
	expect(await createJoinProof(proof.expires_at)).toEqual({ data: page });
});

test.each([
	['id', { id: 1 }],
	['kind', { kind: 'reader' }],
	['created_at', { created_at: 'no time' }],
	['expires_at', { expires_at: null }],
	['withdrawn_at', { withdrawn_at: 'no time' }],
	['withdrawn_at that is absent', { withdrawn_at: undefined }],
	['is_valid', { is_valid: 'true' }],
	['machine_count', { machine_count: '3' }]
])('the page refuses a proof with a wrong %s', async (_, change) => {
	page = { join_proofs: [proof, { ...proof, ...change }] };
	expect(await getJoinProofs()).toBeUndefined();
	page = { join_proof: { ...proof, ...change }, token, agent_address };
	expect(await createJoinProof(proof.expires_at)).toBeUndefined();
});

test('the page refuses a list that is no list, and a new proof without itself or its address', async () => {
	page = { join_proofs: proof };
	expect(await getJoinProofs()).toBeUndefined();
	page = { join_proof: proof, agent_address };
	expect(await createJoinProof(proof.expires_at)).toBeUndefined();
	page = { join_proof: proof, token };
	expect(await createJoinProof(proof.expires_at)).toBeUndefined();
});

const machine = { id: proof.id, name: 'web-01', joined_at: '2026-03-10T09:12:00.000000Z' };

test('the page takes a list of Machines, also an empty one', async () => {
	for (const machines of [[], [machine]]) {
		page = { machines };
		expect(await getMachines()).toEqual({ data: page });
	}
});

test.each([
	['id', { machines: [machine, { ...machine, id: undefined }] }],
	['name', { machines: [machine, { ...machine, name: 1 }] }],
	['joined_at', { machines: [machine, { ...machine, joined_at: 'no time' }] }],
	['list', { machines: machine }]
])('the page refuses Machines with a wrong %s', async (_, answer) => {
	page = answer;
	expect(await getMachines()).toBeUndefined();
});

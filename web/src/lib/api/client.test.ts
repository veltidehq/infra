// Test that the page takes only an answer with entries that it can show.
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
const { getHistoryPage } = await import('./client');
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

// Calls of the server API, with the types of its contract.
import createClient from 'openapi-fetch';
import type { components, paths } from './generated/schema.js';

export type Session = components['schemas']['Session'];
export type SignInMethods = components['schemas']['SignInMethods'];
export type HistoryEntry = components['schemas']['HistoryEntry'];
export type HistoryPage = components['schemas']['HistoryPage'];

const ANSWER_LIMIT_MS = 5000;

const client = createClient<paths>({ cache: 'no-store' });

/** `waitSeconds` is there when the server says how long to wait. */
type Refusal = { refusal: string; waitSeconds?: number };
/** The data, or a refusal. An answer that is late, or that is not from Infra, is `undefined`. */
export type Answer<T> = { data: T } | Refusal | undefined;

type RawAnswer = {
	data?: unknown;
	error?: components['schemas']['Error'];
	response: Response;
};

async function ask<T>(
	question: (signal: AbortSignal) => Promise<RawAnswer>,
	isFromInfra: (data: unknown) => data is T
): Promise<Answer<T>> {
	try {
		const { data, error, response } = await question(AbortSignal.timeout(ANSWER_LIMIT_MS));
		if (isFromInfra(data)) return { data };
		const refusal = error?.error?.code;
		if (typeof refusal !== 'string') return undefined;
		const waitSeconds = Number(response.headers.get('retry-after'));
		return waitSeconds > 0 ? { refusal, waitSeconds } : { refusal };
	} catch {
		// No answer in time, or a page of a proxy in place of JSON.
		return undefined;
	}
}

const isObject = (data: unknown): data is Record<string, unknown> =>
	typeof data === 'object' && data !== null;

const isSession = (data: unknown): data is Session =>
	isObject(data) &&
	data.account === 'local' &&
	Array.isArray(data.roles) &&
	data.roles.every((role) => typeof role === 'string') &&
	typeof data.is_recent === 'boolean';

const isSignInMethods = (data: unknown): data is SignInMethods =>
	isObject(data) && (data.local_account === 'on' || data.local_account === 'no_password');

// Records, so that the types of the contract refuse a word that is missing here.
const actions: Record<HistoryEntry['action'], true> = {
	sign_in: true,
	sign_out: true,
	password_set: true
};
const people: Record<HistoryEntry['person'], true> = {
	local_account: true,
	host_command: true,
	not_signed_in: true
};
const isWordOf = (words: Record<string, true>, data: unknown) =>
	typeof data === 'string' && Object.hasOwn(words, data);
const isTextOrNull = (data: unknown) => data === null || typeof data === 'string';

const isHistoryEntry = (data: unknown): data is HistoryEntry =>
	isObject(data) &&
	typeof data.id === 'string' &&
	typeof data.occurred_at === 'string' &&
	!Number.isNaN(Date.parse(data.occurred_at)) &&
	isWordOf(actions, data.action) &&
	isWordOf(people, data.person) &&
	(data.result === 'done' || data.result === 'refused') &&
	isTextOrNull(data.refusal) &&
	typeof data.is_limit_reached === 'boolean';

const isHistoryPage = (data: unknown): data is HistoryPage =>
	isObject(data) &&
	Array.isArray(data.history_entries) &&
	data.history_entries.every(isHistoryEntry) &&
	isTextOrNull(data.next_cursor);

export function getSession(): Promise<Answer<Session>> {
	return ask((signal) => client.GET('/api/v1/sessions/current', { signal }), isSession);
}

export function getSignInMethods(): Promise<Answer<SignInMethods>> {
	return ask((signal) => client.GET('/api/v1/sign-in-methods', { signal }), isSignInMethods);
}

export function signIn(password: string): Promise<Answer<Session>> {
	const body = { password };
	return ask((signal) => client.POST('/api/v1/sessions', { body, signal }), isSession);
}

/** The entries after the one with the ID `cursor`. `null` asks for the newest ones. */
export function getHistoryPage(cursor: string | null): Promise<Answer<HistoryPage>> {
	const params = { query: cursor === null ? {} : { cursor } };
	return ask((signal) => client.GET('/api/v1/history-entries', { params, signal }), isHistoryPage);
}

/** Says whether the session is over, also when it already was. */
export async function signOut(): Promise<boolean> {
	try {
		const signal = AbortSignal.timeout(ANSWER_LIMIT_MS);
		const { response, error } = await client.DELETE('/api/v1/sessions/current', { signal });
		return response.status === 204 || error?.error?.code === 'signed_out';
	} catch {
		return false;
	}
}

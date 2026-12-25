// Calls of the server API, with the types of its contract.
import createClient from 'openapi-fetch';
import type { components, paths } from './generated/schema.js';

export type Session = components['schemas']['Session'];
export type SignInMethods = components['schemas']['SignInMethods'];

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

// Calls of the server API, with the types of its contract.
import createClient from 'openapi-fetch';
import type { components, paths } from './generated/schema.js';

export type Session = components['schemas']['Session'];
export type SignInMethods = components['schemas']['SignInMethods'];
export type HistoryEntry = components['schemas']['HistoryEntry'];
export type HistoryPage = components['schemas']['HistoryPage'];
export type Machine = components['schemas']['Machine'];
export type MachineList = components['schemas']['MachineList'];
export type JoinProof = components['schemas']['JoinProof'];
export type JoinProofList = components['schemas']['JoinProofList'];
/** Has the proof itself. NOTE: keep it only in the panel that shows it, never in a storage or an address. */
export type CreatedJoinProof = components['schemas']['CreatedJoinProof'];

const ANSWER_LIMIT_MS = 5000;

const client = createClient<paths>({ cache: 'no-store' });

/** `waitSeconds` is there when the server says how long to wait. */
type Refusal = { refusal: string; waitSeconds?: number };
/** The data, or a refusal. An answer that is late, or that is not from Infra, is `undefined`. */
export type Answer<T> = { data: T } | Refusal | undefined;

/** The code of a refusal. `undefined` for the data, and also when no useful answer came. */
export function refusalOf(answer: Answer<unknown>): string | undefined {
	return answer && 'refusal' in answer ? answer.refusal : undefined;
}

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
	password_set: true,
	join_proof_created: true,
	join_proof_withdrawn: true,
	server_identity_created: true,
	machine_joined: true
};
const people: Record<HistoryEntry['person'], true> = {
	local_account: true,
	host_command: true,
	not_signed_in: true,
	infra: true,
	agent: true
};
const isWordOf = (words: Record<string, true>, data: unknown) =>
	typeof data === 'string' && Object.hasOwn(words, data);
const isTextOrNull = (data: unknown) => data === null || typeof data === 'string';
const isTime = (data: unknown) => typeof data === 'string' && !Number.isNaN(Date.parse(data));

const isHistoryEntry = (data: unknown): data is HistoryEntry =>
	isObject(data) &&
	typeof data.id === 'string' &&
	isTime(data.occurred_at) &&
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

const isMachine = (data: unknown): data is Machine =>
	isObject(data) &&
	typeof data.id === 'string' &&
	typeof data.name === 'string' &&
	isTime(data.joined_at);

const isMachineList = (data: unknown): data is MachineList =>
	isObject(data) && Array.isArray(data.machines) && data.machines.every(isMachine);

const isJoinProof = (data: unknown): data is JoinProof =>
	isObject(data) &&
	typeof data.id === 'string' &&
	data.kind === 'agent' &&
	isTime(data.created_at) &&
	isTime(data.expires_at) &&
	(data.withdrawn_at === null || isTime(data.withdrawn_at)) &&
	typeof data.is_valid === 'boolean' &&
	Number.isInteger(data.machine_count);

const isJoinProofList = (data: unknown): data is JoinProofList =>
	isObject(data) && Array.isArray(data.join_proofs) && data.join_proofs.every(isJoinProof);

const isCreatedJoinProof = (data: unknown): data is CreatedJoinProof =>
	isObject(data) &&
	isJoinProof(data.join_proof) &&
	typeof data.token === 'string' &&
	typeof data.agent_address === 'string';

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

/** The first that joined first. */
export function getMachines(): Promise<Answer<MachineList>> {
	return ask((signal) => client.GET('/api/v1/machines', { signal }), isMachineList);
}

export function getJoinProofs(): Promise<Answer<JoinProofList>> {
	return ask((signal) => client.GET('/api/v1/join-proofs', { signal }), isJoinProofList);
}

/** `expires_at` is a time with `Z`. Without a useful answer, the proof is possibly there. */
export function createJoinProof(expires_at: string): Promise<Answer<CreatedJoinProof>> {
	const body = { expires_at };
	return ask((signal) => client.POST('/api/v1/join-proofs', { body, signal }), isCreatedJoinProof);
}

/** The data is `true` when the proof is not valid any more. */
export function withdrawJoinProof(id: string): Promise<Answer<true>> {
	const params = { path: { id } };
	return ask(
		async (signal) => {
			const answer = await client.DELETE('/api/v1/join-proofs/{id}', { params, signal });
			return { ...answer, data: answer.response.status === 204 };
		},
		(data) => data === true
	);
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

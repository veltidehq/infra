// Calls of the server API, with the types of its contract.
import createClient from 'openapi-fetch';
import {
	hasTexts,
	isListOf,
	isListOrNull,
	isObject,
	isTextOrNull,
	isTime,
	isWordOf
} from './checks.js';
import {
	isAssessment,
	isFindingPage,
	isFindingsByMachine,
	isFindingsByVulnerability,
	isMachineFindings,
	isMachineUpdates,
	isRestart,
	isVulnerabilityDescription,
	isVulnerabilityDetail,
	isVulnerabilityMachines
} from './finding-checks.js';
import { isVulnerabilityChanges } from './change-checks.js';
import type { components, paths } from './generated/schema.js';

export type Session = components['schemas']['Session'];
export type SignInMethods = components['schemas']['SignInMethods'];
export type HistoryEntry = components['schemas']['HistoryEntry'];
export type HistoryPage = components['schemas']['HistoryPage'];
export type Machine = components['schemas']['Machine'];
export type MachineList = components['schemas']['MachineList'];
/** What the last good report of a Machine says. NOTE: each text in it is from the Machine, so show it only as text. */
export type Inventory = components['schemas']['Inventory'];
export type Report = NonNullable<Inventory['report']>;
/** What the last evaluation says about a Machine. Only the state `assessed` says something about its vulnerabilities. */
export type Assessment = components['schemas']['Assessment'];
export type MachineFindings = components['schemas']['MachineFindings'];
export type PackageFindings = components['schemas']['PackageFindings'];
export type FindingGroup = components['schemas']['FindingGroup'];
export type Finding = components['schemas']['Finding'];
export type FindingPage = components['schemas']['FindingPage'];
export type MachineUpdates = components['schemas']['MachineUpdates'];
export type OfferedUpdate = components['schemas']['OfferedUpdate'];
/** The page Findings. NOTE: the name of a Machine and of a package is text of a Machine, so show it only as text. */
export type FindingsByVulnerability = components['schemas']['FindingsByVulnerability'];
export type FindingsByMachine = components['schemas']['FindingsByMachine'];
export type VulnerabilityRow = components['schemas']['VulnerabilityRow'];
export type VulnerabilityDetail = components['schemas']['VulnerabilityDetail'];
/** NOTE: its text is from the internet, so show it only as text. */
export type VulnerabilityDescription = components['schemas']['VulnerabilityDescription'];
export type VulnerabilityMachines = components['schemas']['VulnerabilityMachines'];
export type AffectedMachine = components['schemas']['AffectedMachine'];
export type VulnerabilityChanges = components['schemas']['VulnerabilityChanges'];
export type VulnerabilityChange = components['schemas']['VulnerabilityChange'];
export type Fixes = components['schemas']['Fixes'];
export type FindingQuestion = NonNullable<
	paths['/api/v1/findings/by-vulnerability']['get']['parameters']['query']
>;
/** The states of the ended Findings that a Machine can have. */
export type EndedOnMachine = 'fixed' | 'confirmed' | 'closed';
export type VulnerabilityData = components['schemas']['VulnerabilityData'];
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
	machine_joined: true,
	agent_revoked: true,
	machine_removed: true,
	identity_conflict: true,
	record_continued: true,
	replacement_declined: true
};
const people: Record<HistoryEntry['person'], true> = {
	local_account: true,
	host_command: true,
	not_signed_in: true,
	infra: true,
	agent: true
};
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
	isTime(data.joined_at) &&
	(data.last_reported_at === null || isTime(data.last_reported_at)) &&
	(data.seconds_since_report === null || Number.isInteger(data.seconds_since_report)) &&
	typeof data.is_reporting === 'boolean' &&
	(data.revoked_at === null || isTime(data.revoked_at)) &&
	(data.conflict_since === null || isTime(data.conflict_since)) &&
	isTextOrNull(data.possible_replacement_of) &&
	isAssessment(data.assessment);

const isMachineList = (data: unknown): data is MachineList =>
	isObject(data) && Array.isArray(data.machines) && data.machines.every(isMachine);

const clouds: Record<NonNullable<Report['managed_node']>, true> = {
	eks: true,
	aks: true,
	gke: true,
	other: true
};
const cannotUpdate: Record<NonNullable<Report['cannot_update']>, true> = {
	image_based: true,
	unsupported_system: true
};
const parts: Record<Report['gaps'][number]['part'], true> = {
	next_kernel: true,
	services: true,
	packages: true,
	updates: true,
	snaps: true,
	old_versions: true
};
const partReasons: Record<Report['gaps'][number]['reason'], true> = {
	failed: true,
	no_package_lists: true,
	no_systemd: true,
	unsupported_system: true,
	own_choice: true,
	no_boot_menu: true,
	other: true
};
const notAssessed: Record<Report['not_assessed'][number]['reason'], true> = {
	snap: true,
	other_source: true,
	unknown_source: true,
	unsupported_system: true
};

const isPackage = (data: unknown) =>
	hasTexts(data, 'name', 'version', 'architecture', 'source') &&
	isTextOrNull(data.module_stream) &&
	Array.isArray(data.origins) &&
	data.origins.every((origin) => typeof origin === 'string') &&
	typeof data.is_held === 'boolean' &&
	isTextOrNull(data.offered_version) &&
	(data.not_assessed === null || isWordOf(notAssessed, data.not_assessed));

const isReport = (data: unknown): data is Report =>
	hasTexts(data, 'agent_version', 'boot_id', 'running_kernel') &&
	isTime(data.reported_at) &&
	hasTexts(data.system, 'id', 'version', 'name', 'architecture') &&
	typeof data.system.is_image_based === 'boolean' &&
	isTextOrNull(data.next_kernel) &&
	isListOf((one) => typeof one === 'string', data.other_kernels) &&
	Number.isInteger(data.virtual_machines) &&
	(data.managed_node === null || isWordOf(clouds, data.managed_node)) &&
	isTextOrNull(data.repository_version) &&
	(data.cannot_update === null || isWordOf(cannotUpdate, data.cannot_update)) &&
	isListOrNull((one) => hasTexts(one, 'name', 'state', 'sub_state'), data.services) &&
	isListOrNull(isPackage, data.packages) &&
	isListOrNull((one) => hasTexts(one, 'name', 'version'), data.snaps) &&
	isListOrNull(
		(one) =>
			hasTexts(one, 'package', 'architecture') &&
			isTextOrNull(one.version) &&
			isRestart(one.restart),
		data.old_versions
	) &&
	Array.isArray(data.gaps) &&
	data.gaps.every(
		(gap) => isObject(gap) && isWordOf(parts, gap.part) && isWordOf(partReasons, gap.reason)
	) &&
	Array.isArray(data.not_assessed) &&
	data.not_assessed.every(
		(one) => isObject(one) && isWordOf(notAssessed, one.reason) && Number.isInteger(one.count)
	);

const isInventory = (data: unknown): data is Inventory =>
	isObject(data) && (data.report === null || isReport(data.report));

const checkResults: Record<NonNullable<VulnerabilityData['last_check']>['result'], true> = {
	activated: true,
	current: true,
	wrong_checksum: true,
	incomplete: true,
	from_the_future: true,
	older: true,
	unusable: true,
	no_space: true,
	unreachable: true,
	address_refused: true,
	failed: true
};
const isActiveData = (data: unknown) =>
	isObject(data) &&
	isTime(data.published_at) &&
	Number.isInteger(data.seconds_since_publication) &&
	typeof data.is_old === 'boolean' &&
	typeof data.has_files === 'boolean';
const isLastCheck = (data: unknown) =>
	isObject(data) && isTime(data.ended_at) && isWordOf(checkResults, data.result);
/** NOTE: a field that is missing is no `null`. Else a wrong answer would say that there is no data. */
const isVulnerabilityData = (data: unknown): data is VulnerabilityData =>
	isObject(data) &&
	typeof data.source === 'string' &&
	(data.active === null || isActiveData(data.active)) &&
	(data.last_check === null || isLastCheck(data.last_check));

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

export function getInventory(id: string): Promise<Answer<Inventory>> {
	const params = { path: { id } };
	return ask(
		(signal) => client.GET('/api/v1/machines/{id}/inventory', { params, signal }),
		isInventory
	);
}

/** Without a state, the ones that the Machine has now. */
export function getMachineFindings(
	id: string,
	state?: EndedOnMachine
): Promise<Answer<MachineFindings>> {
	const params = { path: { id }, query: state && { state } };
	return ask(
		(signal) => client.GET('/api/v1/machines/{id}/findings', { params, signal }),
		isMachineFindings
	);
}

export function getMachineUpdates(id: string): Promise<Answer<MachineUpdates>> {
	const params = { path: { id } };
	return ask(
		(signal) => client.GET('/api/v1/machines/{id}/updates', { params, signal }),
		isMachineUpdates
	);
}

const withCursor = (cursor: string | null) => (cursor === null ? {} : { cursor });

/** The Findings of one package in one group, after the ones of `cursor`. `null` asks for the first ones. */
export function getFindingPage(
	id: string,
	source_package: string,
	group: FindingGroup,
	cursor: string | null,
	state?: EndedOnMachine
): Promise<Answer<FindingPage>> {
	const query = { source_package, group, ...(state && { state }), ...withCursor(cursor) };
	const params = { path: { id }, query };
	return ask(
		(signal) => client.GET('/api/v1/machines/{id}/findings/page', { params, signal }),
		isFindingPage
	);
}

/** The Findings that one offered update closes. */
export function getUpdateFindingPage(
	id: string,
	{ name, architecture }: Pick<OfferedUpdate, 'name' | 'architecture'>,
	cursor: string | null
): Promise<Answer<FindingPage>> {
	const params = { path: { id }, query: { name, architecture, ...withCursor(cursor) } };
	return ask(
		(signal) => client.GET('/api/v1/machines/{id}/updates/findings', { params, signal }),
		isFindingPage
	);
}

export function getFindingsByVulnerability(
	query: FindingQuestion
): Promise<Answer<FindingsByVulnerability>> {
	return ask(
		(signal) => client.GET('/api/v1/findings/by-vulnerability', { params: { query }, signal }),
		isFindingsByVulnerability
	);
}

export function getFindingsByMachine(
	query: Omit<FindingQuestion, 'group' | 'source_package'>
): Promise<Answer<FindingsByMachine>> {
	return ask(
		(signal) => client.GET('/api/v1/findings/by-machine', { params: { query }, signal }),
		isFindingsByMachine
	);
}

export function getVulnerability(id: string): Promise<Answer<VulnerabilityDetail>> {
	const params = { path: { id } };
	return ask(
		(signal) => client.GET('/api/v1/vulnerabilities/{id}', { params, signal }),
		isVulnerabilityDetail
	);
}

export function getVulnerabilityDescription(id: string): Promise<Answer<VulnerabilityDescription>> {
	const params = { path: { id } };
	return ask(
		(signal) => client.GET('/api/v1/vulnerabilities/{id}/description', { params, signal }),
		isVulnerabilityDescription
	);
}

export function getVulnerabilityMachines(id: string): Promise<Answer<VulnerabilityMachines>> {
	const params = { path: { id } };
	return ask(
		(signal) => client.GET('/api/v1/vulnerabilities/{id}/machines', { params, signal }),
		isVulnerabilityMachines
	);
}

/** The changes after the one with the ID `cursor`. `null` asks for the newest ones. */
export function getVulnerabilityChanges(
	id: string,
	cursor: string | null
): Promise<Answer<VulnerabilityChanges>> {
	const params = { path: { id }, query: withCursor(cursor) };
	return ask(
		(signal) => client.GET('/api/v1/vulnerabilities/{id}/changes', { params, signal }),
		isVulnerabilityChanges
	);
}

export function getVulnerabilityData(): Promise<Answer<VulnerabilityData>> {
	return ask((signal) => client.GET('/api/v1/vulnerability-data', { signal }), isVulnerabilityData);
}

export function getJoinProofs(): Promise<Answer<JoinProofList>> {
	return ask((signal) => client.GET('/api/v1/join-proofs', { signal }), isJoinProofList);
}

/** `expires_at` is a time with `Z`. Without a useful answer, the proof is possibly there. */
export function createJoinProof(expires_at: string): Promise<Answer<CreatedJoinProof>> {
	const body = { expires_at };
	return ask((signal) => client.POST('/api/v1/join-proofs', { body, signal }), isCreatedJoinProof);
}

/** The data is `true` when Infra did it now or before. */
function askToEnd(question: (signal: AbortSignal) => Promise<RawAnswer>): Promise<Answer<true>> {
	return ask(
		async (signal) => {
			const answer = await question(signal);
			return { ...answer, data: answer.response.status === 204 };
		},
		(data) => data === true
	);
}

export function withdrawJoinProof(id: string): Promise<Answer<true>> {
	const params = { path: { id } };
	return askToEnd((signal) => client.DELETE('/api/v1/join-proofs/{id}', { params, signal }));
}

export function revokeAgent(id: string): Promise<Answer<true>> {
	const params = { path: { id } };
	return askToEnd((signal) => client.DELETE('/api/v1/machines/{id}/identity', { params, signal }));
}

export function removeMachine(id: string): Promise<Answer<true>> {
	const params = { path: { id } };
	return askToEnd((signal) => client.DELETE('/api/v1/machines/{id}', { params, signal }));
}

/** Yes: the new Machine `id` is the older one `machine_id`. */
export function continueRecord(id: string, machine_id: string): Promise<Answer<true>> {
	const [params, body] = [{ path: { id } }, { machine_id }];
	return askToEnd((signal) =>
		client.POST('/api/v1/machines/{id}/replacement', { params, body, signal })
	);
}

/** No: the Machine `id` is a new one, and Infra never asks again. */
export function declineReplacement(id: string): Promise<Answer<true>> {
	const params = { path: { id } };
	return askToEnd((signal) =>
		client.DELETE('/api/v1/machines/{id}/replacement', { params, signal })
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

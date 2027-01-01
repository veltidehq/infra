// The statuses and the codes that the pretend server gives, for the comparison with `api/openapi.yaml`.
type Refusal = { status: number; code: string; from: readonly string[] };

const SIGN_IN = 'POST /api/v1/sessions';
const SESSION = 'GET /api/v1/sessions/current';
const SIGN_OUT = 'DELETE /api/v1/sessions/current';
const METHODS = 'GET /api/v1/sign-in-methods';
const HISTORY = 'GET /api/v1/history-entries';
const DATA = 'GET /api/v1/vulnerability-data';
const PROOFS = 'GET /api/v1/join-proofs';
const CREATE_PROOF = 'POST /api/v1/join-proofs';
const WITHDRAW_PROOF = 'DELETE /api/v1/join-proofs/{id}';
const JOINING = [PROOFS, CREATE_PROOF, WITHDRAW_PROOF];
const MACHINES = 'GET /api/v1/machines';
const INVENTORY = 'GET /api/v1/machines/{id}/inventory';
const FINDINGS = 'GET /api/v1/machines/{id}/findings';
const FINDING_PAGE = 'GET /api/v1/machines/{id}/findings/page';
const UPDATES = 'GET /api/v1/machines/{id}/updates';
const UPDATE_PAGE = 'GET /api/v1/machines/{id}/updates/findings';
const BY_VULNERABILITY = 'GET /api/v1/findings/by-vulnerability';
const SUMMARY = 'GET /api/v1/findings/summary';
const BY_MACHINE = 'GET /api/v1/findings/by-machine';
const VULNERABILITY = 'GET /api/v1/vulnerabilities/{id}';
const DESCRIPTION = 'GET /api/v1/vulnerabilities/{id}/description';
const AFFECTED = 'GET /api/v1/vulnerabilities/{id}/machines';
const CHANGES_OF_ONE = 'GET /api/v1/vulnerabilities/{id}/changes';
const ACCEPT = 'POST /api/v1/vulnerabilities/{id}/acceptances';
const END = 'DELETE /api/v1/vulnerabilities/{id}/acceptances/{acceptance}';
const RISK_SETTINGS = 'GET /api/v1/settings/accepted-risks';
const CHANGE_LIMIT = 'PUT /api/v1/settings/accepted-risks';
/** What only an accepted risk needs. */
const RISKS = [ACCEPT, END, RISK_SETTINGS, CHANGE_LIMIT];
/** What the tabs of one CVE ask for. */
const ONE = [VULNERABILITY, DESCRIPTION, AFFECTED, CHANGES_OF_ONE];
/** What the page Findings and Home ask for. The badge asks for the first one. */
const BROWSE = [BY_VULNERABILITY, BY_MACHINE, SUMMARY, ...ONE];
/** What the tabs of one Machine ask for. */
const TABS = [INVENTORY, FINDINGS, FINDING_PAGE, UPDATES, UPDATE_PAGE];
const REVOKE = 'DELETE /api/v1/machines/{id}/identity';
const REMOVE = 'DELETE /api/v1/machines/{id}';
const YES = 'POST /api/v1/machines/{id}/replacement';
const NO = 'DELETE /api/v1/machines/{id}/replacement';
/** The changes of one Machine. */
const CHANGES = [REVOKE, REMOVE, YES, NO];

/** The status of each operation that did what the request asked. */
export const done = {
	[METHODS]: 200,
	[SIGN_IN]: 201,
	[SESSION]: 200,
	[SIGN_OUT]: 204,
	[HISTORY]: 200,
	[DATA]: 200,
	[PROOFS]: 200,
	[CREATE_PROOF]: 201,
	[WITHDRAW_PROOF]: 204,
	[MACHINES]: 200,
	[INVENTORY]: 200,
	[FINDINGS]: 200,
	[FINDING_PAGE]: 200,
	[UPDATES]: 200,
	[UPDATE_PAGE]: 200,
	[BY_VULNERABILITY]: 200,
	[BY_MACHINE]: 200,
	[SUMMARY]: 200,
	[VULNERABILITY]: 200,
	[DESCRIPTION]: 200,
	[AFFECTED]: 200,
	[CHANGES_OF_ONE]: 200,
	[ACCEPT]: 200,
	[END]: 204,
	[RISK_SETTINGS]: 200,
	[CHANGE_LIMIT]: 204,
	[REVOKE]: 204,
	[REMOVE]: 204,
	[YES]: 204,
	[NO]: 204
} as const;

/** Each refusal, and the operations `from` which the browser tests get it. */
export const refusals = {
	databaseDown: {
		status: 503,
		code: 'not_ready',
		from: [
			METHODS,
			SIGN_IN,
			SESSION,
			SIGN_OUT,
			HISTORY,
			DATA,
			...JOINING,
			MACHINES,
			...BROWSE,
			...TABS,
			...CHANGES,
			...RISKS
		]
	},
	signedOut: {
		status: 401,
		code: 'signed_out',
		from: [
			...[SESSION, SIGN_OUT, HISTORY, DATA, ...JOINING, MACHINES],
			...[...BROWSE, ...TABS, ...CHANGES, ...RISKS]
		]
	},
	signInRefused: { status: 401, code: 'sign_in_refused', from: [SIGN_IN] },
	tooManyAttempts: { status: 429, code: 'too_many_attempts', from: [SIGN_IN] },
	wrongOrigin: { status: 403, code: 'wrong_origin', from: [SIGN_IN, ACCEPT, CHANGE_LIMIT] },
	invalidRequest: {
		status: 400,
		code: 'invalid_request',
		from: [SIGN_IN, HISTORY, CREATE_PROOF, CHANGES_OF_ONE, CHANGE_LIMIT]
	},
	forbidden: {
		status: 403,
		code: 'forbidden',
		from: [DATA, ...JOINING, MACHINES, ...BROWSE, ...TABS, ...CHANGES, ...RISKS]
	},
	invalidFilter: {
		status: 400,
		code: 'invalid_request',
		from: [BY_VULNERABILITY, BY_MACHINE, SUMMARY]
	},
	noVulnerability: { status: 404, code: 'not_found', from: [...ONE, ACCEPT] },
	noAcceptance: { status: 404, code: 'not_found', from: [END] },
	noMachine: { status: 404, code: 'not_found', from: [...TABS, ...CHANGES] },
	notOpen: { status: 409, code: 'replacement_not_open', from: [YES] },
	signInTooOld: { status: 403, code: 'sign_in_too_old', from: [CREATE_PROOF, WITHDRAW_PROOF] },
	endNotPermitted: { status: 400, code: 'end_not_permitted', from: [CREATE_PROOF] },
	invalidAcceptance: { status: 400, code: 'invalid_request', from: [ACCEPT] },
	dayNotPermitted: { status: 400, code: 'end_not_permitted', from: [ACCEPT] }
} as const satisfies Record<string, Refusal>;

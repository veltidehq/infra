// The statuses and the codes that the pretend server gives, for the comparison with `api/openapi.yaml`.
type Refusal = { status: number; code: string; from: readonly string[] };

const SIGN_IN = 'POST /api/v1/sessions';
const SESSION = 'GET /api/v1/sessions/current';
const SIGN_OUT = 'DELETE /api/v1/sessions/current';
const METHODS = 'GET /api/v1/sign-in-methods';
const HISTORY = 'GET /api/v1/history-entries';
const PROOFS = 'GET /api/v1/join-proofs';
const CREATE_PROOF = 'POST /api/v1/join-proofs';
const WITHDRAW_PROOF = 'DELETE /api/v1/join-proofs/{id}';
const JOINING = [PROOFS, CREATE_PROOF, WITHDRAW_PROOF];
const MACHINES = 'GET /api/v1/machines';
const INVENTORY = 'GET /api/v1/machines/{id}/inventory';
const REVOKE = 'DELETE /api/v1/machines/{id}/identity';
const REMOVE = 'DELETE /api/v1/machines/{id}';
const ENDS = [REVOKE, REMOVE];

/** The status of each operation that did what the request asked. */
export const done = {
	[METHODS]: 200,
	[SIGN_IN]: 201,
	[SESSION]: 200,
	[SIGN_OUT]: 204,
	[HISTORY]: 200,
	[PROOFS]: 200,
	[CREATE_PROOF]: 201,
	[WITHDRAW_PROOF]: 204,
	[MACHINES]: 200,
	[INVENTORY]: 200,
	[REVOKE]: 204,
	[REMOVE]: 204
} as const;

/** Each refusal, and the operations `from` which the browser tests get it. */
export const refusals = {
	databaseDown: {
		status: 503,
		code: 'not_ready',
		from: [METHODS, SIGN_IN, SESSION, SIGN_OUT, HISTORY, ...JOINING, MACHINES, INVENTORY, ...ENDS]
	},
	signedOut: {
		status: 401,
		code: 'signed_out',
		from: [SESSION, SIGN_OUT, HISTORY, ...JOINING, MACHINES, INVENTORY, ...ENDS]
	},
	signInRefused: { status: 401, code: 'sign_in_refused', from: [SIGN_IN] },
	tooManyAttempts: { status: 429, code: 'too_many_attempts', from: [SIGN_IN] },
	wrongOrigin: { status: 403, code: 'wrong_origin', from: [SIGN_IN] },
	invalidRequest: { status: 400, code: 'invalid_request', from: [SIGN_IN, HISTORY, CREATE_PROOF] },
	forbidden: { status: 403, code: 'forbidden', from: [...JOINING, MACHINES, INVENTORY, ...ENDS] },
	noMachine: { status: 404, code: 'not_found', from: [INVENTORY, ...ENDS] },
	signInTooOld: { status: 403, code: 'sign_in_too_old', from: [CREATE_PROOF, WITHDRAW_PROOF] },
	endNotPermitted: { status: 400, code: 'end_not_permitted', from: [CREATE_PROOF] }
} as const satisfies Record<string, Refusal>;

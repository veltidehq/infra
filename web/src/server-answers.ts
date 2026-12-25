// The statuses and the codes that the pretend server gives, for the comparison with `api/openapi.yaml`.
type Refusal = { status: number; code: string; from: readonly string[] };

const SIGN_IN = 'POST /api/v1/sessions';
const SESSION = 'GET /api/v1/sessions/current';
const SIGN_OUT = 'DELETE /api/v1/sessions/current';
const METHODS = 'GET /api/v1/sign-in-methods';
const HISTORY = 'GET /api/v1/history-entries';

/** The status of each operation that did what the request asked. */
export const done = {
	[METHODS]: 200,
	[SIGN_IN]: 201,
	[SESSION]: 200,
	[SIGN_OUT]: 204,
	[HISTORY]: 200
} as const;

/** Each refusal, and the operations `from` which the browser tests get it. */
export const refusals = {
	databaseDown: {
		status: 503,
		code: 'not_ready',
		from: [METHODS, SIGN_IN, SESSION, SIGN_OUT, HISTORY]
	},
	signedOut: { status: 401, code: 'signed_out', from: [SESSION, SIGN_OUT, HISTORY] },
	signInRefused: { status: 401, code: 'sign_in_refused', from: [SIGN_IN] },
	tooManyAttempts: { status: 429, code: 'too_many_attempts', from: [SIGN_IN] },
	wrongOrigin: { status: 403, code: 'wrong_origin', from: [SIGN_IN] },
	invalidRequest: { status: 400, code: 'invalid_request', from: [SIGN_IN, HISTORY] }
} as const satisfies Record<string, Refusal>;

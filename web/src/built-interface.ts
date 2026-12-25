// Opens the built interface with a pretend server, for the browser tests.
import { type Locator, type Page, type Route, expect, test as base } from '@playwright/test';
import type { components } from '#lib/api/generated/schema.js';

export { expect };

// NOTE: https, because the browser refuses a cookie with the prefix `__Host-` at an http address.
const ORIGIN = 'https://infra.test';
const SESSION_COOKIE = { name: '__Host-infra-session', value: 'the-value-of-the-session' };
/** The only password with which the fake server signs somebody in. */
export const PASSWORD = 'the-password-of-the-test';

export type Answer = (route: Route) => Promise<void>;

// NOTE: the types of the contract, so that a change of `api/openapi.yaml` fails the check of this fake server.
type Schemas = components['schemas'];
/** What `GET /api/v1/sessions/current` says about the local account. */
type Session = Schemas['Session'];
export const administrator: Session = {
	account: 'local',
	roles: ['administrator'],
	is_recent: true
};

// TODO: Build takes this type from the contract (`Schemas`), as the other ones, when the contract has it.
/** One entry of `GET /api/v1/history-entries`. */
export type HistoryEntry = {
	id: string;
	occurred_at: string;
	action: 'sign_in' | 'sign_out' | 'password_set';
	person: 'local_account' | 'host_command' | 'not_signed_in';
	result: 'done' | 'refused';
	refusal: string | null;
	is_limit_reached: boolean;
};
const PAGE_SIZE = 25;

/** An entry at `time`, which is in UTC with microseconds, as the real server gives it. With a `refusal`, the request was refused. */
export function historyEntry(
	time: string,
	action: HistoryEntry['action'],
	person: HistoryEntry['person'],
	refusal: string | null = null,
	is_limit_reached = false
): HistoryEntry {
	const id = `019b5000-0000-7000-8000-${time.replace(/\D/g, '').slice(0, 12)}`;
	const result = refusal === null ? 'done' : 'refused';
	return { id, occurred_at: time, action, person, result, refusal, is_limit_reached };
}

/** `count` sign-ins, the newest first: one for each hour back from 10 March 2026, 09:12 UTC. */
export function historyEntries(count: number): HistoryEntry[] {
	const newest = Date.UTC(2026, 2, 10, 9, 12);
	const time = (number: number) => new Date(newest - number * 3_600_000).toISOString();
	return Array.from({ length: count }, (_, number) =>
		historyEntry(time(number).replace('Z', '000Z'), 'sign_in', 'local_account')
	);
}

const noStore = { 'cache-control': 'no-store' };

const refusal = (status: number, code: string, message: string): Answer => {
	const json = { error: { code, message, details: {} } } satisfies Schemas['Error'];
	return (route) => route.fulfill({ status, json });
};

export const answers = {
	ready: (route) => route.fulfill({ json: { status: 'ready' } }),
	databaseDown: refusal(503, 'not_ready', 'The database does not answer.'),
	otherProgram: (route) => route.fulfill({ status: 503, json: { error: { code: 'busy' } } }),
	badGateway: (route) =>
		route.fulfill({ status: 502, contentType: 'text/html', body: '<h1>Bad Gateway</h1>' }),
	proxyPage: (route) => route.fulfill({ contentType: 'text/html', body: '<h1>Sign in</h1>' }),
	networkError: (route) => route.abort('connectionrefused'),
	/** A proxy with a sign-in of its own. Its 401 says nothing about the session of Infra. */
	proxyRefusal: (route) =>
		route.fulfill({ status: 401, contentType: 'text/html', body: '<h1>Sign in</h1>' }),
	silence: () => Promise.resolve(),
	signedOut: refusal(401, 'signed_out', 'Sign in to use Infra.'),
	// The page must show its own sentence, so this one is not for a person.
	signInRefused: refusal(401, 'sign_in_refused', 'message-of-the-server'),
	wrongOrigin: refusal(403, 'wrong_origin', 'message-of-the-server'),
	invalidRequest: refusal(400, 'invalid_request', 'message-of-the-server'),
	notFound: refusal(404, 'not_found', 'This address does not exist.')
} satisfies Record<string, Answer>;

/** Keeps `answer` back until `release`. */
export function hold(answer: Answer) {
	let release = () => {};
	const released = new Promise<void>((resolve) => (release = resolve));
	const held: Answer = async (route) => {
		await released;
		await answer(route);
	};
	return { answer: held, release };
}

/** A person can see and read it. `toBeVisible` also passes for a box of 1 px, and below another element. */
export async function expectSeen(locator: Locator) {
	await expect(locator).toBeVisible();
	const isSeen = (element: Element) => {
		const { x, y, width, height } = element.getBoundingClientRect();
		const top = document.elementFromPoint(x + width / 2, y + height / 2);
		return width >= 20 && height >= 10 && element.contains(top);
	};
	await expect.poll(() => locator.evaluate(isSeen), `a person sees ${locator}`).toBe(true);
}

/** How many buttons have the lime of the main action. */
export async function countLimeButtons(page: Page): Promise<number> {
	return page.getByRole('button').evaluateAll((buttons) => {
		const probe = document.body.appendChild(document.createElement('i'));
		probe.style.backgroundColor = 'var(--lime)';
		const lime = getComputedStyle(probe).backgroundColor;
		probe.remove();
		return buttons.filter((button) => getComputedStyle(button).backgroundColor === lime).length;
	});
}

/** The refusal during a block, with the seconds that the real server puts in `Retry-After`. A proxy can remove them. */
export function tooManyAttempts(seconds?: number): Answer {
	const error = { code: 'too_many_attempts', message: 'message-of-the-server', details: {} };
	const headers = seconds === undefined ? noStore : { ...noStore, 'retry-after': String(seconds) };
	return (route) => route.fulfill({ status: 429, json: { error }, headers });
}

/**
 * The server of Infra as the page sees it: the built files, an answer to /readyz that a test can
 * change, and the local account. Each test starts with the session of the administrator.
 */
export class Server {
	answer: Answer = answers.ready;
	asked = 0;
	/** The session of the browser; without one, the server refuses as the real one does. */
	session: Session | undefined = { ...administrator };
	/** `no_password` until somebody ran `infra-server set-password`. */
	localAccount: Schemas['SignInMethods']['local_account'] = 'on';
	/** How many times the page asked for the session, and for the state of sign-in. */
	sessionAsked = 0;
	methodsAsked = 0;
	/** The password of each sign-in that the page sent, also without success. */
	signIns: string[] = [];
	/** How many times the page asked to end the session, also without success. */
	signOuts = 0;
	/** Each of these takes the place of the answer of one operation. */
	sessionAnswer: Answer | undefined;
	methodsAnswer: Answer | undefined;
	signInAnswer: Answer | undefined;
	signOutAnswer: Answer | undefined;
	historyAnswer: Answer | undefined;
	/** The entries of the History, the newest first. More than one page, so each test sees the link to the next one. */
	history: HistoryEntry[] = historyEntries(30);
	/** The cursor of each question for entries. `null` asks for the newest ones. */
	historyAsked: (string | null)[] = [];

	async handle(route: Route): Promise<void> {
		const { origin, pathname } = new URL(route.request().url());
		expect(origin, 'the page asks only its own server').toBe(ORIGIN);
		if (pathname === '/readyz') {
			this.asked += 1;
			return this.answer(route);
		}
		if (pathname === '/api' || pathname.startsWith('/api/')) return this.#api(route);
		const isFile = pathname.startsWith('/_app/') || pathname === '/theme.js';
		return route.fulfill({ path: `build${isFile ? pathname : '/index.html'}` });
	}

	/** The operations, with the checks of the real server in the same order. */
	async #api(route: Route): Promise<void> {
		const request = route.request();
		const operation = `${request.method()} ${new URL(request.url()).pathname}`;
		if (request.method() !== 'GET') {
			expect(request.headers().origin, 'the real server refuses another origin').toBe(ORIGIN);
		}
		const cookies = (await request.allHeaders()).cookie?.split('; ') ?? [];
		// Without the cookie nobody is signed in, also when the test has a session.
		const hasCookie = cookies.includes(`${SESSION_COOKIE.name}=${SESSION_COOKIE.value}`);
		const session = hasCookie ? this.session : undefined;
		switch (operation) {
			case 'GET /api/v1/sign-in-methods': {
				this.methodsAsked += 1;
				const state = { local_account: this.localAccount } satisfies Schemas['SignInMethods'];
				const answer: Answer = (route) => route.fulfill({ json: state, headers: noStore });
				return (this.methodsAnswer ?? answer)(route);
			}
			case 'POST /api/v1/sessions':
				return this.#signIn(route);
			case 'GET /api/v1/sessions/current':
				this.sessionAsked += 1;
				if (this.sessionAnswer) return this.sessionAnswer(route);
				if (!session) return answers.signedOut(route);
				return route.fulfill({ json: session, headers: noStore });
			case 'DELETE /api/v1/sessions/current':
				this.signOuts += 1;
				if (this.signOutAnswer) return this.signOutAnswer(route);
				if (!session) return answers.signedOut(route);
				this.session = undefined;
				return route.fulfill({ status: 204 });
			case 'GET /api/v1/history-entries':
				return this.#history(route, session);
			default:
				return answers.notFound(route);
		}
	}

	/** Pages of 25. The cursor is the ID of the last entry of the page before. */
	#history(route: Route, session: Session | undefined): Promise<void> {
		const query = new URL(route.request().url()).searchParams;
		const cursor = query.get('cursor');
		this.historyAsked.push(cursor);
		if (this.historyAnswer) return this.historyAnswer(route);
		if (!session) return answers.signedOut(route);
		const start = cursor === null ? 0 : this.history.findIndex(({ id }) => id === cursor) + 1;
		const isUnknown = cursor !== null && start === 0;
		const hasOnlyOneCursor = [...query.keys()].join() === (cursor === null ? '' : 'cursor');
		if (isUnknown || !hasOnlyOneCursor) return answers.invalidRequest(route);
		const history_entries = this.history.slice(start, start + PAGE_SIZE);
		const isLast = start + PAGE_SIZE >= this.history.length;
		const next_cursor = isLast ? null : (history_entries.at(-1)?.id ?? null);
		return route.fulfill({ json: { history_entries, next_cursor }, headers: noStore });
	}

	#signIn(route: Route): Promise<void> {
		const request = route.request();
		expect(request.headers()['content-type']).toBe('application/json');
		const body: unknown = request.postDataJSON();
		expect(body, 'the real server refuses each other body').toEqual({
			password: expect.any(String)
		});
		const { password } = body as { password: string };
		this.signIns.push(password);
		if (this.signInAnswer) return this.signInAnswer(route);
		if (this.localAccount !== 'on' || password !== PASSWORD) return answers.signInRefused(route);
		this.session = { ...administrator };
		return route.fulfill({ status: 201, json: this.session, headers: noStore });
	}
}

/** Opens the built interface, and fails when the page reports an error or the policy refuses something. */
export const test = base.extend<{ server: Server }>({
	baseURL: ORIGIN,
	server: [
		async ({ page, context }, use) => {
			const server = new Server();
			// The real server sets this cookie at the sign-in. Here it is always there, and `session` decides.
			const attributes = { secure: true, httpOnly: true, sameSite: 'Strict' } as const;
			await context.addCookies([{ ...SESSION_COOKIE, url: ORIGIN, ...attributes }]);
			const problems = collectProblems(page);
			await page.route('**/*', (route) => server.handle(route));
			try {
				await use(server);
				expect(problems).toEqual([]);
			} finally {
				// A request that comes at the end of a test would fail another test, because the page closes.
				await page.unrouteAll({ behavior: 'ignoreErrors' });
			}
		},
		{ auto: true }
	]
});

function collectProblems(page: Page): string[] {
	const problems: string[] = [];
	page.on('pageerror', (error) => problems.push(String(error)));
	page.on('console', (message) => {
		// The browser itself reports each failed answer of these paths, which some tests ask for.
		const { origin, pathname } = new URL(message.location().url || ORIGIN);
		const isExpected =
			origin === ORIGIN && (pathname === '/readyz' || pathname.startsWith('/api/v1/'));
		if (['error', 'warning'].includes(message.type()) && !isExpected) problems.push(message.text());
	});
	return problems;
}

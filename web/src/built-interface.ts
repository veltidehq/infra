// Opens the built interface with a pretend server, for the browser tests.
import { type Locator, type Page, type Route, expect, test as base } from '@playwright/test';
import type { components } from '#lib/api/generated/schema.js';
import { PretendAllFindings } from './all-findings';
import { JoinProofs } from './join-proofs';
import { Machines } from './machines';
import { done, refusals } from './server-answers';
import { PretendData } from './vulnerability-data';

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

/** One entry of `GET /api/v1/history-entries`. */
export type HistoryEntry = Schemas['HistoryEntry'];
const PAGE_SIZE = 25;

/** An entry at `time`, which is in UTC with microseconds, as the real server gives it. With a `refusal`, the request was refused. */
export function historyEntry(
	time: string,
	action: HistoryEntry['action'],
	person: HistoryEntry['person'],
	refusal: string | null = null,
	is_limit_reached = false,
	accepted_risk: HistoryEntry['accepted_risk'] = null,
	longest_months: HistoryEntry['longest_months'] = null
): HistoryEntry {
	const id = `019b5000-0000-7000-8000-${time.replace(/\D/g, '').slice(0, 12)}`;
	const result = refusal === null ? 'done' : 'refused';
	return {
		id,
		occurred_at: time,
		action,
		person,
		result,
		refusal,
		is_limit_reached,
		accepted_risk,
		longest_months
	};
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

/** The page must show its own sentence, so the message is not for a person. */
const refusal = (
	{ status, code }: { status: number; code: string },
	headers: Record<string, string> = {}
): Answer => {
	const message = 'message-of-the-server';
	const json = { error: { code, message, details: {} } } satisfies Schemas['Error'];
	return (route) => route.fulfill({ status, json, headers });
};

export const answers = {
	ready: (route) => route.fulfill({ json: { status: 'ready' } }),
	databaseDown: refusal(refusals.databaseDown),
	otherProgram: (route) => route.fulfill({ status: 503, json: { error: { code: 'busy' } } }),
	badGateway: (route) =>
		route.fulfill({ status: 502, contentType: 'text/html', body: '<h1>Bad Gateway</h1>' }),
	emptyBadGateway: (route) => route.fulfill({ status: 502, headers: { 'content-length': '0' } }),
	proxyPage: (route) => route.fulfill({ contentType: 'text/html', body: '<h1>Sign in</h1>' }),
	networkError: (route) => route.abort('connectionrefused'),
	/** A proxy with a sign-in of its own. Its 401 says nothing about the session of Infra. */
	proxyRefusal: (route) =>
		route.fulfill({ status: 401, contentType: 'text/html', body: '<h1>Sign in</h1>' }),
	silence: () => Promise.resolve(),
	signedOut: refusal(refusals.signedOut),
	signInRefused: refusal(refusals.signInRefused),
	signInTooOld: refusal(refusals.signInTooOld),
	wrongOrigin: refusal(refusals.wrongOrigin),
	invalidRequest: refusal(refusals.invalidRequest),
	notFound: refusal({ status: 404, code: 'not_found' })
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
	// An ancestor with `opacity: 0` hides it too.
	const isSeen = (element: Element) => {
		const { x, y, width, height } = element.getBoundingClientRect();
		const top = document.elementFromPoint(x + width / 2, y + height / 2);
		return (
			width >= 20 &&
			height >= 10 &&
			element.contains(top) &&
			element.checkVisibility({ opacityProperty: true })
		);
	};
	await expect.poll(() => locator.evaluate(isSeen), `a person sees ${locator}`).toBe(true);
}

/** How many buttons have the lime of the main action. */
export const countLimeButtons = (page: Page) => countLime(page.getByRole('button'));

/** How many of these elements have the lime of the main action. */
export async function countLime(elements: Locator): Promise<number> {
	return elements.evaluateAll((all) => {
		const probe = document.body.appendChild(document.createElement('i'));
		probe.style.backgroundColor = 'var(--lime)';
		const lime = getComputedStyle(probe).backgroundColor;
		probe.remove();
		// A button fades its colour, and in that time it has neither the old nor the new one.
		for (const one of all) for (const fade of one.getAnimations()) fade.finish();
		return all.filter((one) => getComputedStyle(one).backgroundColor === lime).length;
	});
}

/** The refusal during a block, with the seconds that the real server puts in `Retry-After`. A proxy can remove them. */
export function tooManyAttempts(seconds?: number): Answer {
	const headers = seconds === undefined ? noStore : { ...noStore, 'retry-after': String(seconds) };
	return refusal(refusals.tooManyAttempts, headers);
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
	/** The proofs to join. No proof at the start, so a page has the same stops for the Tab key in each test. */
	joining = new JoinProofs();
	/** The Machines that joined. None at the start, as on a new Server. */
	machines = new Machines();
	/** The Findings of all Machines. None at the start, so no page has a badge about them. */
	allFindings = new PretendAllFindings();
	/** Infra has data at the start, so no page has a line about it. */
	data = new PretendData();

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
				const status = done['GET /api/v1/sign-in-methods'];
				const answer: Answer = (route) => route.fulfill({ status, json: state, headers: noStore });
				return (this.methodsAnswer ?? answer)(route);
			}
			case 'POST /api/v1/sessions':
				return this.#signIn(route);
			case 'GET /api/v1/sessions/current': {
				this.sessionAsked += 1;
				if (this.sessionAnswer) return this.sessionAnswer(route);
				if (!session) return answers.signedOut(route);
				const status = done['GET /api/v1/sessions/current'];
				return route.fulfill({ status, json: session, headers: noStore });
			}
			case 'DELETE /api/v1/sessions/current':
				this.signOuts += 1;
				if (this.signOutAnswer) return this.signOutAnswer(route);
				if (!session) return answers.signedOut(route);
				this.session = undefined;
				return route.fulfill({ status: done['DELETE /api/v1/sessions/current'] });
			case 'GET /api/v1/history-entries':
				return this.#history(route, session);
			case 'GET /api/v1/vulnerability-data':
				return this.data.handle(route, session);
			case 'GET /api/v1/settings/accepted-risks':
			case 'PUT /api/v1/settings/accepted-risks':
				return this.allFindings.settings.handle(route, session);
			case 'GET /api/v1/machines':
				return this.machines.handle(route, session);
			default:
				if (/^GET \/api\/v1\/(findings|vulnerabilities)\//.test(operation))
					return this.allFindings.handle(route, session);
				if (operation.startsWith('DELETE /api/v1/vulnerabilities/'))
					return this.allFindings.end(route, session);
				if (operation.endsWith('/acceptances')) return this.allFindings.accept(route, session);
				if (operation.endsWith('/replacement')) return this.machines.decide(route, session);
				if (operation.startsWith('DELETE /api/v1/machines/'))
					return this.machines.end(route, session);
				if (/^GET \/api\/v1\/machines\/[^/]+\/(findings|updates)/.test(operation))
					return this.machines.handleFindings(route, session);
				if (operation.endsWith('/inventory')) return this.machines.handleOne(route, session);
				if (operation.includes('/api/v1/join-proofs')) return this.joining.handle(route, session);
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
		const json = { history_entries, next_cursor } satisfies Schemas['HistoryPage'];
		const status = done['GET /api/v1/history-entries'];
		return route.fulfill({ status, json, headers: noStore });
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
		const status = done['POST /api/v1/sessions'];
		return route.fulfill({ status, json: this.session, headers: noStore });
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
			// NOTE: `goto` and `reload` wait for the event `load`, and this makes it wait for the font. With the font of the
			// computer, a button can be wider than a window of 320px for a moment.
			await page.addInitScript(() =>
				document.addEventListener('DOMContentLoaded', () => {
					void document.fonts.load('1em "IBM Plex Sans Variable"');
				})
			);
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

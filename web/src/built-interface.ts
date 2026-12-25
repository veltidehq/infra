import { type Page, type Route, expect, test as base } from '@playwright/test';

export { expect };

const ORIGIN = 'http://infra.test';

export type Answer = (route: Route) => Promise<void>;

export const answers = {
	ready: (route) => route.fulfill({ json: { status: 'ready' } }),
	databaseDown: (route) =>
		route.fulfill({
			status: 503,
			json: { error: { code: 'not_ready', message: 'The database does not answer.', details: {} } }
		}),
	otherProgram: (route) => route.fulfill({ status: 503, json: { error: { code: 'busy' } } }),
	badGateway: (route) =>
		route.fulfill({ status: 502, contentType: 'text/html', body: '<h1>Bad Gateway</h1>' }),
	proxyPage: (route) => route.fulfill({ contentType: 'text/html', body: '<h1>Sign in</h1>' }),
	networkError: (route) => route.abort('connectionrefused'),
	silence: () => Promise.resolve()
} satisfies Record<string, Answer>;

/** The server of Infra as the page sees it: the built files, and an answer to /readyz that a test can change. */
export class Server {
	answer: Answer = answers.ready;
	asked = 0;

	async handle(route: Route): Promise<void> {
		const { origin, pathname } = new URL(route.request().url());
		expect(origin, 'the page asks only its own server').toBe(ORIGIN);
		if (pathname === '/readyz') {
			this.asked += 1;
			return this.answer(route);
		}
		const isFile = pathname.startsWith('/_app/') || pathname === '/theme.js';
		return route.fulfill({ path: `build${isFile ? pathname : '/index.html'}` });
	}
}

/** Opens the built interface, and fails when the page reports an error or the policy refuses something. */
export const test = base.extend<{ server: Server }>({
	baseURL: ORIGIN,
	server: [
		async ({ page }, use) => {
			const server = new Server();
			const problems = collectProblems(page);
			await page.route('**/*', (route) => server.handle(route));
			await use(server);
			expect(problems).toEqual([]);
		},
		{ auto: true }
	]
});

function collectProblems(page: Page): string[] {
	const problems: string[] = [];
	page.on('pageerror', (error) => problems.push(String(error)));
	page.on('console', (message) => {
		// The browser itself reports each failed answer of /readyz, which some tests ask for.
		const isExpected = message.location().url === `${ORIGIN}/readyz`;
		if (['error', 'warning'].includes(message.type()) && !isExpected) problems.push(message.text());
	});
	return problems;
}

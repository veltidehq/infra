// Browser tests: the band when the server or the database does not answer.
import type { Page } from '@playwright/test';
import { answers, expect, test } from './built-interface';

const band = (page: Page) => page.getByRole('alert');
const returned = (page: Page) => page.getByRole('status').getByText('Infra is connected again');
const detailTitle = (page: Page) => page.getByRole('main').getByRole('heading', { level: 2 });
const tryAgain = (page: Page) => page.getByRole('button', { name: 'Try again' });

/** Opens Home at 09:12 with a server that answers, then lets time pass without a new question. */
async function openAt0912(page: Page, date = '2026-12-23') {
	await page.clock.install({ time: new Date(`${date}T09:12:00Z`) });
	const answered = page.waitForResponse('**/readyz');
	await page.goto('/');
	await (await answered).finished();
	await expect(band(page)).toHaveCount(0);
	await expect(returned(page)).toHaveCount(0);
}

const failures = [
	{ name: 'a network error', answer: answers.networkError, sentence: "Infra can't be reached." },
	{ name: 'the 502 of a proxy', answer: answers.badGateway, sentence: "Infra can't be reached." },
	{ name: 'a 503 of a proxy', answer: answers.otherProgram, sentence: "Infra can't be reached." },
	{ name: 'a page of a proxy', answer: answers.proxyPage, sentence: "Infra can't be reached." },
	{
		name: 'a database that is down',
		answer: answers.databaseDown,
		sentence: "Infra can't use its database."
	}
];

for (const { name, answer, sentence } of failures) {
	test(`${name} shows the band with the time of the data`, async ({ page, server }) => {
		await openAt0912(page);
		server.answer = answer;
		await page.clock.fastForward(30_000);
		await expect(band(page)).toHaveText(`${sentence} What you see is from 09:12.`);
		await expect(tryAgain(page)).toHaveCSS('font-size', '12px');
		await expect(page.getByRole('heading', { level: 1, name: 'Home' })).toBeVisible();
	});

	test(`${name} at the first request shows no time`, async ({ page, server }) => {
		server.answer = answer;
		await page.goto('/');
		await expect(band(page)).toHaveText(sentence);
	});
}

test('no answer in 5 s shows the band', async ({ page, server }) => {
	server.answer = answers.silence;
	const start = Date.now();
	await page.goto('/');
	await expect(band(page)).toHaveText("Infra can't be reached.", { timeout: 15_000 });
	const waited = Date.now() - start;
	expect(waited).toBeGreaterThan(4900);
	expect(waited).toBeLessThan(9000);
});

test('an open page asks each 30 s, and the band has the time of the last answer', async ({
	page,
	server
}) => {
	await openAt0912(page);
	await page.clock.runFor(29_000);
	expect(server.asked).toBe(1);
	const second = page.waitForResponse('**/readyz');
	await page.clock.runFor(1000);
	await (await second).finished();
	expect(server.asked).toBe(2);
	const third = page.waitForResponse('**/readyz');
	await page.clock.fastForward('10:00');
	await (await third).finished();
	expect(server.asked).toBe(3);
	// The page asks for the session only at a page change, not in the background.
	// NOTE: read after the third question, because one that came with the second can be late.
	expect(server.sessionAsked).toBe(1);
	await expect(returned(page)).toHaveCount(0);
	server.answer = answers.networkError;
	await page.clock.fastForward(30_000);
	await expect(band(page)).toHaveText("Infra can't be reached. What you see is from 09:22.");
});

test('data of an earlier day has its date', async ({ page, server }) => {
	await openAt0912(page);
	server.answer = answers.networkError;
	await page.clock.fastForward('24:00:00');
	await expect(band(page)).toHaveText(
		"Infra can't be reached. What you see is from 23 Dec, 09:12."
	);
});

test('the band goes away and a polite message says that the server is back', async ({
	page,
	server
}) => {
	server.answer = answers.networkError;
	await page.clock.install();
	await page.goto('/');
	await expect(band(page)).toBeVisible();
	server.answer = answers.ready;
	await page.clock.fastForward(30_000);
	await expect(band(page)).toHaveCount(0);
	await expect(returned(page)).toHaveCount(1);
	await expect(page.locator('body')).toBeFocused();

	// The message must go away, or a screen reader does not say it after the next failure.
	server.answer = answers.networkError;
	await page.clock.fastForward(30_000);
	await expect(band(page)).toBeVisible();
	await expect(returned(page)).toHaveCount(0);
});

test('the page does not say "connected again" while nobody knows who uses it', async ({
	page,
	server
}) => {
	server.answer = answers.networkError;
	server.sessionAnswer = answers.networkError;
	await page.clock.install();
	await page.goto('/');
	await expect(band(page)).toBeVisible();
	server.answer = answers.ready;
	const answered = page.waitForResponse('**/readyz');
	await page.clock.fastForward(30_000);
	await (await answered).finished();
	// The server answers again, but the band stays, because nothing asked for the session.
	await page.clock.runFor(100);
	await expect(band(page)).toHaveText("Infra can't be reached.");
	await expect(returned(page)).toHaveCount(0);

	server.sessionAnswer = undefined;
	await tryAgain(page).click();
	await expect(band(page)).toHaveCount(0);
});

test('a second failed question about the session is a new alert', async ({ page, server }) => {
	server.sessionAnswer = answers.networkError;
	await page.goto('/');
	const announced = await band(page).elementHandle();
	await tryAgain(page).click();
	await expect.poll(() => server.sessionAsked).toBe(2);
	// A screen reader says an alert again only when it is a new element.
	await expect.poll(() => announced?.evaluate((element) => element.isConnected)).toBe(false);
	await expect(band(page)).toBeVisible();
});

test('the focus is not lost when the server returns while Try again has it', async ({
	page,
	server
}) => {
	server.answer = answers.networkError;
	await page.clock.install();
	await page.goto('/');
	await tryAgain(page).focus();
	server.answer = answers.ready;
	await page.clock.fastForward(30_000);
	await expect(band(page)).toHaveCount(0);
	await expect(detailTitle(page)).toBeFocused();
});

test('the focus goes to the page name when a narrow window hides the detail', async ({
	page,
	server
}) => {
	server.answer = answers.networkError;
	await page.setViewportSize({ width: 1023, height: 900 });
	await page.goto('/settings');
	await tryAgain(page).focus();
	server.answer = answers.ready;
	await page.keyboard.press('Enter');
	await expect(band(page)).toHaveCount(0);
	await expect(page.getByRole('heading', { level: 1, name: 'Settings' })).toBeFocused();
});

test('only Try again shows that it tries, and one question serves all who ask', async ({
	page,
	server
}) => {
	const trying = page.getByRole('button', { name: 'Trying…' });
	server.answer = answers.networkError;
	await page.goto('/');
	await expect(band(page)).toBeVisible();

	server.answer = answers.silence;
	await page.getByRole('link', { name: 'Settings', exact: true }).click();
	await expect.poll(() => server.asked).toBe(2);
	await expect(trying).toHaveCount(0);
	await tryAgain(page).click();
	await expect(trying).toBeVisible();
	await page.getByRole('link', { name: 'Home' }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'Home' })).toBeVisible();
	expect(server.asked).toBe(2);
});

test('Try again keeps the focus until the server answers, then moves it to the detail', async ({
	page,
	server
}) => {
	server.answer = answers.networkError;
	await page.goto('/');
	const announced = await band(page).elementHandle();
	await tryAgain(page).focus();
	await page.keyboard.press('Enter');
	await expect.poll(() => server.asked).toBe(2);
	await expect(tryAgain(page)).toBeFocused();
	// A screen reader says an alert again only when it is a new element.
	await expect.poll(() => announced?.evaluate((element) => element.isConnected)).toBe(false);
	await expect(band(page)).toBeVisible();

	server.answer = answers.ready;
	await tryAgain(page).click();
	await expect(band(page)).toHaveCount(0);
	await expect(detailTitle(page)).toBeFocused();
	// The session can be over since the failure, also when the page shows one.
	await expect.poll(() => server.sessionAsked).toBe(2);
});

test('a disabled button looks disabled', async ({ page, server }) => {
	server.answer = answers.networkError;
	await page.goto('/');
	await tryAgain(page).evaluate((button) => button.setAttribute('disabled', ''));
	await expect(tryAgain(page)).toHaveCSS('opacity', '0.45');
	await expect(tryAgain(page)).toHaveCSS('cursor', 'not-allowed');
});

test('a page change works without the server and asks again', async ({ page, server }) => {
	await page.goto('/');
	await expect.poll(() => server.asked).toBe(1);
	// The page appears only after the answer about the session, and then loads its fonts.
	await expect(page.getByRole('heading', { level: 1, name: 'Home' })).toBeVisible();
	await page.evaluate(() => document.fonts.ready);
	await page.route('**/_app/**', (route) => route.abort());
	server.answer = answers.networkError;
	await page.getByRole('link', { name: 'Settings', exact: true }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'Settings' })).toBeVisible();
	await expect(band(page)).toBeVisible();
	expect(server.asked).toBe(2);
});

test('a hidden tab does not ask, and asks at once when it is visible again', async ({
	page,
	server
}) => {
	const setVisibility = (state: DocumentVisibilityState) =>
		page.evaluate((value) => {
			Object.defineProperty(document, 'visibilityState', { value, configurable: true });
			document.dispatchEvent(new Event('visibilitychange'));
		}, state);
	await openAt0912(page);
	await setVisibility('hidden');
	await page.clock.runFor(90_000);
	expect(server.asked).toBe(1);
	await setVisibility('visible');
	await expect.poll(() => server.asked).toBe(2);
	// A question from the moment when the tab was hidden is at the server by now.
	expect(server.sessionAsked).toBe(1);
});

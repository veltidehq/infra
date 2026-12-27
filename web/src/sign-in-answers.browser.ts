// Browser tests: slow, failed and refused answers of the server at the sign-in.
import type { Page } from '@playwright/test';
import {
	PASSWORD,
	administrator,
	answers,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';

const shell = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const userMenu = (page: Page) => shell(page).getByRole('button');
const passwordField = (page: Page) => page.getByLabel('Password', { exact: true });
const signInButton = (page: Page) => page.getByRole('button', { name: 'Sign in' });

/** When the page sends the request. The load of the page before it is not a part of the 5 s. */
const timeOf = (page: Page, path: string) =>
	page.waitForRequest(`**/api/v1/${path}`).then(() => Date.now());

/** The time until `shown`, which must be the 5 s limit of the page and not the 5 s of `expect`. */
async function expectAfterTheLimit(start: Promise<number>, shown: () => Promise<void>) {
	const asked = await start;
	await shown();
	const waited = Date.now() - asked;
	// With room for a busy machine, which sees the request or the alert late.
	expect(waited).toBeGreaterThan(4500);
	expect(waited).toBeLessThan(7500);
}

test('no answer about the session in 5 s shows the shell with the band', async ({
	page,
	server
}) => {
	server.sessionAnswer = answers.silence;
	const start = timeOf(page, 'sessions/current');
	await page.goto('/');
	await expectAfterTheLimit(start, () =>
		expect(page.getByRole('alert')).toHaveText("Infra can't be reached.", { timeout: 15_000 })
	);
	await expect(shell(page)).toBeVisible();
	await expect(userMenu(page)).toHaveCount(0);
});

test('no answer about the state of sign-in in 5 s asks to try again', async ({ page, server }) => {
	server.session = undefined;
	server.methodsAnswer = answers.silence;
	const start = timeOf(page, 'sign-in-methods');
	await page.goto('/');
	await expect.poll(() => server.methodsAsked).toBe(1);
	// Without the state of sign-in, a form would promise that a password is set.
	await expect(page.locator('h1, form, input, button')).toHaveCount(0);
	await expectAfterTheLimit(start, () =>
		expect(page.getByRole('alert')).toHaveText("Infra can't be reached.", { timeout: 15_000 })
	);
	await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible();
});

test('no answer to a sign-in in 5 s gives the form back', async ({ page, server }) => {
	server.session = undefined;
	server.signInAnswer = answers.silence;
	await page.goto('/');
	await passwordField(page).fill(PASSWORD);
	const start = timeOf(page, 'sessions');
	await signInButton(page).click();
	await expect(page.getByRole('button', { name: 'Signing in…' })).toBeVisible();
	await expectAfterTheLimit(start, () =>
		expect(page.getByRole('alert')).toHaveText("Infra can't be reached.", { timeout: 15_000 })
	);
	await expect(passwordField(page)).toHaveValue(PASSWORD);

	server.signInAnswer = undefined;
	await signInButton(page).click();
	await expect(userMenu(page)).toBeVisible();
});

test('no answer to a sign-out in 5 s says that it failed', async ({ page, server }) => {
	server.signOutAnswer = answers.silence;
	await page.goto('/');
	await userMenu(page).click();
	const start = timeOf(page, 'sessions/current');
	await page.getByRole('menuitem', { name: 'Sign out' }).click();
	const failed = 'Infra did not sign you out. Try again.';
	await expectAfterTheLimit(start, () =>
		expect(page.getByRole('alert')).toHaveText(failed, { timeout: 15_000 })
	);
	await expect(userMenu(page)).toBeVisible();
});

test('a password that the server cannot read is refused at the field', async ({ page, server }) => {
	server.session = undefined;
	// The real server says this for a body above 16 KiB.
	server.signInAnswer = answers.invalidRequest;
	await page.goto('/');
	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(passwordField(page)).toHaveAttribute('aria-invalid', 'true');
	await expect(passwordField(page)).toBeFocused();
	await expect(passwordField(page)).toHaveAccessibleDescription(
		'Infra did not accept this password.'
	);
	await expect(page.getByText('message-of-the-server')).toHaveCount(0);
});

test('an empty password sends nothing', async ({ page, server }) => {
	server.session = undefined;
	await page.goto('/');
	await expect(passwordField(page)).toBeVisible();
	await signInButton(page).click();
	const isMissing = (field: HTMLInputElement) => field.validity.valueMissing;
	expect(await passwordField(page).evaluate(isMissing)).toBe(true);
	// Each sign-in that the page sent is in the list, also an earlier one.
	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(userMenu(page)).toBeVisible();
	expect(server.signIns).toEqual([PASSWORD]);
});

test('a second Enter during a sign-in sends no second one', async ({ page, server }) => {
	server.session = undefined;
	const held = hold((route) => route.fulfill({ status: 201, json: administrator }));
	server.signInAnswer = held.answer;
	await page.goto('/');
	await passwordField(page).fill(PASSWORD);
	await page.keyboard.press('Enter');
	await expect(page.getByRole('button', { name: 'Signing in…' })).toBeVisible();
	await page.keyboard.press('Enter');
	await page.getByRole('button', { name: 'Signing in…' }).click();
	held.release();
	await expect(userMenu(page)).toBeVisible();
	// Each wrong password counts on the real server, so a second request can bring the block.
	expect(server.signIns).toEqual([PASSWORD]);
});

test('a second refused sign-in is a new alert', async ({ page, server }) => {
	server.session = undefined;
	server.signInAnswer = answers.signInRefused;
	await page.goto('/');
	await passwordField(page).fill(PASSWORD);
	await page.keyboard.press('Enter');
	const announced = await page.getByRole('alert').elementHandle();
	// The field has the focus again after a refusal.
	await page.keyboard.press('Enter');
	await expect.poll(() => server.signIns.length).toBe(2);
	// A screen reader says an alert again only when it is a new element.
	await expect.poll(() => announced?.evaluate((element) => element.isConnected)).toBe(false);
	await expectSeen(page.getByRole('alert'));
});

test('a second failed question about the state of sign-in is a new alert', async ({
	page,
	server
}) => {
	server.session = undefined;
	server.methodsAnswer = answers.networkError;
	await page.goto('/');
	const announced = await page.getByRole('alert').elementHandle();
	await page.getByRole('button', { name: 'Try again' }).click();
	await expect.poll(() => server.methodsAsked).toBe(2);
	// A screen reader says an alert again only when it is a new element.
	await expect.poll(() => announced?.evaluate((element) => element.isConnected)).toBe(false);
	await expectSeen(page.getByRole('alert'));
});

test('Back also asks for the session', async ({ page, server }) => {
	await page.goto('/');
	const settings = shell(page).getByRole('link', { name: 'Settings' });
	await expect(settings).toBeVisible();
	const answered = page.waitForResponse(/sessions\/current$/);
	await settings.click();
	await expect(page).toHaveURL('/settings');
	await expect.poll(() => server.sessionAsked).toBe(2);
	// Back joins a question that still runs, and then asks no new one.
	await (await answered).finished();
	await page.evaluate(() => new Promise(requestAnimationFrame));
	server.session = undefined;
	await page.goBack();
	await expectSeen(page.getByText('Your session ended.'));
	expect(server.sessionAsked).toBe(3);
});

test('"You signed out." stays when the page asks for the session again', async ({
	page,
	server
}) => {
	await page.goto('/');
	await shell(page).getByRole('link', { name: 'Settings' }).click();
	await expect.poll(() => server.sessionAsked).toBe(2);
	await userMenu(page).click();
	await page.getByRole('menuitem', { name: 'Sign out' }).click();
	await expectSeen(page.getByText('You signed out.'));
	const answered = page.waitForResponse('**/api/v1/sessions/current');
	await page.goBack();
	await (await answered).finished();
	// The page handled the answer about the session before the later one about this sign-in.
	await passwordField(page).fill('not-the-password');
	await signInButton(page).click();
	await expect(passwordField(page)).toHaveAttribute('aria-invalid', 'true');
	await expectSeen(page.getByText('You signed out.'));
});

test('an old answer about the session does not close the page after a sign-in', async ({
	page,
	server
}) => {
	await page.goto('/');
	await shell(page).getByRole('link', { name: 'Settings' }).click();
	await expect.poll(() => server.sessionAsked).toBe(2);
	await userMenu(page).click();
	await page.getByRole('menuitem', { name: 'Sign out' }).click();
	await expect(passwordField(page)).toBeVisible();
	const held = hold(answers.signedOut);
	server.sessionAnswer = held.answer;
	await page.goBack();
	await expect.poll(() => server.sessionAsked).toBe(3);
	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(userMenu(page)).toBeVisible();

	const answered = page.waitForResponse('**/api/v1/sessions/current');
	held.release();
	await (await answered).finished();
	// The page got the answer when the next task of its script runs.
	await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 100)));
	await expect(passwordField(page)).toHaveCount(0);
	await expect(userMenu(page)).toBeVisible();
});

test('the alert of a failed sign-out does not come back after a sign-in', async ({
	page,
	server
}) => {
	const failed = page.getByText('Infra did not sign you out. Try again.');
	server.signOutAnswer = answers.networkError;
	await page.goto('/');
	await userMenu(page).click();
	await page.getByRole('menuitem', { name: 'Sign out' }).click();
	await expect(failed).toBeVisible();

	// Only Try again of the band asks for the session without a page change, which removes the alert too.
	server.answer = answers.networkError;
	await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
	const tryAgain = page.getByRole('button', { name: 'Try again' });
	await expect(tryAgain).toBeVisible();
	server.answer = answers.ready;
	server.session = undefined;
	await tryAgain.click();
	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(userMenu(page)).toBeVisible();
	await expect(failed).toHaveCount(0);
});

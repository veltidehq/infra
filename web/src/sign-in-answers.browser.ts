import type { Page } from '@playwright/test';
import { type Answer, PASSWORD, administrator, answers, expect, test } from './built-interface';

const shell = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const userMenu = (page: Page) => shell(page).getByRole('button');
const passwordField = (page: Page) => page.getByLabel('Password', { exact: true });
const signInButton = (page: Page) => page.getByRole('button', { name: 'Sign in' });

/** The time until `shown`, which must be the 5 s limit of the page and not the 5 s of `expect`. */
async function expectAfterTheLimit(start: number, shown: () => Promise<void>) {
	await shown();
	const waited = Date.now() - start;
	expect(waited).toBeGreaterThan(4900);
	expect(waited).toBeLessThan(9000);
}

test('no answer about the session in 5 s shows the shell with the band', async ({
	page,
	server
}) => {
	server.sessionAnswer = answers.silence;
	const start = Date.now();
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
	const start = Date.now();
	await page.goto('/');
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
	const start = Date.now();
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
	const start = Date.now();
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
	let release = () => {};
	const released = new Promise<void>((resolve) => (release = resolve));
	const held: Answer = async (route) => {
		await released;
		await route.fulfill({ status: 201, json: administrator });
	};
	server.signInAnswer = held;
	await page.goto('/');
	await passwordField(page).fill(PASSWORD);
	await page.keyboard.press('Enter');
	await expect(page.getByRole('button', { name: 'Signing in…' })).toBeVisible();
	await page.keyboard.press('Enter');
	await page.getByRole('button', { name: 'Signing in…' }).click();
	release();
	await expect(userMenu(page)).toBeVisible();
	// Each wrong password counts on the real server, so a second request can bring the block.
	expect(server.signIns).toEqual([PASSWORD]);
});

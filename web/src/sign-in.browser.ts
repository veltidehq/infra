import type { Page } from '@playwright/test';
import { PASSWORD, answers, expect, test, tooManyAttempts } from './built-interface';

const NO_PASSWORD = 'Nobody can sign in yet';
/** Two query pairs, an encoded sign and a fragment: each of them can get lost on the way. */
const LONG_ADDRESS = '/settings/personal?from=a%2Bb&x=1#top';
/** As `deploy/compose.yaml` starts Infra. A test of the real image runs the same text. */
const COMPOSE_COMMAND = /^docker compose -f deploy\/compose\.yaml exec server \S+ set-password$/;

const shell = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const userMenu = (page: Page) => shell(page).getByRole('button');
const nameField = (page: Page) => page.locator('input[autocomplete="username"]');
const passwordField = (page: Page) => page.getByLabel('Password', { exact: true });
const signInButton = (page: Page) => page.getByRole('button', { name: 'Sign in' });
const pageName = (page: Page, name: string) => page.getByRole('heading', { level: 1, name });

/** Pastes with the keys, as a person does. A page that stops the paste event keeps the field empty. */
async function paste(page: Page, text: string) {
	await page.evaluate((value) => navigator.clipboard.writeText(value), text);
	await passwordField(page).focus();
	await page.keyboard.press('ControlOrMeta+A');
	await page.keyboard.press('ControlOrMeta+V');
}

test('without a password, the page names the command', async ({ page, server }) => {
	server.session = undefined;
	server.localAccount = 'no_password';
	await page.goto('/settings/personal');
	await expect(pageName(page, NO_PASSWORD)).toBeVisible();
	await expect(page.getByText('infra-server set-password', { exact: true })).toBeVisible();
	await expect(page.getByText(COMPOSE_COMMAND)).toBeVisible();
	await expect(passwordField(page)).toHaveCount(0);
	await expect(signInButton(page)).toHaveCount(0);
	await expect(shell(page)).toHaveCount(0);
	await expect(pageName(page, 'Settings')).toHaveCount(0);

	// Somebody ran the command, and the page did not ask again by itself.
	server.localAccount = 'on';
	expect(server.methodsAsked).toBe(1);
	await page.getByRole('button', { name: 'Check again' }).click();
	await expect(passwordField(page)).toBeVisible();
	await expect(page.getByText(NO_PASSWORD)).toHaveCount(0);
	expect(server.signIns).toEqual([]);
});

test('the form signs the administrator in and opens the page of the same address', async ({
	page,
	server
}) => {
	server.session = undefined;
	await page.goto(LONG_ADDRESS);
	await expect(passwordField(page)).toBeVisible();
	await expect(nameField(page)).toHaveValue('administrator');
	await expect(nameField(page)).toHaveAttribute('readonly');
	await expect(shell(page)).toHaveCount(0);
	await expect(pageName(page, 'Settings')).toHaveCount(0);
	// Nobody signed out and no session ended, so the page says neither.
	await expect(page.getByText(/signed out|session ended/i)).toHaveCount(0);

	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(userMenu(page)).toBeVisible();
	await expect(page).toHaveURL(LONG_ADDRESS);
	await expect(page).toHaveTitle('Personal - Settings - Infra');
	await expect(passwordField(page)).toHaveCount(0);
	expect(server.signIns).toEqual([PASSWORD]);
});

test('a sign-in at /sign-in opens Home', async ({ page, server }) => {
	server.session = undefined;
	await page.goto('/sign-in');
	await expect(passwordField(page)).toBeVisible();
	await passwordField(page).fill(PASSWORD);
	await page.keyboard.press('Enter');
	await expect(pageName(page, 'Home')).toBeVisible();
	await expect(page).toHaveURL('/');
	expect(server.signIns).toEqual([PASSWORD]);
});

test('the user menu shows the local account and its Role', async ({ page, server }) => {
	await page.goto('/');
	await expect(userMenu(page)).toBeVisible();
	await userMenu(page).click();
	const menu = page.getByRole('menu');
	await expect(menu).toContainText(/local account/i);
	await expect(menu).toContainText(/administrator/i);
	await expect(menu.getByRole('menuitem', { name: 'Sign out' })).toBeVisible();
	expect(server.sessionAsked).toBe(1);
	await expect(passwordField(page)).toHaveCount(0);
});

test('a refused sign-in does not say why', async ({ page, server }) => {
	server.session = undefined;
	await page.goto('/settings');
	await expect(passwordField(page)).toBeVisible();
	await passwordField(page).fill('not-the-password');
	await signInButton(page).click();
	await expect(passwordField(page)).toBeFocused();
	await expect(passwordField(page)).toHaveAttribute('aria-invalid', 'true');
	// One sentence at the field, and not the text of the server.
	await expect(passwordField(page)).toHaveAccessibleDescription(/^[^.!?]+[.!?]$/);
	await expect(page.getByText('message-of-the-server')).toHaveCount(0);
	await expect(shell(page)).toHaveCount(0);
	expect(server.signIns).toEqual(['not-the-password']);

	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(pageName(page, 'Settings')).toBeVisible();
	await expect(userMenu(page)).toBeVisible();
});

for (const { seconds, wait } of [
	{ seconds: 1, wait: /\b1 second\b/ },
	{ seconds: 900, wait: /\b15 minutes\b/ }
]) {
	test(`too many attempts give the time to wait: ${seconds} s`, async ({ page, server }) => {
		server.session = undefined;
		server.signInAnswer = tooManyAttempts(seconds);
		await page.goto('/');
		await expect(passwordField(page)).toBeVisible();
		await passwordField(page).fill(PASSWORD);
		await signInButton(page).click();
		await expect(page.getByText(wait).first()).toBeVisible();
		await expect(page.getByText('message-of-the-server')).toHaveCount(0);
		await expect(shell(page)).toHaveCount(0);
		expect(server.signIns).toEqual([PASSWORD]);
	});
}

const noState = [
	{ name: 'no answer', answer: answers.networkError },
	{ name: 'a page of a proxy', answer: answers.proxyPage },
	{ name: 'JSON of another program', answer: answers.otherProgram },
	{ name: 'a database that is down', answer: answers.databaseDown }
];

for (const { name, answer } of noState) {
	test(`without the state of sign-in (${name}), the page asks to try again`, async ({
		page,
		server
	}) => {
		server.session = undefined;
		server.methodsAnswer = answer;
		await page.goto('/settings');
		await expect(page.getByRole('alert')).toBeVisible();
		// Infra does not know that no password is set, so it does not say so.
		await expect(page.getByText(NO_PASSWORD)).toHaveCount(0);
		await expect(passwordField(page)).toHaveCount(0);
		await expect(shell(page)).toHaveCount(0);

		server.methodsAnswer = undefined;
		await page.getByRole('button', { name: 'Try again' }).click();
		await expect(passwordField(page)).toBeVisible();
		await expect(page.getByRole('alert')).toHaveCount(0);
		expect(server.methodsAsked).toBe(2);
	});
}

test('the form accepts a pasted password and has no puzzle', async ({ page, context, server }) => {
	server.session = undefined;
	await context.grantPermissions(['clipboard-read', 'clipboard-write']);
	await page.goto('/');
	const field = passwordField(page);
	await expect(field).toHaveAttribute('type', 'password');
	await expect(field).toHaveAttribute('autocomplete', 'current-password');
	await expect(field).not.toHaveAttribute('maxlength');
	// A password manager needs the name in a field of the same form.
	const form = page.locator('form').filter({ has: field });
	await expect(form.locator(nameField(page))).toHaveValue('administrator');
	await expect(form.locator('input, textarea, select')).toHaveCount(2);
	await expect(form.getByRole('button')).toHaveText(['Sign in']);
	await expect(page.locator('iframe, canvas')).toHaveCount(0);

	// Longer than each password of the command: the form must not cut it.
	const long = `${PASSWORD}-${'x'.repeat(200)}`;
	await paste(page, long);
	await expect(field).toHaveValue(long);
	await signInButton(page).click();
	await expect(field).toHaveAttribute('aria-invalid', 'true');
	expect(server.signIns).toEqual([long]);

	await paste(page, PASSWORD);
	await expect(field).toHaveValue(PASSWORD);
	await signInButton(page).click();
	await expect(userMenu(page)).toBeVisible();
	expect(server.signIns).toEqual([long, PASSWORD]);
});

test('Sign out ends the session and shows the sign-in page', async ({ page, server }) => {
	await page.goto('/settings');
	await expect(userMenu(page)).toBeVisible();
	await userMenu(page).click();
	await page.getByRole('menuitem', { name: 'Sign out' }).click();
	await expect(passwordField(page)).toBeVisible();
	expect(server.signOuts).toBe(1);
	expect(server.session).toBeUndefined();
	await expect(page.getByText(/signed out/i)).toBeVisible();
	await expect(page.getByText(/session ended/i)).toHaveCount(0);
	await expect(shell(page)).toHaveCount(0);
	await expect(pageName(page, 'Settings')).toHaveCount(0);
});

test('a session that ended asks for the password, then opens the same address', async ({
	page,
	server
}) => {
	await page.goto('/');
	await expect(userMenu(page)).toBeVisible();
	server.session = undefined;
	await shell(page).getByRole('link', { name: 'Settings' }).click();
	await expect(page.getByText(/session ended/i)).toBeVisible();
	await expect(shell(page)).toHaveCount(0);
	await expect(pageName(page, 'Settings')).toHaveCount(0);

	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(pageName(page, 'Settings')).toBeVisible();
	await expect(page).toHaveURL('/settings');
	await expect(page.getByText(/session ended/i)).toHaveCount(0);
});

test('without an answer to a sign-in, the typed password stays', async ({ page, server }) => {
	server.session = undefined;
	server.signInAnswer = answers.networkError;
	await page.goto('/');
	await expect(passwordField(page)).toBeVisible();
	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(page.getByRole('alert')).toBeVisible();
	await expect(passwordField(page)).toHaveValue(PASSWORD);
	await expect(passwordField(page)).not.toHaveAttribute('aria-invalid', 'true');

	server.signInAnswer = undefined;
	await signInButton(page).click();
	await expect(userMenu(page)).toBeVisible();
	expect(server.signIns).toEqual([PASSWORD, PASSWORD]);
});

test('a sign-in from another address names the setting INFRA_URL', async ({ page, server }) => {
	server.session = undefined;
	server.signInAnswer = answers.wrongOrigin;
	await page.goto('/');
	await expect(passwordField(page)).toBeVisible();
	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(page.getByText(/INFRA_URL/).first()).toBeVisible();
	await expect(page.getByText('message-of-the-server')).toHaveCount(0);
	await expect(shell(page)).toHaveCount(0);
});

// Browser tests: the pages with and without a session, and the user menu.
import type { Page } from '@playwright/test';
import {
	PASSWORD,
	administrator,
	answers,
	expect,
	expectSeen,
	hold,
	test,
	tooManyAttempts
} from './built-interface';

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
	await expect(page).toHaveTitle(`${NO_PASSWORD} - Infra`);
	// By their role, so that a screen reader gets them too.
	const paragraph = page.getByRole('paragraph');
	const command = page.getByText('infra-server set-password', { exact: true });
	await expectSeen(paragraph.and(command));
	await expectSeen(paragraph.and(page.getByText(COMPOSE_COMMAND)));
	// Each label is directly above its own command.
	const labels = page.getByRole('heading', { level: 2 });
	await expect(labels).toHaveText([/With Compose/, /Without a container/]);
	await expect(labels.first().locator('+ p')).toHaveText(COMPOSE_COMMAND);
	await expect(labels.last().locator('+ p')).toHaveText('infra-server set-password');
	await expect(passwordField(page)).toHaveCount(0);
	await expect(signInButton(page)).toHaveCount(0);
	await expect(shell(page)).toHaveCount(0);
	await expect(pageName(page, 'Settings')).toHaveCount(0);

	// Somebody ran the command. Until now, the page asked one time and not two times at once.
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
	// No page went away, so the focus stays where the browser put it.
	await expect(page.locator('body')).toBeFocused();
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
	const entries = await page.evaluate(() => history.length);
	await passwordField(page).fill(PASSWORD);
	await page.keyboard.press('Enter');
	await expect(pageName(page, 'Home')).toBeVisible();
	await expect(page).toHaveURL('/');
	// Home takes the place of /sign-in, so that Back does not open /sign-in and come here again.
	expect(await page.evaluate(() => history.length)).toBe(entries);
	await expect(page.getByText(/sign in/i)).toHaveCount(0);
	expect(server.signIns).toEqual([PASSWORD]);
});

// From 1280px the sidebar has words, and below it only icons.
for (const width of [1280, 1279]) {
	test(`the user menu shows the local account and its Role at ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		await page.goto('/');
		await expect(userMenu(page)).toBeVisible();
		await userMenu(page).click();
		const menu = page.getByRole('menu');
		await expectSeen(menu.getByText('Local account'));
		await expectSeen(menu.getByText('Administrator'));
		await expect(menu.getByRole('menuitem', { name: 'Sign out' })).toBeVisible();
		expect(server.sessionAsked).toBe(1);
		await expect(passwordField(page)).toHaveCount(0);
	});
}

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
	await expect(page.getByRole('alert')).toHaveText('Infra did not accept this password.');
	await expectSeen(page.getByRole('alert'));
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
	{ seconds: 59, wait: /\b59 seconds\b/ },
	// The longest wait before the block. The page rounds up, so that nobody tries again too early.
	{ seconds: 64, wait: /\b2 minutes\b/ },
	{ seconds: 900, wait: /\b15 minutes\b/ },
	{ seconds: undefined, wait: /\bsome minutes\b/ }
]) {
	const time = seconds === undefined ? 'no time' : `${seconds} s`;
	test(`too many attempts give the time to wait: ${time}`, async ({ page, server }) => {
		server.session = undefined;
		server.signInAnswer = tooManyAttempts(seconds);
		await page.goto('/');
		await expect(passwordField(page)).toBeVisible();
		await passwordField(page).fill(PASSWORD);
		await signInButton(page).click();
		await expect(page.getByRole('alert')).toHaveText(wait);
		await expectSeen(page.getByRole('alert'));
		await expect(page.getByText('message-of-the-server')).toHaveCount(0);
		await expect(shell(page)).toHaveCount(0);
		expect(server.signIns).toEqual([PASSWORD]);
	});
}

const UNREACHABLE = "Infra can't be reached.";
const noState = [
	{ name: 'no answer', answer: answers.networkError, sentence: UNREACHABLE },
	{ name: 'a page of a proxy', answer: answers.proxyPage, sentence: UNREACHABLE },
	// Only Infra can say that the session ended, so this is not a sign-out.
	{ name: 'a 401 of a proxy', answer: answers.proxyRefusal, sentence: UNREACHABLE },
	{ name: 'JSON of another program', answer: answers.otherProgram, sentence: UNREACHABLE },
	// A 200 with JSON that the contract does not have for this operation.
	{ name: 'JSON of another shape', answer: answers.ready, sentence: UNREACHABLE },
	{
		name: 'a database that is down',
		answer: answers.databaseDown,
		sentence: "Infra can't use its database."
	}
];

for (const { name, answer, sentence } of noState) {
	test(`without the state of sign-in (${name}), the page asks to try again`, async ({
		page,
		server
	}) => {
		server.session = undefined;
		server.methodsAnswer = answer;
		await page.goto('/settings');
		await expect(page.getByRole('alert')).toHaveText(sentence);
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

	// Much longer than each password of the command: the form must not cut it.
	const long = `${PASSWORD}-${'x'.repeat(2000)}`;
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
	await expectSeen(page.getByText('You signed out.'));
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
	await expectSeen(page.getByText('Your session ended.'));
	await expect(pageName(page, 'Sign in')).toBeFocused();
	await expect(page).toHaveTitle('Sign in - Infra');
	await expect(shell(page)).toHaveCount(0);
	await expect(pageName(page, 'Settings')).toHaveCount(0);

	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(pageName(page, 'Settings')).toBeVisible();
	await expect(page).toHaveURL('/settings');
	await expect(page.getByText(/session ended/i)).toHaveCount(0);
});

for (const { name, answer, sentence } of noState) {
	test(`without an answer to a sign-in (${name}), the typed password stays`, async ({
		page,
		server
	}) => {
		server.session = undefined;
		server.signInAnswer = answer;
		await page.goto('/');
		await expect(passwordField(page)).toBeVisible();
		await passwordField(page).fill(PASSWORD);
		await signInButton(page).click();
		await expect(page.getByRole('alert')).toHaveText(sentence);
		await expectSeen(page.getByRole('alert'));
		await expect(passwordField(page)).toHaveValue(PASSWORD);
		await expect(passwordField(page)).not.toHaveAttribute('aria-invalid', 'true');
		await expect(shell(page)).toHaveCount(0);

		server.signInAnswer = undefined;
		await signInButton(page).click();
		await expect(userMenu(page)).toBeVisible();
		expect(server.signIns).toEqual([PASSWORD, PASSWORD]);
	});
}

test('a sign-in from another address names the setting INFRA_URL', async ({ page, server }) => {
	server.session = undefined;
	server.signInAnswer = answers.wrongOrigin;
	await page.goto('/');
	await expect(passwordField(page)).toBeVisible();
	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(page.getByRole('alert')).toHaveText(
		'Infra accepts a sign-in only at its own address. Open the address in its setting INFRA_URL.'
	);
	await expectSeen(page.getByRole('alert'));
	await expect(page.getByText('message-of-the-server')).toHaveCount(0);
	await expect(shell(page)).toHaveCount(0);
});

for (const { name, answer, sentence } of noState) {
	test(`without an answer about the session (${name}), the shell has the band and no user menu`, async ({
		page,
		server
	}) => {
		server.sessionAnswer = answer;
		await page.goto('/settings');
		// Only the sentence: the page shows no data, so the band has no time of the data.
		await expect(page.getByRole('alert')).toHaveText(sentence);
		await expectSeen(page.getByRole('alert'));
		await expect(shell(page)).toBeVisible();
		await expect(userMenu(page)).toHaveCount(0);
		await expect(passwordField(page)).toHaveCount(0);

		server.sessionAnswer = undefined;
		await page.getByRole('button', { name: 'Try again' }).click();
		await expect(userMenu(page)).toBeVisible();
		await expect(page.getByRole('alert')).toHaveCount(0);
		expect(server.sessionAsked).toBe(2);
	});
}

for (const { name, answer } of noState) {
	test(`a sign-out that fails (${name}) says so, and the page stays`, async ({ page, server }) => {
		server.signOutAnswer = answer;
		await page.goto('/settings');
		const signOut = async () => {
			await userMenu(page).click();
			await page.getByRole('menuitem', { name: 'Sign out' }).click();
		};
		await signOut();
		await expect(page.getByRole('alert')).toHaveText('Infra did not sign you out. Try again.');
		const announced = await page.getByRole('alert').elementHandle();
		await signOut();
		// A screen reader says an alert again only when it is a new element.
		await expect.poll(() => announced?.evaluate((element) => element.isConnected)).toBe(false);
		await expectSeen(page.getByRole('alert'));
		await expect(pageName(page, 'Settings')).toBeVisible();
		await expect(passwordField(page)).toHaveCount(0);
		// The alert is about the try on this page, so a page change removes it.
		await shell(page).getByRole('link', { name: 'Home' }).click();
		await expect(pageName(page, 'Home')).toBeVisible();
		await expect(page.getByRole('alert')).toHaveCount(0);

		server.signOutAnswer = undefined;
		await signOut();
		await expect(passwordField(page)).toBeVisible();
		await expect(page.getByRole('alert')).toHaveCount(0);
		expect(server.signOuts).toBe(3);
	});
}

test('the focus goes to the name of the page that takes the place of another one', async ({
	page,
	server
}) => {
	await page.goto('/settings');
	await userMenu(page).click();
	server.localAccount = 'no_password';
	await page.getByRole('menuitem', { name: 'Sign out' }).click();
	await expect(pageName(page, NO_PASSWORD)).toBeFocused();
	await expectSeen(page.getByText('You signed out.'));
	await page.getByRole('button', { name: 'Check again' }).click();
	await expect(page.getByRole('status')).toHaveText('There is still no password.');
	await expect(page.getByRole('button', { name: 'Check again' })).toBeFocused();
	server.localAccount = 'on';
	await page.getByRole('button', { name: 'Check again' }).click();
	await expect(pageName(page, 'Sign in')).toBeFocused();
	await passwordField(page).fill(PASSWORD);
	await page.keyboard.press('Enter');
	await expect(pageName(page, 'Settings')).toBeFocused();
});

test('a sign-in in a narrow window moves the focus to the title that the window shows', async ({
	page,
	server
}) => {
	server.session = undefined;
	await page.setViewportSize({ width: 1023, height: 900 });
	await page.goto('/settings/personal');
	await passwordField(page).fill(PASSWORD);
	await page.keyboard.press('Enter');
	await expect(page.getByRole('heading', { level: 2, name: 'Personal' })).toBeFocused();
});

test('Try again without a session moves the focus to the name of the sign-in page', async ({
	page,
	server
}) => {
	server.session = undefined;
	server.methodsAnswer = answers.networkError;
	await page.goto('/');
	const tryAgain = page.getByRole('button', { name: 'Try again' });
	await tryAgain.focus();
	await page.keyboard.press('Enter');
	await expect.poll(() => server.methodsAsked).toBe(2);
	await expect(tryAgain).toBeFocused();
	server.methodsAnswer = undefined;
	await page.keyboard.press('Enter');
	await expect(pageName(page, 'Sign in')).toBeFocused();
});

test('the page says "still" only after a second answer that no password is set', async ({
	page,
	server
}) => {
	server.session = undefined;
	server.localAccount = 'no_password';
	server.methodsAnswer = answers.networkError;
	await page.goto('/');
	await expect(page.getByRole('alert')).toBeVisible();
	server.methodsAnswer = undefined;
	await page.getByRole('button', { name: 'Try again' }).click();
	await expect(pageName(page, NO_PASSWORD)).toBeFocused();
	await expect(page.getByRole('status')).toHaveText('');
	await page.getByRole('button', { name: 'Check again' }).click();
	await expect(page.getByRole('status')).toHaveText('There is still no password.');
	await expectSeen(page.getByRole('status'));
});

test('a sign-out after the session ended is not a failure', async ({ page, server }) => {
	await page.goto('/settings');
	await userMenu(page).click();
	server.session = undefined;
	await page.getByRole('menuitem', { name: 'Sign out' }).click();
	await expect(passwordField(page)).toBeVisible();
	await expect(page.getByText(/signed out/i)).toBeVisible();
	await expect(page.getByRole('alert')).toHaveCount(0);
	expect(server.signOuts).toBe(1);
});

test('a page change without an answer about the session keeps the shell', async ({
	page,
	server
}) => {
	await page.goto('/');
	await expect(userMenu(page)).toBeVisible();
	server.sessionAnswer = answers.databaseDown;
	const answered = page.waitForResponse('**/api/v1/sessions/current');
	await shell(page).getByRole('link', { name: 'Settings' }).click();
	await (await answered).finished();
	await expect(pageName(page, 'Settings')).toBeVisible();
	await expect(userMenu(page)).toBeVisible();
	await expect(page.getByRole('alert')).toHaveCount(0);
});

const holdSession = () => hold((route) => route.fulfill({ json: administrator }));

test('the page shows nothing before it knows who uses it', async ({ page, server }) => {
	const held = holdSession();
	server.sessionAnswer = held.answer;
	await page.goto('/settings');
	await expect.poll(() => server.sessionAsked).toBe(1);
	await expect.poll(() => server.asked).toBe(1);
	await expect(shell(page)).toHaveCount(0);
	await expect(page.getByRole('heading')).toHaveCount(0);
	held.release();
	await expect(userMenu(page)).toBeVisible();
});

test('an old answer about the session does not open the page after a sign-out', async ({
	page,
	server
}) => {
	await page.goto('/');
	await expect(userMenu(page)).toBeVisible();
	const held = holdSession();
	server.sessionAnswer = held.answer;
	await shell(page).getByRole('link', { name: 'Settings' }).click();
	await expect.poll(() => server.sessionAsked).toBe(2);
	await userMenu(page).click();
	await page.getByRole('menuitem', { name: 'Sign out' }).click();
	await expect(passwordField(page)).toBeVisible();
	const answered = page.waitForResponse('**/api/v1/sessions/current');
	held.release();
	await (await answered).finished();
	// The page got the answer when the next task of its script runs.
	await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 100)));
	await expect(passwordField(page)).toBeVisible();
	await expect(shell(page)).toHaveCount(0);
});

// Browser tests: the form for a new proof to join, its end date, and the sign-in that it needs.
import type { Locator, Page } from '@playwright/test';
import {
	PASSWORD,
	administrator,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	test
} from './built-interface';
import { daysFromNow, endNotPermitted, joinProof, useServerClock } from './join-proofs';

const CREATE_PROOF = 'Create a proof to join';
const NEEDS_SIGN_IN = 'This needs a sign-in from the last 15 minutes.';
const SIGN_IN_AGAIN = 'Sign in again to save this. What you entered stays here.';
const CONFIRMATION = 'No new Machine can join with this proof. Machines that joined stay.';
/** The three facts of the alert. The proof exists possibly, and Infra showed it to nobody. */
const POSSIBLY_CREATED = ['possibly in the list', 'nobody can show it', 'withdraw it'];
const ONE_SENTENCE = /^[^.!?]+[.!?]$/;
const IN_3_WEEKS = '2026-04-01T12:00';
/** 7 days from now. The field has no seconds. */
const PROPOSED = /^2026-03-17T09:1[23]$/;

const sidebar = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const detail = (page: Page) => page.locator('main');
const title = (page: Page) => page.getByRole('heading', { level: 2, name: 'Joining' });
const rows = (page: Page) => detail(page).getByRole('listitem');
const createProof = (page: Page) => page.getByRole('button', { name: CREATE_PROOF });
const endField = (page: Page) => detail(page).locator('input[type="datetime-local"]');
const create = (page: Page) => detail(page).getByRole('button', { name: 'Create', exact: true });
const cancel = (page: Page) => detail(page).getByRole('button', { name: 'Cancel' });
const passwordField = (page: Page) => detail(page).getByLabel('Password', { exact: true });
const signInButton = (page: Page) => detail(page).getByRole('button', { name: 'Sign in' });
const codeBlock = (page: Page) => detail(page).locator('pre, code').first();
const confirmation = (page: Page) => detail(page).getByText(CONFIRMATION, { exact: true });
const said = (page: Page, sentence: string) => detail(page).getByText(sentence, { exact: true });

/** The sentence that a screen reader says with the field. */
const descriptionOf = (field: Locator) =>
	field.evaluate((input) =>
		(input.getAttribute('aria-describedby') ?? '')
			.split(/\s+/)
			.map((id) => document.getElementById(id)?.textContent?.trim() ?? '')
			.join(' ')
	);

async function openForm(page: Page) {
	await page.goto('/settings/joining');
	await expectSeen(createProof(page));
	await createProof(page).click();
	await expect(endField(page)).toBeVisible();
}

test.beforeEach(({ page }) => useServerClock(page));

test('the form has an end date 7 days from now, in the time zone of the browser', async ({
	page,
	server
}) => {
	await openForm(page);
	// Without seconds, so that a person can type the time.
	await expect(endField(page)).toHaveValue(PROPOSED);
	await expect(endField(page)).toBeEditable();
	await expect(endField(page)).toHaveAccessibleName(/Europe\/London/);
	await expect(endField(page)).toHaveAccessibleName(/365 days/);
	await expect(endField(page)).not.toHaveAttribute('aria-invalid', 'true');
	await expectSeen(create(page));
	await expectSeen(cancel(page));
	// Create is the lime button now, so the button that opened the form is not there.
	await expect(createProof(page)).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(1);
	await expect(page.getByRole('dialog')).toHaveCount(0);

	await cancel(page).click();
	await expect(endField(page)).toHaveCount(0);
	await expectSeen(createProof(page));
	await expect(createProof(page)).toBeFocused();

	// The form begins again with its proposal, and not with what a person left in it.
	await createProof(page).click();
	await endField(page).fill(IN_3_WEEKS);
	await cancel(page).click();
	await createProof(page).click();
	await expect(endField(page)).toHaveValue(PROPOSED);
	expect(server.joining.created).toEqual([]);
});

test('a half typed end date gets the sentence of the page, not the one of the browser', async ({
	page,
	server
}) => {
	await openForm(page);
	await endField(page).focus();
	// This removes only the day, so the field has the other parts and no value.
	await page.keyboard.press('Backspace');
	await expect(endField(page)).toHaveValue('');
	expect(await endField(page).evaluate((input: HTMLInputElement) => input.validity.badInput)).toBe(
		true
	);
	await create(page).click();
	await expect(endField(page)).toHaveAttribute('aria-invalid', 'true');
	await expect(endField(page)).toHaveAccessibleDescription(/Enter a date/);
	expect(server.joining.created).toEqual([]);
});

test('a screen reader says the sentence also when the focus stays in the field', async ({
	page
}) => {
	await openForm(page);
	// The region is there before its text, or a screen reader does not follow it.
	const region = detail(page).locator('form [aria-live=polite]');
	await expect(region).toHaveText('');
	await endField(page).fill('');
	await endField(page).press('Enter');
	await expect(region).toHaveText('Enter a date and a time.');
	await expect(endField(page)).toBeFocused();
	// The same sentence is said again only when it is a new element.
	const first = await region.getByRole('paragraph').elementHandle();
	await endField(page).press('Enter');
	await expect.poll(() => first?.evaluate((old) => old.isConnected)).toBe(false);
	await expect(region).toHaveText('Enter a date and a time.');
});

test.describe('in a time zone that is not UTC', () => {
	test.use({ timezoneId: 'Pacific/Auckland' });

	test('Create sends the instant of the time that the person typed', async ({ page, server }) => {
		await openForm(page);
		await expect(endField(page)).toHaveValue(/^2026-03-17T22:1[23]$/);
		await expect(endField(page)).toHaveAccessibleName(/Pacific\/Auckland/);
		// Auckland is 13 hours before UTC now, and 12 hours on this day in April.
		await endField(page).fill('2026-04-10T08:00');
		await create(page).click();
		await expectSeen(codeBlock(page));
		await expectSeen(detail(page).getByText(/until 10 April 2026, 08:00\./));
		expect(server.joining.created.map((end) => Date.parse(end))).toEqual([
			Date.UTC(2026, 3, 9, 20, 0)
		]);
	});
});

for (const { name, value, says } of [
	{ name: 'an empty end date', value: '', says: /Enter a date/ },
	{ name: 'an end date before now', value: '2026-03-10T09:12', says: /in the future/ },
	{
		name: 'an end date more than 365 days from now',
		value: '2027-03-10T09:13',
		says: /at most 365 days/
	},
	// On 29 March 2026 the clocks in London go from 01:00 to 02:00.
	{ name: 'a time that the clock change skips', value: '2026-03-29T01:30', says: /skip/ }
]) {
	test(`${name} gets a sentence below the field, and nothing is sent`, async ({ page, server }) => {
		await openForm(page);
		await endField(page).fill(value);
		await create(page).click();
		await expect(endField(page)).toHaveAttribute('aria-invalid', 'true');
		await expect(endField(page)).toBeFocused();
		await expect(endField(page)).toHaveAccessibleDescription(ONE_SENTENCE);
		await expect(endField(page)).toHaveAccessibleDescription(says);
		await expect(endField(page)).toHaveValue(value);
		const sentence = said(page, await descriptionOf(endField(page)));
		await expectSeen(sentence);
		const field = await endField(page).boundingBox();
		const below = await sentence.boundingBox();
		expect(below?.y).toBeGreaterThanOrEqual((field?.y ?? 0) + (field?.height ?? Infinity));
		await expect(codeBlock(page)).toHaveCount(0);

		// Each request that the page sent is in the list, also an earlier one.
		await endField(page).fill(IN_3_WEEKS);
		await create(page).click();
		await expectSeen(codeBlock(page));
		expect(server.joining.created).toHaveLength(1);
	});
}

test('Create sends an end date that is almost 365 days from now', async ({ page, server }) => {
	await openForm(page);
	await endField(page).fill('2027-03-10T09:12');
	await create(page).click();
	await expectSeen(codeBlock(page));
	expect(server.joining.created).toEqual(['2027-03-10T09:12:00.000Z']);
});

test('an end date that only the Server refuses gets the same sentence, and stays', async ({
	page,
	server
}) => {
	// The clock of the browser is wrong, so only the Server knows that the date is not permitted.
	server.joining.createAnswer = endNotPermitted;
	await openForm(page);
	await endField(page).fill(IN_3_WEEKS);
	await create(page).click();
	await expect(endField(page)).toHaveAttribute('aria-invalid', 'true');
	await expect(endField(page)).toBeFocused();
	await expect(endField(page)).toHaveAccessibleDescription(ONE_SENTENCE);
	await expect(endField(page)).toHaveValue(IN_3_WEEKS);
	const refused = await descriptionOf(endField(page));
	await expectSeen(said(page, refused));
	await expect(page.getByRole('alert')).toHaveCount(0);
	await expect(page.getByText('message-of-the-server')).toHaveCount(0);
	await expect(codeBlock(page)).toHaveCount(0);
	expect(server.joining.created).toHaveLength(1);

	// The page says the same when it sees the wrong date itself.
	await endField(page).fill('2026-03-10T09:12');
	await create(page).click();
	await expect(endField(page)).toBeFocused();
	await expect(endField(page)).toHaveAccessibleDescription(refused);
	await expect(endField(page)).toHaveAttribute('aria-invalid', 'true');
	expect(server.joining.created).toHaveLength(1);
});

test('an old sign-in asks for the password before the form opens, and the page stays', async ({
	page,
	server
}) => {
	await page.goto('/settings/joining');
	await expectSeen(createProof(page));
	// The page learned at its start that the sign-in was new. Now it is older than 15 minutes.
	server.session = { ...administrator, is_recent: false };
	await createProof(page).click();
	await expectSeen(said(page, NEEDS_SIGN_IN));
	await expect(passwordField(page)).toBeVisible();
	await expect(endField(page).or(createProof(page))).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(1);

	// A wrong password, as on the sign-in page.
	await passwordField(page).fill('not-the-password');
	await signInButton(page).click();
	await expect(passwordField(page)).toBeFocused();
	await expect(passwordField(page)).toHaveAttribute('aria-invalid', 'true');
	await expect(page.getByRole('alert')).toHaveText('Infra did not accept this password.');
	await expectSeen(said(page, NEEDS_SIGN_IN));
	await expect(sidebar(page)).toBeVisible();

	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(endField(page)).toHaveValue(PROPOSED);
	await expect(passwordField(page)).toHaveCount(0);
	await expect(said(page, NEEDS_SIGN_IN)).toHaveCount(0);
	// The form that had the focus went away, and the page of the sign-in never took this place.
	await expect(page.locator('body')).not.toBeFocused();
	await expect(page).toHaveURL('/settings/joining');
	await expectSeen(title(page));
	await expect(page.getByRole('heading', { level: 1 })).toHaveText(['Settings']);
	expect(server.signIns).toEqual(['not-the-password', PASSWORD]);
	expect(server.joining.created).toEqual([]);
});

test('a sign-in that is too old at the save asks for the password, and the date stays', async ({
	page,
	server
}) => {
	await openForm(page);
	await endField(page).fill(IN_3_WEEKS);
	server.session = { ...administrator, is_recent: false };
	await create(page).click();
	await expectSeen(said(page, SIGN_IN_AGAIN));
	await expect(passwordField(page)).toBeVisible();
	await expect(said(page, NEEDS_SIGN_IN)).toHaveCount(0);
	await expect(createProof(page).or(codeBlock(page))).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(1);
	expect(server.joining.created).toHaveLength(1);

	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expect(endField(page)).toHaveValue(IN_3_WEEKS);
	await expect(passwordField(page).or(said(page, SIGN_IN_AGAIN))).toHaveCount(0);
	await expect(page.locator('body')).not.toBeFocused();
	// Nothing is sent by itself: the form is still there for the click, and the click is the second request.
	await create(page).click();
	await expectSeen(codeBlock(page));
	expect(server.joining.created).toHaveLength(2);
	expect(server.joining.tokens).toHaveLength(1);
});

for (const { name, answer } of [
	{ name: 'a database that is away', answer: answers.databaseDown },
	{ name: 'a page of a proxy', answer: answers.proxyPage },
	// Its code is not one of Infra, so it says nothing about the proof.
	{ name: 'an answer of another program', answer: answers.otherProgram },
	{ name: 'no answer in 5 s', answer: answers.silence }
]) {
	test(`without a useful answer to Create (${name}), the alert says that the proof is possibly in the list`, async ({
		page,
		server
	}) => {
		// The Server made the proof, and its answer did not arrive.
		const lost = joinProof('2026-04-01T11:00:00.000000Z', daysFromNow(0));
		server.joining.createAnswer = (route) => {
			server.joining.all.push(lost);
			return answer(route);
		};
		await openForm(page);
		await endField(page).fill(IN_3_WEEKS);
		await create(page).click();
		// The page waits 5 s for an answer.
		await expect(page.getByRole('alert')).toBeVisible({ timeout: 15_000 });
		for (const fact of POSSIBLY_CREATED) {
			await expect(page.getByRole('alert')).toContainText(fact, { ignoreCase: true });
		}
		await expect(detail(page).getByRole('alert')).toHaveCount(1);
		await expectSeen(page.getByRole('alert'));
		await expect(page.getByText('message-of-the-server')).toHaveCount(0);
		await expect(endField(page)).toHaveValue(IN_3_WEEKS);
		await expect(endField(page)).not.toHaveAttribute('aria-invalid', 'true');
		await expect(codeBlock(page)).toHaveCount(0);
		// The list is new, so that the person finds the proof to withdraw.
		await expect.poll(() => server.joining.listAsked).toBe(2);
		await cancel(page).click();
		await expect(rows(page)).toHaveCount(1);
		const end = new Date(lost.expires_at).toISOString();
		await expectSeen(rows(page).locator(`time[datetime="${end}"]`));
		await expectSeen(rows(page).getByRole('button', { name: /^Withdraw/ }));
		expect(server.joining.created).toHaveLength(1);
	});
}

test('only one of the form, the password form, the new proof and a confirmation is open', async ({
	page,
	server
}) => {
	server.joining.all = [joinProof(daysFromNow(30), daysFromNow(-1), 3)];
	const [form, password, proof, confirming] = [
		endField(page),
		passwordField(page),
		codeBlock(page),
		confirmation(page)
	];
	/** `shown` is open. The three others and each button that opens one of them are not there. */
	const expectOnly = async (shown: Locator) => {
		await expectSeen(shown);
		const others = [form, password, proof, confirming].filter((one) => one !== shown);
		for (const other of others) await expect(other).toHaveCount(0);
		await expect(createProof(page)).toHaveCount(0);
		await expect(rows(page).getByRole('button', { name: /^Withdraw/ })).toHaveCount(0);
		await expect(page.getByRole('dialog').or(page.getByRole('alertdialog'))).toHaveCount(0);
	};
	await openForm(page);
	await expectOnly(form);
	await cancel(page).click();

	await rows(page)
		.getByRole('button', { name: /^Withdraw/ })
		.click();
	await expectOnly(confirming);
	await page.keyboard.press('Escape');
	await expect(confirming).toHaveCount(0);

	server.session = { ...administrator, is_recent: false };
	await createProof(page).click();
	await expectOnly(password);
	await passwordField(page).fill(PASSWORD);
	await signInButton(page).click();
	await expectOnly(form);
	await create(page).click();
	await expectOnly(proof);
});

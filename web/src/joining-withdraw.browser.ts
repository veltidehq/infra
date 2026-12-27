// Browser tests: the withdrawal of a proof to join, with its confirmation in place.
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
import { NOW, daysFromNow, joinProof, useServerClock } from './join-proofs';

const CREATE_PROOF = 'Create a proof to join';
const NEEDS_SIGN_IN = 'This needs a sign-in from the last 15 minutes.';
const CONFIRMATION = 'No new Machine can join with this proof. Machines that joined stay.';
const NOT_USED = 'No Machine used it yet';

const detail = (page: Page) => page.locator('main');
const title = (page: Page) => page.getByRole('heading', { level: 2, name: 'Joining' });
const rows = (page: Page) => detail(page).getByRole('listitem');
const endedTitle = (page: Page) => detail(page).getByRole('heading', { name: /^\s*Ended/ });
const createProof = (page: Page) => page.getByRole('button', { name: CREATE_PROOF });
const withdraw = (row: Locator) => row.getByRole('button', { name: /^Withdraw/ });
const sentence = (row: Locator) => row.getByText(CONFIRMATION, { exact: true });
const cancel = (row: Locator) => row.getByRole('button', { name: 'Cancel' });
const confirm = (row: Locator) => row.getByRole('button', { name: 'Confirm' });
const tryAgain = (page: Page) => page.getByRole('button', { name: 'Try again' });
const passwordField = (page: Page) => detail(page).getByLabel('Password', { exact: true });
/** What a screen reader says without a move of the focus. */
const polite = (page: Page) => page.getByRole('status');

/** Two valid proofs and one that ended, in the order of the Server. */
const proofs = () => [
	joinProof(daysFromNow(2), daysFromNow(-5), 3),
	joinProof(daysFromNow(40), daysFromNow(-1), 1),
	joinProof(daysFromNow(-3), daysFromNow(-10))
];

test.beforeEach(async ({ page, server }) => {
	await useServerClock(page);
	server.joining.all = proofs();
	await page.goto('/settings/joining');
	await expect(rows(page)).toHaveCount(3);
});

test('Withdraw changes in place to one sentence, then Cancel, then Confirm', async ({
	page,
	server
}) => {
	const row = rows(page).first();
	const [first] = server.joining.list;
	await withdraw(row).focus();
	await page.keyboard.press('Enter');
	await expect(sentence(row)).toBeFocused();
	await expectSeen(sentence(row));
	await expect(withdraw(row)).toHaveCount(0);
	await expect(detail(page).getByText(CONFIRMATION)).toHaveCount(1);
	await page.keyboard.press('Tab');
	await expect(cancel(row)).toBeFocused();
	await page.keyboard.press('Tab');
	await expect(confirm(row)).toBeFocused();
	// Confirm is grey, and the lime button of the panel is not there during a confirmation.
	await expectSeen(confirm(row));
	await expect(createProof(page)).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(0);
	await expect(page.getByRole('dialog').or(page.getByRole('alertdialog'))).toHaveCount(0);
	// The row still says which proof this is.
	await expectSeen(row.getByText('3 Machines', { exact: true }));

	await page.keyboard.press('Enter');
	await expect(endedTitle(page).or(rows(page))).toHaveText([
		/1 Machine/,
		/^\s*Ended/,
		/3 Machines/,
		new RegExp(NOT_USED)
	]);
	expect(server.joining.withdrawn).toEqual([first?.id]);
});

test('Escape and Cancel put the focus back on Withdraw, and nothing is sent', async ({
	page,
	server
}) => {
	const row = rows(page).nth(1);
	await withdraw(row).focus();
	await page.keyboard.press('Enter');
	await expect(sentence(row)).toBeFocused();
	await page.keyboard.press('Escape');
	await expect(sentence(row)).toHaveCount(0);
	await expect(withdraw(row)).toBeFocused();

	await page.keyboard.press('Enter');
	await expect(sentence(row)).toBeFocused();
	await page.keyboard.press('Tab');
	await page.keyboard.press('Enter');
	await expect(sentence(row)).toHaveCount(0);
	await expect(withdraw(row)).toBeFocused();

	// A held Tab goes on from Confirm, and does not stay there.
	await withdraw(row).click();
	await cancel(row).focus();
	await page.keyboard.down('Tab');
	await expect(confirm(row)).toBeFocused();
	await page.keyboard.down('Tab');
	await page.keyboard.up('Tab');
	await expect(confirm(row)).not.toBeFocused();
	await cancel(row).click();

	// Escape also works from Confirm.
	await withdraw(row).click();
	await confirm(row).focus();
	await page.keyboard.press('Escape');
	await expect(sentence(row)).toHaveCount(0);
	await expect(withdraw(row)).toBeFocused();
	await expectSeen(createProof(page));
	// A withdrawal that the page sent would be at the Server before the new list.
	await page.reload();
	await expect(rows(page).getByRole('button', { name: /^Withdraw/ })).toHaveCount(2);
	expect(server.joining.withdrawn).toEqual([]);
});

test('Escape closes an open menu first, and the confirmation stays', async ({ page }) => {
	const row = rows(page).first();
	await withdraw(row).click();
	await expect(sentence(row)).toBeFocused();
	await page.getByRole('navigation', { name: 'Main' }).getByRole('button').click();
	await expect(page.getByRole('menu')).toBeVisible();
	await page.keyboard.press('Escape');
	await expect(page.getByRole('menu')).toHaveCount(0);
	await expectSeen(sentence(row));
	// The next Escape is for the confirmation.
	await page.keyboard.press('Escape');
	await expect(sentence(row)).toHaveCount(0);
	await expect(withdraw(row)).toBeFocused();
});

test('Confirm ignores a key press that began before it appeared', async ({ page, server }) => {
	const row = rows(page).first();
	const [first] = server.joining.list;
	await withdraw(row).focus();
	await page.keyboard.down('Enter');
	await expect(sentence(row)).toBeFocused();
	// The person still holds the key and reaches Confirm, and the keyboard repeats the press.
	await confirm(row).focus();
	await page.keyboard.down('Enter');
	await page.keyboard.up('Enter');
	await expect(confirm(row)).toBeFocused();
	await expectSeen(sentence(row));
	await page.keyboard.press('Escape');
	await expect(withdraw(row)).toBeFocused();
	// A withdrawal that the page sent would be at the Server before the new list.
	await page.reload();
	await expect(withdraw(rows(page).first())).toBeVisible();
	expect(server.joining.withdrawn).toEqual([]);

	// A press that begins on Confirm withdraws the proof.
	await withdraw(row).focus();
	await page.keyboard.press('Enter');
	await expect(sentence(row)).toBeFocused();
	await confirm(row).focus();
	await page.keyboard.press('Enter');
	await expect(endedTitle(page).or(rows(page))).toHaveText([/./, /^\s*Ended/, /3 Machines/, /./]);
	expect(server.joining.withdrawn).toEqual([first?.id]);
});

test('a withdrawn proof is below the ended ones with the time, and the focus is on the title', async ({
	page,
	server
}) => {
	const [first, second] = server.joining.list;
	const said = polite(page).filter({ hasText: 'The proof is withdrawn.' });
	await withdraw(rows(page).first()).click();
	await confirm(rows(page).first()).click();
	await expect(endedTitle(page).or(rows(page))).toHaveText([
		/1 Machine/,
		/^\s*Ended/,
		/3 Machines/,
		new RegExp(NOT_USED)
	]);
	// The newest end is the first one below the heading.
	const row = rows(page).nth(1);
	const ended = row.locator(`time[datetime="${new Date(NOW).toISOString()}"]`);
	await expect(ended).toHaveText(/10 Mar(ch)? 2026.+09:12/);
	await expectSeen(ended);
	await expect(row.getByRole('button')).toHaveCount(0);
	await expect(detail(page).getByText(CONFIRMATION)).toHaveCount(0);
	// The confirmation with the focus went away. A screen reader says the result without the focus.
	await expect(title(page)).toBeFocused();
	await expect(said).toHaveCount(1);
	await expect(page.getByRole('alert')).toHaveCount(0);
	await expectSeen(createProof(page));
	expect(await countLimeButtons(page)).toBe(1);
	expect(server.joining.withdrawn).toEqual([first?.id]);

	// Only a sentence that went away is said again for the next proof.
	await withdraw(rows(page).first()).click();
	await expect(sentence(rows(page).first())).toBeFocused();
	await expect(said).toHaveCount(0);
	await confirm(rows(page).first()).click();
	await expect(said).toHaveCount(1);
	expect(server.joining.withdrawn).toEqual([first?.id, second?.id]);
});

test('an old sign-in asks for the password before the confirmation', async ({ page, server }) => {
	const row = rows(page).first();
	const [first] = server.joining.list;
	// The page learned at its start that the sign-in was new. Now it is older than 15 minutes.
	server.session = { ...administrator, is_recent: false };
	await withdraw(row).click();
	await expectSeen(detail(page).getByText(NEEDS_SIGN_IN, { exact: true }));
	await expect(passwordField(page)).toBeVisible();
	await expect(detail(page).getByText(CONFIRMATION).or(createProof(page))).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(1);

	await passwordField(page).fill(PASSWORD);
	await detail(page).getByRole('button', { name: 'Sign in' }).click();
	// Nothing is sent by itself: the person still confirms.
	await expectSeen(sentence(row));
	await expect(passwordField(page)).toHaveCount(0);
	await expect(page.locator('body')).not.toBeFocused();
	await expect(page).toHaveURL('/settings/joining');
	await confirm(row).click();
	await expect(endedTitle(page).or(rows(page))).toHaveText([/./, /^\s*Ended/, /3 Machines/, /./]);
	expect(server.joining.withdrawn).toEqual([first?.id]);
});

for (const { name, answer } of [
	{ name: 'a database that is away', answer: answers.databaseDown },
	{ name: 'no answer', answer: answers.networkError }
]) {
	test(`a withdrawal that fails (${name}) gives an alert with Try again, and the proof stays`, async ({
		page,
		server
	}) => {
		const [first] = server.joining.list;
		server.joining.withdrawAnswer = answer;
		await withdraw(rows(page).first()).click();
		await confirm(rows(page).first()).click();
		await expect(detail(page).getByRole('alert')).toHaveCount(1);
		await expectSeen(page.getByRole('alert'));
		// The page has its own sentence. The one of the server is not for a person.
		await expect(page.getByRole('alert')).toHaveText(/[a-z][.!?]\s*$/);
		await expect(page.getByText('message-of-the-server')).toHaveCount(0);
		await expectSeen(tryAgain(page));
		// Try again is grey, and the lime button of the panel is not there during a confirmation.
		expect(await countLimeButtons(page)).toBe(0);
		// The proof is still above the heading of the ended ones.
		await expect(endedTitle(page).or(rows(page))).toHaveText([
			/3 Machines/,
			/1 Machine/,
			/^\s*Ended/,
			new RegExp(NOT_USED)
		]);

		// A screen reader says the sentence again only when the alert is a new element.
		const alert = await page.getByRole('alert').elementHandle();
		await tryAgain(page).click();
		await expect.poll(() => alert?.evaluate((old) => old.isConnected)).toBe(false);
		await expect(page.getByRole('alert')).toHaveCount(1);

		server.joining.withdrawAnswer = undefined;
		await tryAgain(page).click();
		await expect(endedTitle(page).or(rows(page))).toHaveText([/./, /^\s*Ended/, /3 Machines/, /./]);
		await expect(page.getByRole('alert')).toHaveCount(0);
		// The button with the focus went away.
		await expect(title(page)).toBeFocused();
		expect(server.joining.withdrawn).toEqual([first?.id, first?.id, first?.id]);
	});
}

test('a withdrawal that Infra did is said also when the new list does not come', async ({
	page,
	server
}) => {
	await withdraw(rows(page).first()).click();
	server.joining.listAnswer = answers.databaseDown;
	await confirm(rows(page).first()).click();
	await expect(page.getByRole('alert')).toHaveText('Infra cannot show the proofs to join.');
	await expect(polite(page).filter({ hasText: 'The proof is withdrawn.' })).toHaveCount(1);
	await expect(title(page)).toBeFocused();
	await expectSeen(createProof(page));
});

test('Cancel and Escape after a withdrawal that failed put the focus back on Withdraw', async ({
	page,
	server
}) => {
	const row = rows(page).first();
	server.joining.withdrawAnswer = answers.databaseDown;
	const close = [() => cancel(row).click(), () => page.keyboard.press('Escape')];
	for (const [number, closeIt] of close.entries()) {
		await withdraw(row).click();
		await confirm(row).click();
		await expectSeen(page.getByRole('alert'));
		await closeIt();
		// The list is new, and it still has the proof as valid.
		await expect.poll(() => server.joining.listAsked).toBe(number + 2);
		await expect(detail(page).locator('[aria-busy=true]')).toHaveCount(0);
		await page.evaluate(() => new Promise(requestAnimationFrame));
		await expect(withdraw(row)).toBeFocused();
		await expect(sentence(row)).toHaveCount(0);
	}
});

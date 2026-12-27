// Browser tests: a change of a proof to join that a new sign-in, Cancel, a second press or a refusal interrupts.
import type { Page } from '@playwright/test';
import {
	type Answer,
	PASSWORD,
	type Server,
	administrator,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';
import { AGENT_ADDRESS, daysFromNow, joinProof, useServerClock } from './join-proofs';

const NEEDS_SIGN_IN = 'This needs a sign-in from the last 15 minutes.';
const CONFIRMATION = 'No new Machine can join with this proof. Machines that joined stay.';

const detail = (page: Page) => page.locator('main');
const button = (page: Page, name: string | RegExp) =>
	detail(page).getByRole('button', { name, exact: true });
const createProof = (page: Page) => button(page, 'Create a proof to join');
const withdraw = (page: Page) => button(page, /^Withdraw /);
const endField = (page: Page) => detail(page).locator('input[type="datetime-local"]');
const passwordField = (page: Page) => detail(page).getByLabel('Password', { exact: true });
const codeBlock = (page: Page) => detail(page).locator('pre, code');
const confirmation = (page: Page) => detail(page).getByText(CONFIRMATION, { exact: true });
const accepted: Answer = (route) => route.fulfill({ status: 201, json: administrator });
const withdrawn: Answer = (route) => route.fulfill({ status: 204 });
const missingPage = (page: Page) =>
	page.getByRole('heading', { level: 1, name: 'This page does not exist.' });

/** The Server withdraws the proof, and its answer does not arrive. */
function loseTheAnswer(server: Server) {
	server.joining.withdrawAnswer = (route) => {
		const [proof] = server.joining.all;
		Object.assign(proof ?? {}, { withdrawn_at: daysFromNow(0), is_valid: false });
		return answers.networkError(route);
	};
}

test.beforeEach(async ({ page, server }) => {
	await useServerClock(page);
	server.joining.all = [joinProof(daysFromNow(30), daysFromNow(-1), 3)];
	await page.goto('/settings/joining');
	await expectSeen(withdraw(page));
});

test('Cancel of the password form puts the focus back on the button that opened it', async ({
	page,
	server
}) => {
	server.session = { ...administrator, is_recent: false };
	for (const opener of [createProof(page), withdraw(page)]) {
		await opener.click();
		// A person hears why the password is necessary, before the fields.
		await expect(detail(page).getByText(NEEDS_SIGN_IN, { exact: true })).toBeFocused();
		await button(page, 'Cancel').click();
		await expect(passwordField(page)).toHaveCount(0);
		await expect(opener).toBeFocused();
	}
	expect(server.signIns).toEqual([]);
});

test('Create sends one request, and Cancel waits for the proof that only its answer has', async ({
	page,
	server
}) => {
	await createProof(page).click();
	const created = joinProof(daysFromNow(7), daysFromNow(0));
	const held = hold((route) =>
		route.fulfill({
			status: 201,
			json: { join_proof: created, token: 'infra-agent.a.b', agent_address: AGENT_ADDRESS }
		})
	);
	server.joining.createAnswer = held.answer;
	await button(page, 'Create').focus();
	await page.keyboard.press('Enter');
	await expectSeen(button(page, 'Creating…'));
	await page.keyboard.press('Enter');
	await button(page, 'Cancel').click({ force: true });
	await expect(endField(page)).toBeVisible();
	held.release();
	await expectSeen(codeBlock(page));
	expect(server.joining.created).toHaveLength(1);
});

test('a refusal that made no proof does not say that the list possibly has one', async ({
	page,
	server
}) => {
	server.joining.createAnswer = answers.invalidRequest;
	await createProof(page).click();
	await button(page, 'Create').click();
	await expectSeen(page.getByRole('alert'));
	await expect(page.getByRole('alert')).toContainText('created no proof');
	await expect(page.getByRole('alert')).not.toContainText('possibly');
	await expect(endField(page)).toBeVisible();
});

test('a sign-in that is too old at Confirm asks for the password, and the proof stays', async ({
	page,
	server
}) => {
	await withdraw(page).click();
	await expect(confirmation(page)).toBeFocused();
	server.session = { ...administrator, is_recent: false };
	await button(page, 'Confirm').click();
	await expectSeen(detail(page).getByText(NEEDS_SIGN_IN, { exact: true }));
	await expect(confirmation(page)).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(1);
	await button(page, 'Cancel').click();
	await expect(withdraw(page)).toBeFocused();
});

test('Cancel after a withdrawal without an answer shows the state of the Server', async ({
	page,
	server
}) => {
	loseTheAnswer(server);
	await withdraw(page).click();
	await button(page, 'Confirm').click();
	await expectSeen(page.getByRole('alert'));
	await button(page, 'Cancel').click();
	await expect(detail(page).getByRole('heading', { name: /^Ended/ })).toBeVisible();
	await expect(detail(page).getByText('There are no proofs to join.')).toHaveCount(0);
	await expect(withdraw(page)).toHaveCount(0);
	await expect(page.getByRole('heading', { level: 2, name: 'Joining' })).toBeFocused();
});

for (const { name, status, answer } of [
	{ name: 'accepts', status: 201, answer: accepted },
	// The form is gone and must not use the answer. The test fails when the page reports an error or a warning.
	{ name: 'refuses', status: 401, answer: answers.signInRefused }
]) {
	test(`a sign-in that Infra ${name} after Cancel opens nothing`, async ({ page, server }) => {
		server.session = { ...administrator, is_recent: false };
		for (const opener of [createProof(page), withdraw(page)]) {
			const held = hold(answer);
			server.signInAnswer = held.answer;
			await opener.click();
			await passwordField(page).fill(PASSWORD);
			await button(page, 'Sign in').click();
			await button(page, 'Cancel').click();
			await expect(opener).toBeFocused();
			const answered = page.waitForResponse((response) => response.status() === status);
			held.release();
			await (await answered).finished();
			await page.evaluate(() => new Promise(requestAnimationFrame));
			await expect(endField(page).or(confirmation(page))).toHaveCount(0);
			await expect(opener).toBeFocused();
		}
		expect(server.signIns).toHaveLength(2);
	});
}

test('the form ignores an Enter that began before it appeared', async ({ page, server }) => {
	await createProof(page).focus();
	await page.keyboard.down('Enter');
	await expect(endField(page)).toBeFocused();
	// The person still holds the key, and the keyboard repeats the press in the field.
	await page.keyboard.down('Enter');
	await expect(endField(page)).toBeFocused();
	// Also on the button, when the person reaches it with the key still down.
	await button(page, 'Create').focus();
	await page.keyboard.down('Enter');
	await page.keyboard.up('Enter');
	await expect(endField(page)).toBeVisible();
	// A proof that the page asked for would be at the Server before the new list.
	await page.reload();
	await expect(withdraw(page)).toHaveCount(1);
	expect(server.joining.created).toEqual([]);

	// A press that begins in the field sends the form.
	await createProof(page).click();
	await endField(page).press('Enter');
	await expectSeen(codeBlock(page));
});

test('an Enter that a person holds on Cancel does not open the same thing again', async ({
	page,
	server
}) => {
	for (const opener of [createProof(page), withdraw(page)]) {
		await opener.click();
		await button(page, 'Cancel').focus();
		await page.keyboard.down('Enter');
		await expect(opener).toBeFocused();
		const asked = server.sessionAsked;
		await page.keyboard.down('Enter');
		await page.keyboard.up('Enter');
		// A press that counts asks for the session, and that question would be at the Server before this one.
		await page.evaluate(() => fetch('/api/v1/sessions/current').then(() => undefined));
		expect(server.sessionAsked).toBe(asked + 1);
		await expect(opener).toBeFocused();
	}
});

test('a list that does not come after a good one leaves no old proof on the page', async ({
	page,
	server
}) => {
	server.joining.withdrawAnswer = answers.networkError;
	await withdraw(page).click();
	await button(page, 'Confirm').click();
	await expectSeen(page.getByRole('alert'));
	// The old list could show a proof as valid that the Server withdrew.
	server.joining.listAnswer = answers.networkError;
	await button(page, 'Cancel').click();
	await expect(page.getByRole('alert')).toHaveText('Infra cannot show the proofs to join.');
	await expect(detail(page).getByRole('listitem').or(withdraw(page))).toHaveCount(0);
});

for (const { name, session, sees } of [
	{ name: 'a session that ended', session: undefined, sees: 'Your session ended.' },
	{
		name: 'a lost Role',
		session: { ...administrator, roles: [] },
		sees: 'This page does not exist.'
	}
]) {
	test(`the list tells the page about ${name}`, async ({ page, server }) => {
		server.joining.listAnswer = answers.networkError;
		await page.reload();
		await expectSeen(button(page, 'Try again'));
		server.joining.listAnswer = undefined;
		server.session = session;
		// No page change, so only the refusal of the list tells the page.
		await button(page, 'Try again').click();
		await expectSeen(page.getByText(sees, { exact: true }));
		await expect(page.getByRole('alert')).toHaveCount(0);
	});
}

test('Cancel and Escape wait for a withdrawal that is on its way', async ({ page, server }) => {
	const held = hold(answers.databaseDown);
	server.joining.withdrawAnswer = held.answer;
	await withdraw(page).click();
	await button(page, 'Confirm').click();
	await expectSeen(button(page, 'Withdrawing…'));
	// A second press sends no second request.
	await button(page, 'Withdrawing…').click({ force: true });
	await button(page, 'Cancel').click({ force: true });
	await page.keyboard.press('Escape');
	await expectSeen(confirmation(page));
	await expect(createProof(page)).toHaveCount(0);
	held.release();
	await expectSeen(page.getByRole('alert'));
	expect(server.joining.withdrawn).toHaveLength(1);
});

test('an old list that comes late does not replace the new one', async ({ page, server }) => {
	const old = hold((route) => route.fulfill({ json: { join_proofs: [] } }));
	server.joining.listAnswer = old.answer;
	await page.reload();
	await createProof(page).click();
	await expect.poll(() => server.joining.listAsked).toBe(2);
	server.joining.listAnswer = undefined;
	await button(page, 'Create').click();
	await button(page, 'Done').click();
	await expect(withdraw(page)).toHaveCount(2);
	const answered = page.waitForResponse(/join-proofs$/);
	old.release();
	await (await answered).finished();
	await page.evaluate(() => new Promise(requestAnimationFrame));
	await expect(withdraw(page)).toHaveCount(2);
});

for (const { name, isOpen, isRecent } of [
	{ name: 'a confirmation closes', isOpen: true, isRecent: true },
	{ name: 'the password form of a row closes', isOpen: true, isRecent: false },
	{ name: 'a confirmation does not open', isOpen: false, isRecent: true }
]) {
	test(`${name} when a new list does not have its proof as valid`, async ({ page, server }) => {
		loseTheAnswer(server);
		await withdraw(page).click();
		await button(page, 'Confirm').click();
		await expectSeen(page.getByRole('alert'));
		const list = hold((route) => route.fulfill({ json: { join_proofs: server.joining.list } }));
		const session = hold((route) => route.fulfill({ json: administrator }));
		server.joining.listAnswer = list.answer;
		await button(page, 'Cancel').click();
		if (!isOpen) server.sessionAnswer = session.answer;
		server.session = { ...administrator, is_recent: isRecent };
		await withdraw(page).click();
		if (isOpen) await expect(isRecent ? confirmation(page) : passwordField(page)).toBeVisible();
		list.release();
		await expect(withdraw(page)).toHaveCount(0);
		const answered = isOpen ? undefined : page.waitForResponse(/sessions\/current$/);
		session.release();
		await (await answered)?.finished();
		await page.evaluate(() => new Promise(requestAnimationFrame));
		// The withdrawal that the person cancelled and the end of the second one both move the focus there.
		await expect(page.getByRole('heading', { level: 2, name: 'Joining' })).toBeFocused();
		await expect(confirmation(page).or(passwordField(page))).toHaveCount(0);
		await expectSeen(createProof(page));
	});
}

for (const { name, answer } of [
	{ name: 'withdrew the proof', answer: withdrawn },
	{ name: 'needs a new sign-in', answer: answers.signInTooOld }
]) {
	test(`a late answer that Infra ${name} does not take a new proof away`, async ({
		page,
		server
	}) => {
		loseTheAnswer(server);
		await withdraw(page).click();
		await button(page, 'Confirm').click();
		await expectSeen(page.getByRole('alert'));
		const list = hold((route) => route.fulfill({ json: { join_proofs: server.joining.list } }));
		server.joining.listAnswer = list.answer;
		await button(page, 'Cancel').click();
		// The second withdrawal is on its way when the new list closes its confirmation.
		const late = hold(answer);
		server.joining.withdrawAnswer = late.answer;
		await withdraw(page).click();
		await button(page, 'Confirm').click();
		await expectSeen(button(page, 'Withdrawing…'));
		list.release();
		await expect(confirmation(page)).toHaveCount(0);

		server.joining.listAnswer = undefined;
		await createProof(page).click();
		await button(page, 'Create').click();
		await expectSeen(codeBlock(page));
		const answered = page.waitForResponse(/join-proofs\/[^/]+$/);
		late.release();
		await (await answered).finished();
		await page.evaluate(() => new Promise(requestAnimationFrame));
		await expectSeen(codeBlock(page));
		await button(page, 'Done').click();
		await expectSeen(createProof(page));
	});
}

for (const { name, open, send } of [
	{ name: 'Create', open: createProof, send: 'Create' },
	{ name: 'a withdrawal', open: withdraw, send: 'Confirm' }
]) {
	test(`a session that ended before ${name} leads to the sign-in page`, async ({
		page,
		server
	}) => {
		await open(page).click();
		await expect(button(page, send)).toBeVisible();
		server.session = undefined;
		await button(page, send).click();
		await expectSeen(page.getByText('Your session ended.'));
	});

	test(`a Role that a person lost before ${name} closes the panel`, async ({ page, server }) => {
		await open(page).click();
		await expect(button(page, send)).toBeVisible();
		server.session = { ...administrator, roles: [] };
		await button(page, send).click();
		await expectSeen(missingPage(page));
		await expect(page.getByRole('alert')).toHaveCount(0);
	});
}

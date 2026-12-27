// Browser tests: the form for a proof in the second step of the page Machines, its sign-in, and an answer that is no use.
import type { Page } from '@playwright/test';
import {
	type Answer,
	PASSWORD,
	administrator,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	test
} from './built-interface';
import { daysFromNow, joinProof, useServerClock } from './join-proofs';

const NEEDS_SIGN_IN = 'This needs a sign-in from the last 15 minutes.';
const SIGN_IN_AGAIN = 'Sign in again to save this. What you entered stays here.';
const IN_3_WEEKS = '2026-04-01T12:00';
/** 7 days from now. The field has no seconds. */
const PROPOSED = /^2026-03-17T09:1[23]$/;

const detail = (page: Page) => page.locator('main');
const button = (page: Page, name: string) =>
	detail(page).getByRole('button', { name, exact: true });
const createProof = (page: Page) => button(page, 'Create a proof to join');
const secondStep = (page: Page) =>
	detail(page).getByRole('heading', { level: 3, name: /Run this command/ });
const endField = (page: Page) => detail(page).locator('input[type="datetime-local"]');
const passwordField = (page: Page) => detail(page).getByLabel('Password', { exact: true });
const codeBlock = (page: Page) => detail(page).locator('pre, code').first();
const said = (page: Page, sentence: string) => detail(page).getByText(sentence, { exact: true });

/** The Server made the proof, and its answer does not say the address of the Agent port. */
const withoutAddress: Answer = (route) =>
	route.fulfill({
		status: 201,
		json: { join_proof: joinProof(daysFromNow(7), daysFromNow(0)), token: 'infra-agent.a.b' }
	});

test.beforeEach(({ page }) => useServerClock(page));

test('the form opens in its step, and Cancel goes back to the button', async ({ page, server }) => {
	await page.goto('/machines');
	await createProof(page).click();
	await expect(endField(page)).toHaveValue(PROPOSED);
	await expect(endField(page)).toBeFocused();
	const title = await secondStep(page).boundingBox();
	const field = await endField(page).boundingBox();
	expect(field?.y).toBeGreaterThan(title?.y ?? Infinity);
	await expect(createProof(page).or(codeBlock(page))).toHaveCount(0);
	await expect(page.getByRole('dialog')).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(1);

	await button(page, 'Cancel').click();
	await expect(endField(page)).toHaveCount(0);
	await expect(createProof(page)).toBeFocused();

	// The form begins again with its proposal, and not with what a person left in it.
	await createProof(page).click();
	await endField(page).fill(IN_3_WEEKS);
	await button(page, 'Cancel').click();
	await createProof(page).click();
	await expect(endField(page)).toHaveValue(PROPOSED);
	expect(server.joining.created).toEqual([]);
});

test('an old sign-in asks for the password before the form opens', async ({ page, server }) => {
	await page.goto('/machines');
	await expectSeen(createProof(page));
	// The page learned at its start that the sign-in was new. Now it is older than 15 minutes.
	server.session = { ...administrator, is_recent: false };
	await createProof(page).click();
	await expectSeen(said(page, NEEDS_SIGN_IN));
	await expect(endField(page).or(createProof(page))).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(1);
	await button(page, 'Cancel').click();
	await expect(createProof(page)).toBeFocused();

	await createProof(page).click();
	await passwordField(page).fill(PASSWORD);
	await button(page, 'Sign in').click();
	await expect(endField(page)).toHaveValue(PROPOSED);
	await expect(passwordField(page).or(said(page, NEEDS_SIGN_IN))).toHaveCount(0);
	await expect(page.locator('body')).not.toBeFocused();
	await expect(page).toHaveURL('/machines');
	expect(server.joining.created).toEqual([]);
	await button(page, 'Create').click();
	await expectSeen(codeBlock(page));
});

test('a sign-in that is too old at Create asks for the password, and the date stays', async ({
	page,
	server
}) => {
	await page.goto('/machines');
	await createProof(page).click();
	await endField(page).fill(IN_3_WEEKS);
	server.session = { ...administrator, is_recent: false };
	await button(page, 'Create').click();
	await expectSeen(said(page, SIGN_IN_AGAIN));
	await passwordField(page).fill(PASSWORD);
	await button(page, 'Sign in').click();
	await expect(endField(page)).toHaveValue(IN_3_WEEKS);
	await button(page, 'Create').click();
	await expectSeen(codeBlock(page));
	expect(server.joining.tokens).toHaveLength(1);
});

for (const { name, answer } of [
	{ name: 'a database that is away', answer: answers.databaseDown },
	// Without the address there is no command to show, and nobody can see the proof again.
	{ name: 'an answer without the address', answer: withoutAddress }
]) {
	test(`without a useful answer to Create (${name}), an alert says where the proof possibly is`, async ({
		page,
		server
	}) => {
		server.joining.createAnswer = answer;
		await page.goto('/machines');
		await createProof(page).click();
		await endField(page).fill(IN_3_WEEKS);
		await button(page, 'Create').click();
		await expectSeen(page.getByRole('alert'));
		await expect(detail(page).getByRole('alert')).toHaveCount(1);
		await expect(page.getByRole('alert')).toContainText('possibly');
		// The list of this page has Machines and no proofs, so the alert names the other page.
		await expect(page.getByRole('alert')).toContainText('Settings');
		await expect(endField(page)).toHaveValue(IN_3_WEEKS);
		await expect(codeBlock(page)).toHaveCount(0);
	});
}

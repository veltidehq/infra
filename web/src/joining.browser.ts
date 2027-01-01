// Browser tests: the panel Joining in Settings, its list of proofs, and the answers that give no list.
import type { Locator, Page } from '@playwright/test';
import {
	type Answer,
	administrator,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';
import { joinProof, useServerClock } from './join-proofs';

const CREATE_PROOF = 'Create a proof to join';
const NO_PROOFS = 'There are no proofs to join.';
const FAILED = 'Infra cannot show the proofs to join.';
const NOT_USED = 'No Machine used it yet';
const CONFIRMATION = 'No new Machine can join with this proof. Machines that joined stay.';

const sidebar = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const panelRow = (page: Page, name: string) => list(page).getByRole('link', { name });
const title = (page: Page) => page.getByRole('heading', { level: 2, name: 'Joining' });
const rows = (page: Page) => detail(page).getByRole('listitem');
const endedTitle = (page: Page) => detail(page).getByRole('heading', { name: /^\s*Ended/ });
const createProof = (page: Page) => page.getByRole('button', { name: CREATE_PROOF });
const withdraw = (row: Locator) => row.getByRole('button', { name: /^Withdraw/ });
const tryAgain = (page: Page) => page.getByRole('button', { name: 'Try again' });
const busy = (page: Page) => page.locator('main[aria-busy=true], main [aria-busy=true]');
/** The bars that stand for the proofs until they come. */
const skeleton = (page: Page) => detail(page).locator('[aria-hidden=true] div:empty');
/** The time of a row, by the instant that it has for a program. */
const timeOf = (row: Locator, time: string) =>
	row.locator(`time[datetime="${new Date(time).toISOString()}"]`);
/** The line with this time. Its words say which time it is. */
const lineOf = (row: Locator, time: string) => timeOf(row, time).locator('..');

/** Three valid proofs and two ended ones, in the order of the Server. London has summer time on 20 April. */
const proofs = () => [
	joinProof('2026-03-12T18:00:00.000000Z', '2026-03-05T08:30:00.000000Z', 3),
	joinProof('2026-04-20T07:45:00.000000Z', '2026-03-09T23:10:00.000000Z', 1),
	joinProof('2026-12-01T12:00:00.000000Z', '2026-03-10T09:00:00.000000Z'),
	joinProof(
		'2026-06-01T12:00:00.000000Z',
		'2026-02-01T10:00:00.000000Z',
		1,
		'2026-03-09T16:20:00.000000Z'
	),
	joinProof('2026-03-01T00:00:00.000000Z', '2026-02-20T11:00:00.000000Z')
];

/** A proof that the contract does not permit, so the answer with it is not from this version of Infra. */
const badProof =
	(change: Record<string, unknown>): Answer =>
	(route) =>
		route.fulfill({ json: { join_proofs: proofs().map((one) => ({ ...one, ...change })) } });

/** A person can read it after a scroll to it. */
async function expectReadable(locator: Locator) {
	await locator.scrollIntoViewIfNeeded();
	await expectSeen(locator);
}

test.beforeEach(({ page }) => useServerClock(page));

test('Joining is above Personal in Settings, and opens its panel', async ({ page, server }) => {
	await page.goto('/settings');
	await expect(list(page).getByRole('link')).toHaveText([
		/^\s*Joining/,
		/^\s*Vulnerability Data/,
		/^\s*Actions/,
		/^\s*Personal/
	]);
	// The address /settings still opens Personal.
	await expect(panelRow(page, 'Personal')).toHaveAttribute('aria-current', 'true');
	await expect(panelRow(page, 'Joining')).not.toHaveAttribute('aria-current');
	expect(server.joining.listAsked).toBe(0);

	await panelRow(page, 'Joining').click();
	await expect(page).toHaveURL('/settings/joining');
	await expect(page).toHaveTitle('Joining - Settings - Infra');
	await expectSeen(title(page));
	await expect(panelRow(page, 'Joining')).toHaveAttribute('aria-current', 'true');
	await expect(panelRow(page, 'Personal')).not.toHaveAttribute('aria-current');
	await expect(panelRow(page, 'Joining')).toBeFocused();
	await expect(detail(page).getByRole('group', { name: 'Theme' })).toHaveCount(0);
	await expectSeen(createProof(page));
	await expect.poll(() => server.joining.listAsked).toBe(1);

	await page.reload();
	await expectSeen(title(page));
	await expect(panelRow(page, 'Joining')).toHaveAttribute('aria-current', 'true');
});

test('a row has the kind, the end date, when the proof was made and the number of Machines', async ({
	page,
	server
}) => {
	server.joining.all = proofs();
	await page.goto('/settings/joining');
	await expect(rows(page)).toHaveCount(5);
	const said = [
		{
			ends: /^\s*Ends on 12 Mar(ch)? 2026.+18:00/,
			made: /^\s*Made on\s+5 Mar(ch)? 2026/,
			machines: '3 Machines'
		},
		// The day and the time are those of the browser: 07:45 and 23:10 in UTC.
		{
			ends: /^\s*Ends on 20 Apr(il)? 2026.+08:45/,
			made: /^\s*Made on\s+9 Mar(ch)? 2026/,
			machines: '1 Machine'
		},
		{
			ends: /^\s*Ends on 1 Dec(ember)? 2026.+12:00/,
			made: /^\s*Made on\s+10 Mar(ch)? 2026/,
			machines: NOT_USED
		}
	];
	for (const [number, { ends, made, machines }] of said.entries()) {
		const row = rows(page).nth(number);
		const proof = server.joining.list[number];
		await expectSeen(row.getByText('Agent', { exact: true }));
		await expectSeen(row.getByText(machines, { exact: true }));
		await expect(lineOf(row, proof?.expires_at ?? '')).toHaveText(ends);
		await expect(lineOf(row, proof?.created_at ?? '')).toHaveText(made);
		await expectSeen(timeOf(row, proof?.expires_at ?? ''));
		await expectSeen(timeOf(row, proof?.created_at ?? ''));
		await expectSeen(withdraw(row));
		// Each button shows the same word, so its name for a screen reader says which proof it is for.
		const end = await timeOf(row, proof?.expires_at ?? '').innerText();
		await expect(withdraw(row)).toHaveAccessibleName(`Withdraw the proof that ends on ${end}`);
	}
	// The words of the API are not for a person, and the list never has a proof itself.
	await expect(detail(page)).not.toContainText('_');
	await expect(detail(page).getByText(/infra-agent/)).toHaveCount(0);
	await expect(detail(page).locator('pre, code')).toHaveCount(0);
	// Lime is for the one main action of the panel.
	await expectSeen(createProof(page));
	expect(await countLimeButtons(page)).toBe(1);
	await expect(page.getByRole('alert')).toHaveCount(0);
});

test('ended proofs are below their own heading, with the time of the end and no button', async ({
	page,
	server
}) => {
	server.joining.all = proofs();
	const [, , , withdrawn, expired] = server.joining.list;
	await page.goto('/settings/joining');
	await expect(endedTitle(page).or(rows(page))).toHaveText([
		/3 Machines/,
		/1 Machine/,
		new RegExp(NOT_USED),
		/^\s*Ended/,
		/1 Machine/,
		new RegExp(NOT_USED)
	]);
	await expectSeen(endedTitle(page));
	// The end of a withdrawn proof is its withdrawal, and not the end date that it had.
	const first = rows(page).nth(3);
	await expect(lineOf(first, withdrawn?.withdrawn_at ?? '')).toHaveText(
		/^\s*Withdrawn on 9 Mar(ch)? 2026.+16:20/
	);
	await expectSeen(first.getByText('Agent', { exact: true }));
	const second = rows(page).nth(4);
	await expect(lineOf(second, expired?.expires_at ?? '')).toHaveText(
		/^\s*Ended on 1 Mar(ch)? 2026.+00:00/
	);
	await expect(lineOf(first, withdrawn?.created_at ?? '')).toHaveText(
		/^\s*Made on\s+1 Feb(ruary)? 2026/
	);
	await expect(lineOf(second, expired?.created_at ?? '')).toHaveText(
		/^\s*Made on\s+20 Feb(ruary)? 2026/
	);
	await expect(rows(page).getByRole('button')).toHaveCount(3);
	await expect(first.getByRole('button').or(second.getByRole('button'))).toHaveCount(0);
});

test('the panel shows a skeleton until the answer, and says when there is no proof', async ({
	page,
	server
}) => {
	const held = hold((route) => route.fulfill({ json: { join_proofs: [] } }));
	server.joining.listAnswer = held.answer;
	await page.goto('/settings/joining');
	await expectSeen(title(page));
	await expect(busy(page)).toHaveCount(1);
	await expectSeen(skeleton(page).first());
	await expectSeen(skeleton(page).last());
	const colour = (locator: Locator) =>
		locator.evaluate((element) => getComputedStyle(element).backgroundColor);
	for (const bar of await skeleton(page).all()) {
		expect(await colour(bar)).not.toBe(await colour(detail(page)));
	}
	await expect(rows(page)).toHaveCount(0);
	await expect(page.getByText(NO_PROOFS)).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);

	held.release();
	await expectSeen(detail(page).getByText(NO_PROOFS, { exact: true }));
	await expect(busy(page)).toHaveCount(0);
	await expect(skeleton(page)).toHaveCount(0);
	await expect(rows(page)).toHaveCount(0);
	await expect(endedTitle(page)).toHaveCount(0);
	// The only button of the panel is the lime one.
	await expect(detail(page).getByRole('button')).toHaveText([CREATE_PROOF]);
	expect(await countLimeButtons(page)).toBe(1);
});

for (const { name, answer } of [
	{ name: 'a database that is away', answer: answers.databaseDown },
	{ name: 'a page of a proxy', answer: answers.proxyPage },
	{ name: 'an answer of another program', answer: answers.otherProgram },
	{ name: 'a proof without its end date', answer: badProof({ expires_at: undefined }) },
	// Without the alert, the page has no words for the kind, or cannot say the day, and fails.
	{ name: 'a proof with a kind of a later version', answer: badProof({ kind: 'reader' }) },
	{ name: 'a proof with a time that is no time', answer: badProof({ created_at: 'no time' }) },
	{ name: 'no answer in 5 s', answer: answers.silence }
]) {
	test(`${name} gives an alert with Try again in the panel`, async ({ page, server }) => {
		server.joining.all = proofs();
		server.joining.listAnswer = answer;
		await page.goto('/settings/joining');
		// The page waits 5 s for an answer.
		await expect(page.getByRole('alert')).toBeVisible({ timeout: 15_000 });
		await expect(page.getByRole('alert')).toHaveText(FAILED);
		await expect(detail(page).getByRole('alert')).toHaveCount(1);
		await expectSeen(tryAgain(page));
		await expect(rows(page)).toHaveCount(0);
		await expect(page.getByText(NO_PROOFS)).toHaveCount(0);
		await expect(page.getByText('message-of-the-server')).toHaveCount(0);
		// Try again is grey. The panel has no second lime button in any state.
		const lime = await countLimeButtons(page);
		server.joining.listAnswer = undefined;
		await tryAgain(page).click();
		await expect(rows(page)).toHaveCount(5);
		await expect(page.getByRole('alert')).toHaveCount(0);
		// The button with the focus went away.
		await expect(title(page)).toBeFocused();
		expect(server.joining.listAsked).toBe(2);
		expect(await countLimeButtons(page)).toBe(1);
		expect(lime).toBe(1);
	});
}

test('Try again asks one time, says that it tries, and says a second failure again', async ({
	page,
	server
}) => {
	const trying = page.getByRole('button', { name: 'Trying…' });
	server.joining.listAnswer = answers.databaseDown;
	await page.goto('/settings/joining');
	const first = await page.getByRole('alert').elementHandle();
	const held = hold(answers.databaseDown);
	server.joining.listAnswer = held.answer;
	await tryAgain(page).focus();
	await page.keyboard.press('Enter');
	await expectSeen(trying);
	await expect(trying).toHaveAttribute('aria-disabled', 'true');
	await page.keyboard.press('Enter');

	held.release();
	await expect(tryAgain(page)).toBeFocused();
	await expect(tryAgain(page)).toHaveAttribute('aria-disabled', 'false');
	expect(server.joining.listAsked).toBe(2);
	// A screen reader says the sentence again only when the alert is a new element.
	await expect(page.getByRole('alert')).toHaveText(FAILED);
	expect(await first?.evaluate((alert) => alert.isConnected)).toBe(false);
});

test('without the Role administrator, Settings has no row Joining and its address does not exist', async ({
	page,
	server
}) => {
	await page.goto('/settings');
	await expect(list(page).getByRole('link')).toHaveText([
		/^\s*Joining/,
		/^\s*Vulnerability Data/,
		/^\s*Actions/,
		/^\s*Personal/
	]);

	server.session = { ...administrator, roles: [] };
	await page.reload();
	await expect(list(page).getByRole('link')).toHaveText([/^\s*Vulnerability Data/, /^\s*Personal/]);
	await expect(panelRow(page, 'Personal')).toHaveAttribute('aria-current', 'true');
	await page.goto('/settings/joining');
	await expect(
		page.getByRole('heading', { level: 1, name: 'This page does not exist.' })
	).toBeVisible();
	await expect(page).toHaveTitle('Page not found - Infra');
	await expectSeen(detail(page).getByRole('link', { name: 'Go to Home' }));
	await expect(sidebar(page)).toBeVisible();
	await expect(title(page).or(createProof(page))).toHaveCount(0);
	// The refusal of the Server is no failure that the page must report.
	await expect(page.getByRole('alert')).toHaveCount(0);
	await expect(page.getByText('message-of-the-server')).toHaveCount(0);
});

test('without an answer about the session, Settings keeps the row Joining and its panel', async ({
	page,
	server
}) => {
	// Nobody knows the Roles then, and the Server decides in all cases.
	server.sessionAnswer = answers.databaseDown;
	await page.goto('/settings/joining');
	await expectSeen(title(page));
	await expectSeen(createProof(page));
	await expect(list(page).getByRole('link')).toHaveText([
		/^\s*Joining/,
		/^\s*Vulnerability Data/,
		/^\s*Actions/,
		/^\s*Personal/
	]);
	await expect(page.getByRole('heading', { name: 'This page does not exist.' })).toHaveCount(0);
});

test('below 1024px the panel is one column with Back', async ({ page, server }) => {
	server.joining.all = proofs();
	await page.setViewportSize({ width: 1023, height: 900 });
	await page.goto('/settings/joining');
	await expect(rows(page)).toHaveCount(5);
	await expect(list(page)).toBeHidden();
	await expectSeen(title(page));

	await page.getByRole('link', { name: 'Back to Settings' }).click();
	await expect(page).toHaveURL('/settings');
	await expect(list(page).getByRole('link')).toHaveText([
		/^\s*Joining/,
		/^\s*Vulnerability Data/,
		/^\s*Actions/,
		/^\s*Personal/
	]);
	await expect(detail(page)).toBeHidden();
	// No row is the open one, because the window shows no detail.
	await expect(list(page).locator('[aria-current]')).toHaveCount(0);
	await panelRow(page, 'Joining').focus();
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL('/settings/joining');
	await expect(title(page)).toBeFocused();
	await expect(rows(page)).toHaveCount(5);
});

test('at 320px the list and a confirmation wrap, and nothing is cut off', async ({
	page,
	server
}) => {
	server.joining.all = proofs();
	await page.setViewportSize({ width: 320, height: 640 });
	await page.goto('/settings/joining');
	await expect(rows(page)).toHaveCount(5);
	for (const text of ['3 Machines', NOT_USED]) {
		await expectReadable(rows(page).getByText(text, { exact: true }).first());
	}
	await expectReadable(endedTitle(page));
	await expectReadable(createProof(page));
	await withdraw(rows(page).first()).click();
	await expectReadable(detail(page).getByText(CONFIRMATION, { exact: true }));
	for (const name of ['Cancel', 'Confirm']) {
		await expectReadable(detail(page).getByRole('button', { name }));
	}
	// `expectReadable` does not see a text that its own box cuts off.
	const texts = detail(page).locator('p, time, h2, h3, button');
	const cutOff = await texts.evaluateAll((elements) =>
		elements.filter((one) => one.scrollWidth > one.clientWidth).map((one) => one.textContent)
	);
	expect(cutOff).toEqual([]);
	const [content, visible] = await page.evaluate(() => {
		const root = document.documentElement;
		return [root.scrollWidth, root.clientWidth];
	});
	expect(content).toBeLessThanOrEqual(visible ?? 0);
});

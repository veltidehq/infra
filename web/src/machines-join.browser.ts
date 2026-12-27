// Browser tests: a Machine that joins while the page Machines is open, and later questions that fail.
import type { Page } from '@playwright/test';
import {
	type Server,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';
import { NOW, joinCommand } from './join-proofs';
import { badMachine, letTimePass, machine } from './machines';

const NO_MACHINES = 'No Machines yet.';
const IN_3_WEEKS = '2026-04-01T12:00';

const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => list(page).getByRole('listitem');
/** A screen reader says the line too, without a move of the focus. */
const line = (page: Page, sentence: string) =>
	list(page)
		.getByRole('status')
		.filter({ hasText: new RegExp(`^\\s*${sentence}`) });
const anyLine = (page: Page) => page.getByText(/new Machines? joined/);
const update = (page: Page) => list(page).getByRole('button', { name: 'Update the list' });
const addMachine = (page: Page) => page.getByRole('button', { name: 'Add a Machine', exact: true });
const createProof = (page: Page) => page.getByRole('button', { name: 'Create a proof to join' });
const endField = (page: Page) => detail(page).locator('input[type="datetime-local"]');
const inDetail = (page: Page, name: string) =>
	detail(page).getByRole('button', { name, exact: true });
const codeBlock = (page: Page) =>
	detail(page).locator('pre, code').filter({ hasText: 'infra-agent join' }).first();
const body = (page: Page) => page.locator('body');
const band = (page: Page) => page.getByRole('alert');
const said = (page: Page, sentence: string) =>
	page.getByRole('status').filter({ hasText: sentence });

/** Opens the page. NOTE: the clock stands still, so a question that comes later than 6 s fails a test. */
async function open(page: Page) {
	await page.goto('/machines');
	await expect(rows(page).or(page.getByText(NO_MACHINES)).first()).toBeVisible();
	await page.evaluate(() => Object.assign(window, { isSameDocument: true }));
}
const isSameDocument = (page: Page) => page.evaluate(() => 'isSameDocument' in window);

/** Creates a proof in the steps that are open. */
async function showCommand(page: Page) {
	await createProof(page).click();
	await inDetail(page, 'Create').click();
	await expectSeen(codeBlock(page));
}
// NOTE: compares in the test and gives only yes or no, so that no message of a failure has a proof.
const isCommandShown = async (page: Page, server: Server) =>
	(await codeBlock(page).textContent())?.trim() === joinCommand(server.joining.tokens.at(-1) ?? '');

const setVisibility = (page: Page, state: DocumentVisibilityState) =>
	page.evaluate((value) => {
		Object.defineProperty(document, 'visibilityState', { value, configurable: true });
		document.dispatchEvent(new Event('visibilitychange'));
	}, state);

test.beforeEach(async ({ page }) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
});

test('the first Machine appears without a reload, and the command stays until Done', async ({
	page,
	server
}) => {
	await open(page);
	await showCommand(page);
	// A screen reader follows only a region that was there before its text.
	await page
		.getByRole('status')
		.evaluateAll((regions) => regions.forEach((one) => one.setAttribute('data-was-there', '')));
	await expect(said(page, 'joined')).toHaveCount(0);

	server.machines.all.push(machine('web-01'));
	await letTimePass(page);
	await expect(rows(page)).toHaveCount(1);
	await expectSeen(rows(page).getByText('web-01', { exact: true }));
	await expect(said(page, 'web-01 joined')).toHaveCount(1);
	await expect(said(page, 'web-01 joined')).toHaveAttribute('data-was-there', '');
	await expect(page.getByText(NO_MACHINES)).toHaveCount(0);
	await expect(anyLine(page).or(update(page))).toHaveCount(0);
	expect(await isCommandShown(page, server), 'the command stays').toBe(true);
	expect(await countLimeButtons(page)).toBe(1);
	await expect(body(page)).not.toBeFocused();

	await letTimePass(page);
	expect(await isCommandShown(page, server), 'the command stays until Done').toBe(true);
	await inDetail(page, 'Done').click();
	await expect(codeBlock(page).or(createProof(page))).toHaveCount(0);
	await expect(addMachine(page)).toBeFocused();
	expect(await countLimeButtons(page)).toBe(0);
	expect(await isSameDocument(page), 'the page did not load again').toBe(true);
});

test('a screen reader hears the number when several first Machines appear', async ({
	page,
	server
}) => {
	await open(page);
	server.machines.all.push(machine('web-01'), machine('web-02'));
	await letTimePass(page);
	await expect(rows(page)).toHaveCount(2);
	await expect(said(page, '2 Machines joined')).toHaveCount(1);
});

test('the first Machine does not close a form that a person fills in', async ({ page, server }) => {
	await open(page);
	await createProof(page).click();
	await endField(page).fill(IN_3_WEEKS);
	server.machines.all.push(machine('web-01'));
	await letTimePass(page);
	await expect(rows(page)).toHaveCount(1);
	await expect(endField(page)).toHaveValue(IN_3_WEEKS);
	await expect(endField(page)).toBeFocused();
	// The steps stay too, and now a person can close them.
	await inDetail(page, 'Cancel').click();
	await expect(createProof(page)).toBeFocused();
	await inDetail(page, 'Close').click();
	await expect(addMachine(page)).toBeFocused();
});

test('a further Machine is added with Update the list', async ({ page, server }) => {
	server.machines.all = [machine('web-02'), machine('db-01')];
	await open(page);
	const first = await rows(page).first().elementHandle();
	await expect(anyLine(page).or(update(page))).toHaveCount(0);

	server.machines.all.push(machine('app-01'));
	await letTimePass(page);
	await expectSeen(line(page, '1 new Machine joined'));
	await expectSeen(update(page));
	await expect(rows(page)).toContainText(['web-02', 'db-01']);
	await expect(rows(page)).toHaveCount(2);
	const above = await line(page, '1 new Machine joined').boundingBox();
	const below = await rows(page).first().boundingBox();
	expect((above?.y ?? NaN) + (above?.height ?? NaN)).toBeLessThanOrEqual(below?.y ?? NaN);
	// Lime is for the one main action of a page, and this is not one.
	expect(await countLimeButtons(page)).toBe(0);
	await expect(page.getByRole('dialog').or(page.getByRole('alert'))).toHaveCount(0);

	server.machines.all.push(machine('app-02'));
	await letTimePass(page);
	await expectSeen(line(page, '2 new Machines joined'));
	await expect(rows(page)).toHaveCount(2);

	await update(page).focus();
	await page.keyboard.press('Enter');
	await expect(rows(page)).toContainText(['web-02', 'db-01', 'app-01', 'app-02']);
	await expect(anyLine(page).or(update(page))).toHaveCount(0);
	await expect(body(page)).not.toBeFocused();
	expect(await first?.evaluate((row) => row.isConnected), 'the first row is the same').toBe(true);
	expect(await isSameDocument(page), 'the page did not load again').toBe(true);

	// The line counts from the rows that the person sees now.
	server.machines.all.push(machine('app-03'));
	await letTimePass(page);
	await expectSeen(line(page, '1 new Machine joined'));
	await expect(rows(page)).toHaveCount(4);
});

test('a further Machine leaves the command of the open steps, until Done', async ({
	page,
	server
}) => {
	server.machines.all = [machine('web-01')];
	await open(page);
	await addMachine(page).click();
	await showCommand(page);
	server.machines.all.push(machine('web-02'));
	await letTimePass(page);
	await expectSeen(line(page, '1 new Machine joined'));
	await expect(rows(page)).toHaveCount(1);
	expect(await isCommandShown(page, server), 'the command stays').toBe(true);
	await update(page).click();
	await expect(rows(page)).toHaveCount(2);
	expect(await isCommandShown(page, server), 'the command stays after the update').toBe(true);
	await inDetail(page, 'Done').click();
	await expect(addMachine(page)).toBeFocused();
});

test('the page shows the name of a Machine only as text', async ({ page, server }) => {
	const name = '<b>web</b><img src=x>';
	await open(page);
	server.machines.all.push(machine(name));
	await letTimePass(page);
	await expectSeen(rows(page).getByText(name, { exact: true }));
	await expect(said(page, `${name} joined`)).toHaveCount(1);
	await expect(page.locator('b, img')).toHaveCount(0);
});

test('a later question changes nothing before its answer', async ({ page, server }) => {
	server.machines.all = [machine('web-01')];
	await open(page);
	await addMachine(page).focus();
	const asked = server.machines.asked;
	const held = hold(server.machines.list);
	server.machines.answer = held.answer;
	await letTimePass(page);
	await expect.poll(() => server.machines.asked).toBeGreaterThan(asked);
	await expect(rows(page)).toHaveCount(1);
	await expect(page.locator('[aria-busy=true]')).toHaveCount(0);
	await expect(list(page).locator('[aria-hidden=true] div:empty')).toHaveCount(0);
	await expect(addMachine(page)).toBeFocused();
	held.release();
});

test('when Infra is away, the rows and the line stay, and only the band says it', async ({
	page,
	server
}) => {
	server.machines.all = [machine('web-01')];
	await open(page);
	server.machines.all.push(machine('web-02'));
	await letTimePass(page);
	await expectSeen(line(page, '1 new Machine joined'));

	server.machines.answer = answers.networkError;
	server.answer = answers.networkError;
	// The layout asks for the state of the Server each 30 s.
	await letTimePass(page, 30_000);
	await expect(band(page)).toHaveText("Infra can't be reached. What you see is from 09:12.");
	await expect(list(page).getByRole('alert')).toHaveCount(0);
	await expect(rows(page)).toContainText(['web-01']);
	await expectSeen(line(page, '1 new Machine joined'));
	await expectSeen(addMachine(page));

	server.machines.answer = undefined;
	server.answer = answers.ready;
	server.machines.all.push(machine('web-03'));
	await letTimePass(page, 30_000);
	await expect(band(page)).toHaveCount(0);
	await expectSeen(line(page, '2 new Machines joined'));
	await expect(rows(page)).toHaveCount(1);
});

for (const { name, answer } of [
	{ name: 'a network error', answer: answers.networkError },
	{ name: 'a database that is away', answer: answers.databaseDown },
	{ name: 'a page of a proxy', answer: answers.proxyPage },
	{ name: 'a Machine without a name', answer: badMachine({ name: undefined }) }
]) {
	test(`a later question that gives ${name} keeps the command, and the page asks again`, async ({
		page,
		server
	}) => {
		await open(page);
		await showCommand(page);
		server.machines.answer = answer;
		// The second question shows that the page read the first answer and goes on.
		for (const question of ['the first question', 'the second question']) {
			const { asked } = server.machines;
			await letTimePass(page);
			await expect.poll(() => server.machines.asked, question).toBeGreaterThan(asked);
		}
		expect(await isCommandShown(page, server), 'the command stays').toBe(true);
		await expectSeen(page.getByText(NO_MACHINES, { exact: true }));
		await expect(page.getByRole('alert')).toHaveCount(0);

		server.machines.answer = undefined;
		server.machines.all.push(machine('web-01'));
		await letTimePass(page);
		await expect(rows(page)).toHaveCount(1);
		expect(await isCommandShown(page, server), 'the command stays').toBe(true);
	});
}

test('a hidden page does not ask, and shows the Machine when it is visible again', async ({
	page,
	server
}) => {
	await open(page);
	await setVisibility(page, 'hidden');
	const { asked } = server.machines;
	server.machines.all.push(machine('web-01'));
	await letTimePass(page, 30_000);
	expect(server.machines.asked).toBe(asked);
	await expect(rows(page)).toHaveCount(0);

	await setVisibility(page, 'visible');
	await letTimePass(page);
	await expect(rows(page)).toHaveCount(1);
});

test('another page does not ask for the Machines', async ({ page, server }) => {
	await open(page);
	// A page change needs a clock that goes on.
	await page.clock.resume();
	await page.getByRole('link', { name: 'History' }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'History' })).toBeVisible();
	const { asked } = server.machines;
	await letTimePass(page, 30_000);
	expect(server.machines.asked).toBe(asked);
});

test('a session that ended leads to the sign-in page at the next question', async ({
	page,
	server
}) => {
	await open(page);
	server.session = undefined;
	await letTimePass(page);
	await expectSeen(page.getByText('Your session ended.', { exact: true }));
	await expect(list(page)).toHaveCount(0);
});

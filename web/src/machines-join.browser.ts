// Browser tests: a Machine that joins while the page Machines is open.
import type { Page } from '@playwright/test';
import {
	type Server,
	administrator,
	countLimeButtons,
	expect,
	expectSeen,
	test
} from './built-interface';
import { NOW, joinCommand } from './join-proofs';
import { letTimePass, machine } from './machines';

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
const said = (page: Page, sentence: string) =>
	page.getByRole('status').filter({ hasText: sentence });

/** Opens the page. NOTE: the clock stands still, so a question that comes later than 6 s fails a test. */
async function open(page: Page) {
	await page.goto('/machines');
	await expect(rows(page).or(page.getByText(NO_MACHINES)).first()).toBeVisible();
	await page.evaluate(() => Object.assign(window, { isSameDocument: true }));
}
/** A screen reader follows only a region that was there before its text. */
const markRegions = (page: Page) =>
	page
		.getByRole('status')
		.evaluateAll((regions) => regions.forEach((one) => one.setAttribute('data-was-there', '')));
const isSameDocument = (page: Page) => page.evaluate(() => 'isSameDocument' in window);

/** A toast is above the page and not in it. */
const countFixed = (page: Page) =>
	page.evaluate(
		() =>
			[...document.querySelectorAll('body *')].filter(
				(element) => getComputedStyle(element).position === 'fixed'
			).length
	);

/** Creates a proof in the steps that are open. */
async function showCommand(page: Page) {
	await createProof(page).click();
	await inDetail(page, 'Create').click();
	await expectSeen(codeBlock(page));
}
// NOTE: compares in the test and gives only yes or no, so that no message of a failure has a proof.
const isCommandShown = async (page: Page, server: Server) =>
	(await codeBlock(page).textContent())?.trim() === joinCommand(server.joining.tokens.at(-1) ?? '');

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
	await markRegions(page);
	await expect(said(page, 'joined')).toHaveCount(0);
	const fixed = await countFixed(page);

	server.machines.all.push(machine('web-01'));
	// Not all of the 6 s, because a real answer needs time too.
	await letTimePass(page, 5000);
	await expect(rows(page)).toHaveCount(1);
	await expectSeen(rows(page).getByText('web-01', { exact: true }));
	await expect(said(page, 'web-01 joined')).toHaveCount(1);
	await expect(said(page, 'web-01 joined')).toHaveAttribute('data-was-there', '');
	expect(await countFixed(page), 'the message is a toast').toBe(fixed);
	await expect(page.getByText(NO_MACHINES)).toHaveCount(0);
	await expect(anyLine(page).or(update(page))).toHaveCount(0);
	expect(await isCommandShown(page, server), 'the command stays').toBe(true);
	expect(await countLimeButtons(page)).toBe(1);
	await expect(body(page)).not.toBeFocused();

	await letTimePass(page);
	await addMachine(page).click();
	expect(await isCommandShown(page, server), 'the command stays until Done').toBe(true);
	await inDetail(page, 'Done').click();
	await expect(codeBlock(page).or(createProof(page))).toHaveCount(0);
	await expect(addMachine(page)).toBeFocused();
	expect(await countLimeButtons(page)).toBe(0);
	expect(await isSameDocument(page), 'the page did not load again').toBe(true);
});

test('a person who cannot add a Machine also sees each one that joins', async ({
	page,
	server
}) => {
	server.session = { ...administrator, roles: [] };
	// A later Role can see the Machines and not add one. The real server refuses a person without a Role.
	server.machines.answer = server.machines.list;
	await open(page);
	server.machines.all.push(machine('web-01'));
	await letTimePass(page);
	await expect(rows(page)).toHaveCount(1);
	await expect(said(page, 'web-01 joined')).toHaveCount(1);
	server.machines.all.push(machine('web-02'));
	await letTimePass(page);
	await expectSeen(line(page, '1 new Machine joined'));
	await expect(addMachine(page).or(createProof(page))).toHaveCount(0);
	await update(page).click();
	await expect(rows(page)).toHaveCount(2);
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

test('the steps stay when the first Machine joins after Done', async ({ page, server }) => {
	await open(page);
	await showCommand(page);
	await inDetail(page, 'Done').click();
	await createProof(page).focus();
	server.machines.all.push(machine('web-01'));
	await letTimePass(page);
	await expect(rows(page)).toHaveCount(1);
	await expect(createProof(page)).toBeFocused();
	await inDetail(page, 'Close').click();
	await expect(addMachine(page)).toBeFocused();
});

test('a further Machine is added with Update the list', async ({ page, server }) => {
	server.machines.all = [machine('web-02'), machine('db-01')];
	await open(page);
	const first = await rows(page).first().elementHandle();
	const fixed = await countFixed(page);
	await expect(anyLine(page).or(update(page))).toHaveCount(0);
	// They joined before the person opened the page.
	await expect(said(page, 'joined')).toHaveCount(0);
	await markRegions(page);

	// A Machine that joins again has the same name, and it is a new one.
	server.machines.all.push(machine('db-01'));
	await letTimePass(page);
	await expectSeen(line(page, '1 new Machine joined'));
	await expect(line(page, '1 new Machine joined')).toHaveAttribute('data-was-there', '');
	await expectSeen(update(page));
	expect(await countFixed(page), 'the line is a toast').toBe(fixed);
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
	await expect(rows(page)).toContainText(['web-02', 'db-01', 'db-01', 'app-02']);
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

for (const size of [
	{ width: 1440, height: 900 },
	{ width: 1100, height: 900 },
	{ width: 1023, height: 900 },
	{ width: 320, height: 640 }
]) {
	test(`no row moves when a further Machine joins, in a window of ${size.width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize(size);
		server.machines.all = [machine('web-01'), machine('web-02')];
		await open(page);
		const places = () =>
			rows(page).evaluateAll((all) => all.map((one) => one.getBoundingClientRect().top));
		const before = await places();
		await expect(update(page)).toHaveCount(0);
		for (const count of [1, 12]) {
			const missing = count - (server.machines.all.length - 2);
			const more = Array.from({ length: missing }, () => machine('app'));
			server.machines.all.push(...more);
			await letTimePass(page);
			await expectSeen(line(page, `${count} new Machines? joined`));
			await expectSeen(update(page));
			expect(await places(), `${count}`).toEqual(before);
		}
		await update(page).click();
		await expect(rows(page)).toHaveCount(14);
		expect((await places()).slice(0, 2)).toEqual(before);
	});
}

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

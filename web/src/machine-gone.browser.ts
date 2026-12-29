// Browser tests: another person revokes or removes a Machine while its row, its page or a confirmation is open.
import type { Page } from '@playwright/test';
import { type Server, answers, expect, expectSeen, test } from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass, machine, report, reportedAgo, stopAsking } from './machines';

const REVOKED = 'This Agent was revoked on 10 March 2026. Infra accepts nothing from it.';
const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => list(page).getByRole('listitem');
const line = (page: Page, sentence: string) =>
	list(page).getByRole('status').filter({ hasText: sentence });
const update = (page: Page) => list(page).getByRole('button', { name: 'Update the list' });
const notFound = (page: Page) =>
	page.getByRole('heading', { level: 1, name: 'Infra did not find this.' });

const places = (page: Page) =>
	rows(page).evaluateAll((all) => all.map((one) => one.getBoundingClientRect().top));

function plant(server: Server) {
	const all = ['web-01', 'web-02', 'web-03'].map((name) => reportedAgo(machine(name), 1));
	server.machines.all = all;
	for (const { id } of all) server.machines.reports.set(id, report());
	return all.map(({ id }) => id) as [string, string, string];
}

/** With a stopped clock, only `letTimePass` lets the page ask. A menu needs the clock. */
async function open(page: Page, address: string, isStopped = true) {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	if (isStopped) await page.clock.pauseAt(start + 1000);
	await page.goto(address);
}

async function choose(page: Page, choice: 'Revoke the Agent' | 'Remove the Machine') {
	await detail(page).getByRole('button', { name: /^More/ }).click();
	await page.getByRole('menuitem', { name: choice }).click();
	await expect(detail(page).getByRole('button', { name: 'Confirm' })).toBeVisible();
}

for (const width of [1440, 1023, 320]) {
	test(`a removed Machine keeps its row until Update the list, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		const [first, second] = plant(server);
		await open(page, '/machines');
		await expect(rows(page)).toHaveCount(3);
		const before = await places(page);
		server.machines.remove(second);
		await letTimePass(page);
		await expect(rows(page).nth(1)).toHaveText(/^\s*web-02\s*Removed\s*$/);
		await expectSeen(line(page, '1 Machine was removed'));
		expect(await places(page)).toEqual(before);
		server.machines.remove(first);
		await letTimePass(page);
		await expectSeen(line(page, '2 Machines were removed'));
		server.machines.all.push(machine('web-04'));
		await letTimePass(page);
		await expectSeen(line(page, '3 changes in the list'));
		await expect(rows(page)).toHaveCount(3);
		expect(await places(page)).toEqual(before);

		await update(page).click();
		await expect(rows(page)).toHaveCount(2);
		await expect(rows(page)).toContainText(['web-03', 'web-04']);
		await expect(update(page)).toHaveCount(0);
	});
}

test('a page that is open says that the Machine is gone, without a reload', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	await open(page, `/machines/${first}`);
	await expect(detail(page).locator('dl')).toBeVisible();
	server.machines.remove(first);
	await letTimePass(page);
	await expectSeen(notFound(page));
	await expect(notFound(page)).toBeFocused();
	await expect(page).toHaveTitle('Machine not found - Infra');
});

test('a Machine that is gone takes no focus from a person who is in the sidebar', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	await open(page, `/machines/${first}`);
	await expect(detail(page).locator('dl')).toBeVisible();
	const history = page
		.getByRole('navigation', { name: 'Main' })
		.getByRole('link', { name: 'History' });
	await history.focus();
	server.machines.remove(first);
	await letTimePass(page);
	await expectSeen(notFound(page));
	await expect(history).toBeFocused();
});

test('a page without facts says that the Machine is gone, and has the focus too', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	server.machines.inventoryAnswer = answers.databaseDown;
	await open(page, `/machines/${first}`);
	await expectSeen(detail(page).getByText('Infra cannot show this Machine.'));
	server.machines.inventoryAnswer = undefined;
	server.machines.remove(first);
	await letTimePass(page);
	await expectSeen(notFound(page));
	await expect(notFound(page)).toBeFocused();
});

test('after an own removal, the next page still says that its Machine is gone', async ({
	page,
	server
}) => {
	const [first, second] = plant(server);
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Remove the Machine');
	await detail(page).getByRole('button', { name: 'Confirm' }).click();
	await expect(rows(page)).toHaveCount(2);
	await rows(page).first().getByRole('link').click();
	await expect(detail(page).locator('dl')).toBeVisible();
	server.machines.remove(second);
	await letTimePass(page);
	await expectSeen(notFound(page));
});

test('Confirm for a Machine that is gone gives the same page', async ({ page, server }) => {
	const [first] = plant(server);
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Revoke the Agent');
	// Else the next question for the list finds it out.
	await stopAsking(page);
	server.machines.remove(first);
	await detail(page).getByRole('button', { name: 'Confirm' }).click();
	await expectSeen(notFound(page));
	await expect(notFound(page)).toBeFocused();
});

test('a revocation by another person closes the confirmation of the same', async ({
	page,
	server
}) => {
	const [first] = plant(server);
	await open(page, `/machines/${first}`, false);
	await choose(page, 'Revoke the Agent');
	server.machines.revoke(first);
	await letTimePass(page);
	await expect(detail(page).getByRole('button', { name: 'Confirm' })).toHaveCount(0);
	await expect(detail(page).getByText(REVOKED, { exact: true })).toBeFocused();
	expect(server.machines.revocations).toEqual([]);
});

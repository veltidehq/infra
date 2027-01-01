// Browser tests: the two steps of a new install on Home, with their state and the one lime action.
import type { Page } from '@playwright/test';
import { administrator, countLime, expect, expectSeen, test } from './built-interface';
import { assessment } from './findings';
import { NOW } from './join-proofs';
import { type Machine, letTimePass, machine, reportedAgo } from './machines';
import { plantHome } from './pretend-home';
import { DAY, activeSince } from './vulnerability-data';

const detail = (page: Page) => page.locator('main');
const list = (page: Page) => page.locator('section#list');
const steps = (page: Page) => detail(page).getByRole('heading', { level: 3 });
const action = (page: Page, name: string) => detail(page).getByRole('link', { name, exact: true });
const lime = (page: Page) => page.locator('section#list, main').locator('a, button');
const DATA = 'Open its settings';
const ADD = 'Add a Machine';
const noData = (name: string): Machine => ({
	...reportedAgo(machine(name), 1),
	assessment: assessment({ state: 'no_data', finding_count: null, update_count: null })
});

for (const width of [1440, 320]) {
	test(`without data and without a Machine, the first step is lime, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		server.data.forget();
		await page.goto('/');
		await expectSeen(detail(page).getByRole('heading', { level: 2, name: 'Two steps to start' }));
		await expect(steps(page)).toHaveText([
			/^1\. Vulnerability Data\s+To do$/,
			/^2\. Add a Machine\s+To do$/
		]);
		await expectSeen(list(page).getByText('No Vulnerability Data yet. Nothing is assessed.'));
		expect(await countLime(lime(page))).toBe(1);
		expect(await countLime(action(page, DATA))).toBe(1);
		await expect(action(page, ADD)).toBeVisible();
		// Only the step has it.
		await expect(list(page).getByRole('link', { name: DATA })).toHaveCount(0);
		await expect(
			page.locator('section#list, main').getByText(/\b0\b|Nothing needs|No vulnerability needs/)
		).toHaveCount(0);
		await action(page, DATA).click();
		await expect(page).toHaveURL('/settings/vulnerability-data');
	});
}

test('with data and no Machine, the second step is open and lime', async ({ page }) => {
	await page.goto('/');
	await expect(steps(page)).toHaveText([/^1\. .*Done$/, /^2\. Add a Machine\s+To do$/]);
	await expect(action(page, DATA)).toHaveCount(0);
	expect(await countLime(lime(page))).toBe(1);
	expect(await countLime(action(page, ADD))).toBe(1);
	await expect(page.locator('section#list, main').getByText(/\b0\b/)).toHaveCount(0);
	await action(page, ADD).click();
	await expect(page).toHaveURL('/machines');
	await expectSeen(page.getByRole('button', { name: 'Create a proof to join' }));
});

test('with Machines and no data, the first step is open, and the data ends the steps', async ({
	page,
	server
}) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	server.data.forget();
	plantHome(server, [noData('web-01'), noData('web-02')]);
	await page.goto('/');
	await expect(steps(page)).toHaveText([/^1\. .*To do$/, /^2\. Add a Machine\s+Done$/]);
	expect(await countLime(action(page, DATA))).toBe(1);
	expect(await countLime(lime(page))).toBe(1);
	await expect(detail(page).getByRole('link', { name: /^Not assessed 2 Machines$/ })).toBeVisible();

	server.data.state.active = activeSince(DAY);
	plantHome(
		server,
		server.machines.all.map((one) => ({ ...one, assessment: assessment() }))
	);
	await letTimePass(page, 65_000);
	await expect(steps(page)).toHaveCount(0);
	await expectSeen(
		detail(page).getByRole('heading', { level: 2, name: 'Nothing needs you today' })
	);
});

test('a person without the right has no button', async ({ page, server }) => {
	server.session = { ...administrator, roles: ['viewer' as 'administrator'] };
	server.data.forget();
	await page.goto('/');
	await expect(steps(page)).toHaveCount(2);
	await expect(detail(page).getByText('Ask an Administrator.', { exact: true })).toHaveCount(2);
	await expect(list(page).getByText('Ask an Administrator.')).toHaveCount(0);
	await expect(detail(page).getByRole('link')).toHaveCount(0);
	expect(await countLime(lime(page))).toBe(0);
});

test('with an open Machine, the list says what to do without data', async ({ page, server }) => {
	server.data.forget();
	plantHome(server, [noData('web-01')]);
	await page.goto(`/?machine=${server.machines.all[0]!.id}`);
	await expectSeen(detail(page).getByRole('heading', { level: 2, name: 'web-01' }));
	await expect(steps(page).filter({ hasText: /^1\./ })).toHaveCount(0);
	await list(page).getByRole('link', { name: DATA }).click();
	await expect(page).toHaveURL('/settings/vulnerability-data');
});

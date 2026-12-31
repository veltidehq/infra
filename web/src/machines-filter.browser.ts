// Browser tests: the filters State and Search of the page Machines, and their address.
import type { Page } from '@playwright/test';
import { type Server, expect, expectSeen, hold, test } from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass, machine, report, reportedAgo } from './machines';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const state = (page: Page) => list(page).getByLabel('State', { exact: true });
const search = (page: Page) => list(page).getByLabel('Find a name or system', { exact: true });
const clear = (page: Page) => list(page).getByRole('button', { name: 'Clear search' });
const said = (page: Page, sentence: string) =>
	list(page).getByRole('status').getByText(sentence, { exact: true });

function plant(server: Server) {
	server.machines.all = [
		machine('web-01'),
		reportedAgo(machine('web-02'), 5),
		machine('DB-01'),
		reportedAgo(machine('db-02'), 5)
	];
}

test('a state changes the list and the address, and Back goes through the states', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto('/machines');
	await expect(state(page).getByRole('option')).toHaveText([
		'All',
		'To check',
		'Reporting',
		'Not reporting',
		'Restart needed',
		'Updates available',
		'Up to date',
		'Not assessed',
		'End of life'
	]);
	await expect(rows(page)).toHaveCount(4);
	await state(page).selectOption('To check');
	await expect(page).toHaveURL('/machines?state=to-check');
	await expect(rows(page)).toContainText(['web-02', 'db-02']);
	await expect(rows(page)).toHaveCount(2);
	await expect(said(page, '2 Machines')).toHaveCount(1);
	await state(page).selectOption('Reporting');
	await expect(page).toHaveURL('/machines?state=reporting');
	await expect(rows(page)).toContainText(['web-01', 'DB-01']);
	await expect(list(page).getByRole('list')).toHaveAccessibleName('Not assessed 2');

	await page.goBack();
	await expect(state(page)).toHaveValue('to-check');
	await expect(rows(page)).toContainText(['web-02', 'db-02']);
	await page.goBack();
	await expect(page).toHaveURL('/machines');
	await expect(state(page)).toHaveValue('all');
	await expect(rows(page)).toHaveCount(4);
	await page.goForward();
	await expect(state(page)).toHaveValue('to-check');
	// The item of the sidebar is a link, and the fields follow it too.
	await state(page).selectOption('All');
	await page
		.getByRole('navigation')
		.getByRole('link', { name: /^Machines/ })
		.click();
	await expect(state(page)).toHaveValue('to-check');
	await expect(rows(page)).toHaveCount(2);
});

test('the number is said again when it stays the same', async ({ page, server }) => {
	plant(server);
	await page.goto('/machines?state=to-check');
	await state(page).selectOption('Reporting');
	const first = await said(page, '2 Machines').elementHandle();
	await state(page).selectOption('Not reporting');
	await expect(rows(page)).toContainText(['web-02', 'db-02']);
	await expect(said(page, '2 Machines')).toHaveCount(1);
	// A screen reader says the same words again only when they are a new element.
	expect(await first?.evaluate((one) => one.isConnected)).toBe(false);
});

test('a filter that changes before the first list says no number', async ({ page, server }) => {
	plant(server);
	await page.goto('/history');
	await page.goto('/machines?state=reporting');
	await expect(rows(page)).toHaveCount(2);
	const held = hold(server.machines.list);
	server.machines.answer = held.answer;
	await page.reload();
	await page.getByRole('navigation').getByRole('link', { name: 'Machines' }).click();
	await expect(page).toHaveURL('/machines');
	await expect(said(page, '0 Machines')).toHaveCount(0);
	held.release();
	await expect(rows(page)).toHaveCount(4);
});

test('a search that waits for its address brings nobody back to the page', async ({
	page,
	server
}) => {
	// NOTE: the clock goes on, because a page change needs it.
	await page.clock.install({ time: Date.parse(NOW) });
	plant(server);
	await page.goto('/machines');
	await expect(rows(page)).toHaveCount(4);
	await search(page).fill('web');
	await page.getByRole('navigation').getByRole('link', { name: 'History' }).click();
	await expect(page).toHaveURL('/history');
	await page.clock.runFor(1000);
	await page.evaluate(() => new Promise(requestAnimationFrame));
	await expect(page.getByRole('heading', { level: 1, name: 'History' })).toBeVisible();
	await expect(page).toHaveURL('/history');
});

test('a search changes the rows at each key, and the address after the last one', async ({
	page,
	server
}) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	plant(server);
	await page.goto('/machines');
	await expect(rows(page)).toHaveCount(4);
	await search(page).pressSequentially(' WEB');
	await expect(rows(page)).toContainText(['web-02', 'web-01']);
	await expect(rows(page)).toHaveCount(2);
	await expect(page).toHaveURL('/machines');
	await page.clock.runFor(200);
	await search(page).press('Space');
	await page.clock.runFor(200);
	await expect(page).toHaveURL('/machines');
	await page.clock.runFor(200);
	await expect(page).toHaveURL('/machines?q=WEB');
	await expect(said(page, '2 Machines')).toHaveCount(1);
	// The field keeps the focus and what the person typed.
	await expect(search(page)).toBeFocused();
	await expect(search(page)).toHaveValue(' WEB ');
	await search(page).pressSequentially('x');
	await expect(rows(page)).toHaveCount(0);
});

test('a search is no step of Back', async ({ page, server }) => {
	plant(server);
	await page.goto('/history');
	await page
		.getByRole('navigation')
		.getByRole('link', { name: /^Machines/ })
		.click();
	await state(page).selectOption('All');
	await expect(page).toHaveURL('/machines');
	await search(page).pressSequentially('db');
	await expect(page).toHaveURL('/machines?q=db');
	await search(page).pressSequentially('-01');
	await expect(page).toHaveURL('/machines?q=db-01');
	await page.goBack();
	await expect(page).toHaveURL('/machines?state=to-check');
	await expect(search(page)).toHaveValue('');
	await expect(state(page)).toHaveValue('to-check');
});

test('the address opens the list with its filter, also after a reload', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto('/machines?state=not-reporting&q=db');
	for (const time of ['first', 'after a reload']) {
		await expect(rows(page), time).toHaveCount(1);
		await expect(state(page)).toHaveValue('not-reporting');
		await expect(search(page)).toHaveValue('db');
		await page.reload();
	}
	await page.goto('/machines?state=other');
	await expect(rows(page)).toHaveCount(4);
	await expect(state(page)).toHaveValue('all');
});

test('a row, Back to Machines and Add a Machine keep the filter', async ({ page, server }) => {
	plant(server);
	const [first] = server.machines.all;
	server.machines.reports.set(first!.id, report());
	const filter = '?state=reporting&q=web';
	await page.goto(`/machines${filter}`);
	await rows(page).getByRole('link').click();
	await expect(page).toHaveURL(`/machines/${first!.id}${filter}`);
	await expect(rows(page)).toHaveCount(1);
	// A change beside the open Machine leaves it open.
	await search(page).fill('b-01');
	await expect(page).toHaveURL(`/machines/${first!.id}?state=reporting&q=b-01`);
	await expect(rows(page)).toHaveCount(2);
	await page.getByRole('button', { name: 'Add a Machine' }).click();
	await expect(page).toHaveURL('/machines?state=reporting&q=b-01');
	await expect(page.getByRole('heading', { level: 2, name: 'Add a Machine' })).toBeFocused();

	await page.setViewportSize({ width: 1023, height: 900 });
	await page.goto(`/machines/${first!.id}${filter}`);
	await page.getByRole('link', { name: 'Back to Machines' }).click();
	await expect(page).toHaveURL(`/machines${filter}`);
	await expect(rows(page)).toHaveCount(1);
});

test('no match and no Machine in a state have their own words', async ({ page, server }) => {
	server.machines.all = [machine('web-01'), machine('web-02')];
	const text = '<b>x</b>';
	await page.goto('/machines');
	await search(page).fill(` ${text}`);
	await expectSeen(list(page).getByText(`No Machines match “${text}”.`, { exact: true }));
	await expect(said(page, '0 Machines')).toHaveCount(1);
	await expect(page).toHaveURL(/\?q=/);
	await clear(page).click();
	await expect(search(page)).toBeFocused();
	await expect(search(page)).toHaveValue('');
	await expect(rows(page)).toHaveCount(2);
	await expect(page).toHaveURL('/machines');
	await expect(clear(page)).toHaveCount(0);

	await page.goto('/machines?state=not-reporting');
	await expectSeen(list(page).getByText('No Machine has this state.', { exact: true }));
	await expect(rows(page).or(clear(page))).toHaveCount(0);
	await expect(page.getByRole('button', { name: 'Add a Machine' })).toBeVisible();
});

test('a change of the filter takes the newest list', async ({ page, server }) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	server.machines.all = [machine('web-01')];
	await page.goto('/machines');
	await expect(rows(page)).toHaveCount(1);
	server.machines.all.push(machine('web-02'));
	await letTimePass(page);
	await expectSeen(list(page).getByText('1 new Machine joined'));
	await search(page).fill('web');
	await expect(rows(page)).toHaveCount(2);
	await expect(list(page).getByText('1 new Machine joined')).toHaveCount(0);
});

test('without a Machine there is no filter', async ({ page }) => {
	await page.goto('/machines?q=web');
	await expectSeen(list(page).getByText('No Machines yet.'));
	await expect(state(page).or(search(page))).toHaveCount(0);
});

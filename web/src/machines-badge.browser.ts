// Browser tests: the number of Machines to check in the sidebar, on each page.
import type { Page } from '@playwright/test';
import {
	PASSWORD,
	administrator,
	answers,
	expect,
	expectSeen,
	hold,
	test
} from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass, machine, reportedAgo } from './machines';

const pages = ['/', '/machines', '/history', '/settings/joining', '/settings/personal', '/nothing'];
const sidebar = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const item = (page: Page, name: string) => sidebar(page).getByRole('link', { name, exact: true });
const badge = (page: Page) => sidebar(page).locator('a[href*="/machines"] span[aria-hidden=true]');
const silent = (name: string) => reportedAgo(machine(name), 4);

async function stopClock(page: Page) {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
}

for (const width of [1440, 1279, 320]) {
	test(`each page has the badge, in a window of ${width}px`, async ({ page, server }) => {
		await page.setViewportSize({ width, height: 900 });
		server.machines.all = [machine('web-01'), silent('web-02'), silent('web-03')];
		for (const path of pages) {
			await page.goto(path);
			await expect(item(page, 'Machines, 2 need a check'), path).toBeVisible();
			await expect(badge(page)).toHaveText('2');
			await expect(badge(page)).toBeInViewport({ ratio: 1 });
		}
		const link = item(page, 'Machines, 2 need a check');
		const isScrolled = await sidebar(page).evaluate((nav) => nav.scrollWidth > nav.clientWidth);
		expect(isScrolled).toBe(false);
		await link.click();
		await expect(page).toHaveURL('/machines?state=to-check');
		await expect(page.locator('section#list').getByRole('listitem')).toHaveCount(2);
	});
}

test('a large number has room in the rail', async ({ page, server }) => {
	await page.setViewportSize({ width: 1279, height: 900 });
	server.machines.all = Array.from({ length: 1000 }, () => silent('web'));
	await page.goto('/');
	await expect(badge(page)).toHaveText('1000');
	const [inside, outside] = await Promise.all([
		badge(page).boundingBox(),
		sidebar(page).boundingBox()
	]);
	expect(inside?.x).toBeGreaterThanOrEqual(0);
	expect((inside?.x ?? NaN) + (inside?.width ?? NaN)).toBeLessThanOrEqual(outside?.width ?? 0);
});

test('the tooltip of the rail has the words too', async ({ page, server }) => {
	await page.setViewportSize({ width: 1279, height: 900 });
	server.machines.all = [silent('web-01')];
	await page.goto('/');
	await item(page, 'Machines, 1 needs a check').hover();
	const tooltip = page.locator('[data-slot=tooltip-content]');
	await expect(tooltip).toHaveText('Machines, 1 needs a check');
});

test('the number changes after 30 s, stays after a failure, and is absent at 0', async ({
	page,
	server
}) => {
	await stopClock(page);
	server.machines.all = [silent('web-01')];
	await page.goto('/history');
	await expectSeen(item(page, 'Machines, 1 needs a check'));
	server.machines.all.push(silent('web-02'));
	await letTimePass(page, 30_000);
	await expect(badge(page)).toHaveText('2');

	server.machines.answer = answers.databaseDown;
	const { asked } = server.machines;
	await letTimePass(page, 30_000);
	expect(server.machines.asked).toBe(asked + 1);
	await expect(badge(page)).toHaveText('2');

	server.machines.answer = undefined;
	server.machines.all = [machine('web-01')];
	await letTimePass(page, 30_000);
	await expect(badge(page)).toHaveCount(0);
	await expect(item(page, 'Machines')).toHaveAttribute('href', '/machines');
});

test('a hidden page does not ask', async ({ page, server }) => {
	await stopClock(page);
	await page.goto('/history');
	await expect.poll(() => server.machines.asked).toBe(1);
	const setVisibility = (state: DocumentVisibilityState) =>
		page.evaluate((value) => {
			Object.defineProperty(document, 'visibilityState', { value, configurable: true });
			document.dispatchEvent(new Event('visibilitychange'));
		}, state);
	await setVisibility('hidden');
	server.machines.all = [silent('web-01')];
	await letTimePass(page, 60_000);
	expect(server.machines.asked).toBe(1);
	await setVisibility('visible');
	await expect(badge(page)).toHaveText('1');
});

test('without the right there is no badge', async ({ page, server }) => {
	server.machines.all = [silent('web-01')];
	server.session = { ...administrator, roles: [] };
	await page.goto('/history');
	await expect.poll(() => server.machines.asked).toBeGreaterThan(0);
	await expect(item(page, 'Machines')).toBeVisible();
	await expect(badge(page)).toHaveCount(0);
});

test('a Role that a person loses takes the badge away', async ({ page, server }) => {
	await stopClock(page);
	server.machines.all = [silent('web-01')];
	await page.goto('/history');
	await expect(badge(page)).toHaveText('1');
	server.session = { ...administrator, roles: [] };
	await letTimePass(page, 30_000);
	await expect(badge(page)).toHaveCount(0);
});

test('a list of the session before gives no badge', async ({ page, server }) => {
	server.machines.all = [silent('web-01')];
	const old = hold(server.machines.list);
	server.machines.answer = old.answer;
	await page.goto('/');
	await expect.poll(() => server.machines.asked).toBe(1);
	await page.getByRole('button', { name: /^Local account/ }).click();
	await page.getByRole('menuitem', { name: 'Sign out' }).click();
	const next = hold(server.machines.list);
	server.machines.answer = next.answer;
	await page.getByLabel('Password').fill(PASSWORD);
	await page.keyboard.press('Enter');
	await expect.poll(() => server.machines.asked).toBe(2);
	const answered = page.waitForResponse(/\/machines$/);
	old.release();
	await (await answered).finished();
	await page.evaluate(() => new Promise(requestAnimationFrame));
	await expect(badge(page)).toHaveCount(0);
	next.release();
	await expect(badge(page)).toHaveText('1');
});

test('a session that ended takes the badge away, and leaves a proof that Infra shows one time', async ({
	page,
	server
}) => {
	await stopClock(page);
	server.machines.all = [silent('web-01')];
	await page.goto('/settings/joining');
	await expect(badge(page)).toHaveText('1');
	const detail = page.locator('main');
	await detail.getByRole('button', { name: 'Create a proof to join' }).click();
	await detail.getByRole('button', { name: 'Create', exact: true }).click();
	const done = detail.getByRole('button', { name: 'Done' });
	await expectSeen(done);
	server.session = undefined;
	await letTimePass(page, 30_000);
	await expect(badge(page)).toHaveCount(0);
	await expectSeen(done);
	await expect(page.getByText('Your session ended.')).toHaveCount(0);
});

test('after a sign-out nobody sees the number, and a new session asks again', async ({
	page,
	server
}) => {
	server.machines.all = [silent('web-01')];
	await page.goto('/');
	await expect(badge(page)).toHaveText('1');
	server.session = undefined;
	await sidebar(page).getByRole('link', { name: 'History' }).click();
	await expect(page.getByText('Your session ended.')).toBeVisible();
	server.machines.all = [silent('web-01'), silent('web-02')];
	await page.getByLabel('Password').fill(PASSWORD);
	await page.keyboard.press('Enter');
	await expect(badge(page)).toHaveText('2');
});

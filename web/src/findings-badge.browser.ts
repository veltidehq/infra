// Browser tests: the number of CVEs that need attention in the sidebar, on each page.
import type { Page } from '@playwright/test';
import { assessed, known, many } from './all-findings';
import {
	PASSWORD,
	type Server,
	administrator,
	answers,
	expect,
	expectSeen,
	test
} from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass } from './machines';

const pages = ['/', '/findings', '/machines', '/history', '/settings/joining', '/nothing'];
const MINUTE = 60_000;
const QUESTION = 'by-vulnerability?state=needs_attention';
const sidebar = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const item = (page: Page, name: string) => sidebar(page).getByRole('link', { name, exact: true });
const badge = (page: Page) => sidebar(page).locator('a[href*="/findings"] span[aria-hidden=true]');

function plant(server: Server, critical: number) {
	server.allFindings.machines = [assessed('web-01')];
	server.allFindings.findings = [
		...many(critical, { severity: 'critical' }),
		known('CVE-1', { severity: 'low' })
	];
}

async function stopClock(page: Page) {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
}

for (const width of [1440, 1279, 320]) {
	test(`each page has the badge, in a window of ${width}px`, async ({ page, server }) => {
		await page.setViewportSize({ width, height: 900 });
		plant(server, 3);
		for (const path of pages) {
			await page.goto(path);
			await expect(item(page, 'Findings, 3 need attention'), path).toBeVisible();
			await expect(badge(page)).toHaveText('3');
			await expect(badge(page)).toBeInViewport({ ratio: 1 });
		}
		await item(page, 'Findings, 3 need attention').click();
		await expect(page).toHaveURL('/findings?state=needs-attention');
		await expect(page.locator('section#list').getByRole('listitem')).toHaveCount(3);
	});
}

test('a filter does not change the badge', async ({ page, server }) => {
	plant(server, 2);
	await page.goto('/findings?severity=low');
	await expect(page.locator('section#list').getByRole('listitem')).toHaveCount(1);
	await expect(badge(page)).toHaveText('2');
	expect(server.allFindings.asked).toContain(QUESTION);
});

test('without a filter, the page Findings gives the number itself', async ({ page, server }) => {
	plant(server, 1);
	await stopClock(page);
	await page.goto('/findings');
	await expectSeen(item(page, 'Findings, 1 needs attention'));
	plant(server, 2);
	await letTimePass(page, MINUTE);
	await expect(badge(page)).toHaveText('2');
	expect(server.allFindings.asked).not.toContain(QUESTION);
});

test('the number changes after 60 s, stays after a failure, and is absent at 0', async ({
	page,
	server
}) => {
	await stopClock(page);
	plant(server, 1);
	await page.goto('/history');
	await expect(badge(page)).toHaveText('1');
	plant(server, 1200);
	await letTimePass(page, MINUTE);
	await expect(badge(page)).toHaveText('1,200');
	server.allFindings.answer = answers.databaseDown;
	await letTimePass(page, MINUTE);
	await expect(badge(page)).toHaveText('1,200');
	server.allFindings.answer = undefined;
	plant(server, 0);
	await letTimePass(page, MINUTE);
	await expect(badge(page)).toHaveCount(0);
	await expect(item(page, 'Findings')).toHaveAttribute('href', '/findings');
});

test('a list that fails does not take the number away', async ({ page, server }) => {
	plant(server, 2);
	const { allFindings } = server;
	allFindings.answer = (route) => {
		allFindings.answer = undefined;
		return answers.databaseDown(route);
	};
	await page.goto('/findings');
	await expect(page.locator('section#list').getByRole('alert')).toBeVisible();
	await expect(badge(page)).toHaveText('2');
});

test('several pages in a short time ask one time', async ({ page, server }) => {
	plant(server, 2);
	await stopClock(page);
	await page.goto('/history');
	await expect(badge(page)).toHaveText('2');
	for (const name of ['Home', 'Machines', 'Settings', 'History'])
		await sidebar(page).getByRole('link', { name }).click();
	await expect(page).toHaveURL('/history');
	const asked = () => server.allFindings.asked.filter((one) => one === QUESTION).length;
	expect(asked()).toBe(1);
	await letTimePass(page, MINUTE);
	await expect.poll(asked).toBe(2);
});

test('a large number has room in the rail', async ({ page, server }) => {
	await page.setViewportSize({ width: 1279, height: 900 });
	plant(server, 1200);
	await page.goto('/');
	await expect(badge(page)).toHaveText('1,200');
	const inside = await badge(page).boundingBox();
	const outside = await sidebar(page).boundingBox();
	expect(inside?.x).toBeGreaterThanOrEqual(0);
	expect((inside?.x ?? NaN) + (inside?.width ?? NaN)).toBeLessThanOrEqual(outside?.width ?? 0);
});

test('without the right or a session, nobody sees the number', async ({ page, server }) => {
	plant(server, 1);
	server.session = { ...administrator, roles: [] };
	await page.goto('/history');
	await expect.poll(() => server.allFindings.asked).toContain(QUESTION);
	await expect(badge(page)).toHaveCount(0);

	server.session = { ...administrator };
	await page.goto('/');
	await expect(badge(page)).toHaveText('1');
	server.session = undefined;
	await sidebar(page).getByRole('link', { name: 'History' }).click();
	await expect(page.getByText('Your session ended.')).toBeVisible();
	plant(server, 2);
	await page.getByLabel('Password').fill(PASSWORD);
	await page.keyboard.press('Enter');
	await expect(badge(page)).toHaveText('2');
});

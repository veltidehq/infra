// Browser tests: sidebar, columns and navigation at each window width.
import type { Locator, Page } from '@playwright/test';
import { answers, expect, test } from './built-interface';

const pages = [
	{ path: '/', name: 'Home', summary: 'Infra can say if your Machines are safe after two steps.' },
	{ path: '/findings', name: 'Findings', summary: 'What to fix first, and where.' },
	{ path: '/machines', name: 'Machines', summary: 'Each Machine that joined Infra is here.' },
	{
		path: '/history',
		name: 'History',
		summary: 'Nobody can edit or delete an entry. Entries stay for one year.'
	},
	{
		path: '/settings',
		name: 'Settings',
		summary: 'The settings of Infra and your own ones are here.'
	}
];
const allPaths = [
	'/',
	'/findings',
	'/findings/CVE-2024-1',
	'/machines',
	'/history',
	'/settings',
	'/settings/joining',
	'/settings/personal',
	'/settings/vulnerability-data',
	'/nothing-here'
];

const width = async (locator: Locator) => (await locator.boundingBox())?.width;
const sidebar = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const backLink = (page: Page) => page.getByRole('link', { name: 'Back to Settings' });

test('the sidebar has only the pages that exist, in order', async ({ page }) => {
	await page.goto('/');
	await expect(sidebar(page).getByRole('link')).toHaveText(pages.map(({ name }) => name));
});

test('each page has its sidebar name as the title and one summary sentence', async ({ page }) => {
	await page.goto('/');
	for (const { path, name, summary } of pages) {
		const link = sidebar(page).getByRole('link', { name });
		await link.click();
		await expect(page).toHaveURL(path);
		await expect(page).toHaveTitle(`${name} - Infra`);
		const region = page.getByRole('region', { name });
		await expect(region.getByRole('heading', { level: 1, name })).toBeVisible();
		// In the header, because the list of History has more text below its summary.
		await expect(region.locator('header').getByRole('paragraph')).toHaveText([summary]);
		await expect(detail(page).getByRole('heading', { level: 2 })).toBeVisible();
		await expect(link).toHaveAttribute('aria-current', 'page');
	}
	await page.goto('/settings/personal');
	await expect(page).toHaveTitle('Personal - Settings - Infra');
	await page.goto('/settings/joining');
	await expect(page).toHaveTitle('Joining - Settings - Infra');
	await page.goto('/settings/vulnerability-data');
	await expect(page).toHaveTitle('Vulnerability Data - Settings - Infra');
});

test('Home does not say that this version cannot add a Machine', async ({ page }) => {
	await page.goto('/');
	await expect(detail(page).getByRole('link', { name: 'Add a Machine' })).toBeVisible();
	await expect(page.locator('body')).not.toContainText('cannot add a Machine');
});

test('a wide window shows three columns with the Light theme and IBM Plex', async ({ page }) => {
	await page.goto('/');
	await expect(sidebar(page)).toHaveCSS('background-color', 'rgb(11, 15, 12)');
	await expect(list(page)).toHaveCSS('background-color', 'rgb(245, 246, 243)');
	await expect(detail(page)).toHaveCSS('background-color', 'rgb(255, 255, 255)');
	expect(await width(sidebar(page))).toBe(252);
	expect(await width(list(page))).toBe(376);
	expect(await width(detail(page))).toBe(1440 - 252 - 376);
	const fonts = await page.evaluate(async () => {
		await document.fonts.ready;
		return [...document.fonts]
			.filter((font) => font.status === 'loaded')
			.map((font) => font.family);
	});
	expect(fonts.map((name) => name.replaceAll('"', '')).sort()).toEqual([
		'IBM Plex Sans',
		'IBM Plex Sans Variable'
	]);
	await page.goto('/settings');
	const row = list(page).getByRole('link', { name: 'Personal' });
	await expect(row).toHaveAttribute('aria-current', 'true');
	await expect(row).toHaveCSS('background-color', 'rgb(31, 59, 51)');
	const mono = await page.evaluate(() => document.fonts.load('13px "IBM Plex Mono"'));
	expect(mono).not.toEqual([]);
});

test('below 1280px the sidebar is an icon rail with tooltips', async ({ page }) => {
	await page.setViewportSize({ width: 1279, height: 900 });
	await page.goto('/');
	expect(await width(sidebar(page))).toBe(72);
	await expect(list(page)).toBeVisible();
	await expect(detail(page)).toBeVisible();

	const tooltip = page.locator('[data-slot=tooltip-content]', { hasText: 'Settings' });
	const link = sidebar(page).getByRole('link', { name: 'Settings', exact: true });
	await link.hover();
	await expect(tooltip).toBeVisible();
	await page.keyboard.press('Escape');
	await expect(tooltip).toHaveCount(0);
	await sidebar(page).getByRole('link', { name: 'History' }).focus();
	await page.keyboard.press('Tab');
	await expect(link).toBeFocused();
	await expect(tooltip).toBeVisible();
});

test('from 1280px the sidebar shows its words and no tooltip', async ({ page }) => {
	await page.setViewportSize({ width: 1280, height: 900 });
	await page.goto('/');
	expect(await width(sidebar(page))).toBe(252);
	await sidebar(page).getByRole('link', { name: 'Settings' }).hover();
	await expect(page.locator('[data-slot=tooltip-content]')).toBeHidden();
});

test('below 1024px list and detail are one column with a Back link', async ({ page }) => {
	await page.setViewportSize({ width: 1024, height: 900 });
	await page.goto('/settings/personal');
	await expect(sidebar(page).getByRole('link', { name: 'Settings', exact: true })).toHaveAttribute(
		'aria-current',
		'true'
	);
	await expect(list(page)).toBeVisible();
	await expect(detail(page)).toBeVisible();
	await expect(backLink(page)).toBeHidden();

	await page.setViewportSize({ width: 1023, height: 900 });
	expect(await width(sidebar(page))).toBe(72);
	await expect(list(page)).toBeHidden();
	await backLink(page).click();
	await expect(page).toHaveURL('/settings');
	await expect(list(page)).toBeVisible();
	await expect(detail(page)).toBeHidden();
	const row = list(page).getByRole('link', { name: 'Personal' });
	await expect(row).not.toHaveAttribute('aria-current');
	await row.click();
	await expect(page).toHaveURL('/settings/personal');
	await expect(detail(page)).toBeVisible();
});

test('a narrow window shows the explanation of a page without rows', async ({ page }) => {
	await page.setViewportSize({ width: 1023, height: 900 });
	await page.goto('/');
	await expect(detail(page).getByText('The Agent on a Machine tells Infra')).toBeVisible();
	const above = await list(page).boundingBox();
	const below = await detail(page).boundingBox();
	expect(below?.y).toBeGreaterThanOrEqual((above?.y ?? 0) + (above?.height ?? Infinity));
});

test('nothing is fixed in a window lower than 480px', async ({ page }) => {
	const topAfterScroll = async () => {
		await page.evaluate(() => scrollTo(0, 100));
		expect(await page.evaluate(() => scrollY)).toBe(100);
		return (await sidebar(page).boundingBox())?.y;
	};
	await page.setViewportSize({ width: 320, height: 479 });
	await page.goto('/');
	// A long page, so that there is something to scroll.
	await detail(page).evaluate((element) => (element.style.minHeight = '2000px'));
	expect(await topAfterScroll()).toBe(-100);
	const positions = await page.evaluate(() =>
		[...document.querySelectorAll('body *')].map((element) => getComputedStyle(element).position)
	);
	expect(positions).not.toContain('fixed');
	expect(positions).not.toContain('sticky');

	await page.setViewportSize({ width: 320, height: 480 });
	expect(await topAfterScroll()).toBe(0);
});

test('high contrast mode still shows what is selected', async ({ page }) => {
	await page.emulateMedia({ forcedColors: 'active' });
	await page.goto('/settings/personal');
	const background = (locator: Locator) =>
		locator.evaluate((element) => getComputedStyle(element).backgroundColor);
	const light = page.getByRole('button', { name: 'Light' });
	const dark = page.getByRole('button', { name: 'Dark' });
	const settings = sidebar(page).getByRole('link', { name: 'Settings', exact: true });
	const home = sidebar(page).getByRole('link', { name: 'Home' });
	expect(await background(settings)).not.toBe(await background(home));
	expect(await background(light)).not.toBe(await background(dark));
	const colour = (locator: Locator) =>
		locator.evaluate((element) => getComputedStyle(element).color);
	const row = list(page).getByRole('link', { name: 'Personal' });
	expect(await colour(row.getByText('Theme'))).toBe(await colour(row));
});

// 1280px at 400% zoom is a window of 320px.
test('at 320px and at 400% zoom no page scrolls horizontally', async ({ page, server }) => {
	server.answer = answers.networkError;
	for (const height of [640, 256]) {
		await page.setViewportSize({ width: 320, height });
		for (const path of allPaths) {
			await page.goto(path);
			await expect(page.getByRole('alert')).toBeVisible();
			// The entries of the History can be wider than their skeleton.
			await expect(page.locator('[aria-busy=true]')).toHaveCount(0);
			const [content, visible] = await page.evaluate(() => {
				const root = document.documentElement;
				return [root.scrollWidth, root.clientWidth];
			});
			expect(content, path).toBeLessThanOrEqual(visible ?? 0);
		}
	}
});

test('an unknown address says so in the shell and links to Home', async ({ page }) => {
	await page.goto('/nothing-here');
	await expect(page).toHaveTitle('Page not found - Infra');
	await expect(
		page.getByRole('heading', { level: 1, name: 'This page does not exist.' })
	).toBeVisible();
	await expect(sidebar(page)).toBeVisible();
	await detail(page).getByRole('link', { name: 'Go to Home' }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'Home' })).toBeVisible();
});

// Browser tests: WCAG rules, focus and tab order on each page, in both themes.
import { AxeBuilder } from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import {
	type Server,
	administrator,
	answers,
	countLimeButtons,
	expect,
	historyEntry,
	test,
	tooManyAttempts
} from './built-interface';
import { daysFromNow, joinProof, useServerClock } from './join-proofs';

const paths = [
	'/',
	'/history',
	'/settings',
	'/settings/joining',
	'/settings/personal',
	'/nothing-here'
];
const windows = [
	{ name: 'wide', width: 1440, height: 900 },
	{ name: 'rail', width: 1279, height: 900 },
	{ name: 'one column', width: 1023, height: 900 },
	{ name: '320px', width: 320, height: 640 }
];

/** Each state of the page without a session: how it comes, and what the Tab key reaches. */
const signInStates = [
	{
		name: 'the form',
		prepare: () => {},
		show: async (page: Page) => expect(page.getByLabel('Password')).toBeVisible(),
		order: ['Name', 'Password', 'Sign in']
	},
	{
		name: 'a refusal',
		prepare: () => {},
		show: async (page: Page) => {
			await page.getByLabel('Password').fill('not-the-password');
			await page.keyboard.press('Enter');
			await expect(page.getByLabel('Password')).toHaveAttribute('aria-invalid', 'true');
		}
	},
	{
		name: 'too many attempts',
		prepare: (server: Server) => (server.signInAnswer = tooManyAttempts(900)),
		show: async (page: Page) => {
			await page.getByLabel('Password').fill('not-the-password');
			await page.keyboard.press('Enter');
			await expect(page.getByRole('alert')).toBeVisible();
		}
	},
	{
		name: 'no password',
		prepare: (server: Server) => (server.localAccount = 'no_password'),
		show: async (page: Page) => expect(pageName(page, 'Nobody can sign in yet')).toBeVisible(),
		order: ['Check again']
	},
	{
		name: 'still no password',
		prepare: (server: Server) => (server.localAccount = 'no_password'),
		show: async (page: Page) => {
			// With a key, because a button below the mouse has another colour.
			await page.getByRole('button', { name: 'Check again' }).focus();
			await page.keyboard.press('Enter');
			await expect(page.getByRole('status')).toHaveText('There is still no password.');
		}
	},
	{
		name: 'no answer',
		prepare: (server: Server) => (server.methodsAnswer = answers.networkError),
		show: async (page: Page) => expect(page.getByRole('alert')).toBeVisible(),
		order: ['Try again']
	},
	{
		name: 'another address',
		prepare: (server: Server) => (server.signInAnswer = answers.wrongOrigin),
		show: async (page: Page) => {
			await page.getByLabel('Password').fill('not-the-password');
			await page.keyboard.press('Enter');
			await expect(page.getByRole('alert')).toBeVisible();
		}
	},
	{
		name: 'the session ended',
		prepare: (server: Server) => (server.session = { ...administrator }),
		show: async (page: Page, server: Server) => {
			await expect(userMenu(page)).toBeVisible();
			server.session = undefined;
			await page.getByRole('link', { name: 'Home' }).click();
			await expect(page.getByText('Your session ended.')).toBeVisible();
		}
	}
];

const useTheme = (page: Page, theme: string) =>
	page.addInitScript((value) => localStorage.setItem('infra-theme', value), theme);
const userMenu = (page: Page) => page.getByRole('navigation').getByRole('button');
const pageName = (page: Page, name: string) => page.getByRole('heading', { level: 1, name });

for (const theme of ['light', 'dark']) {
	for (const { name, ...size } of windows) {
		test(`WCAG 2.2 AA: each page, ${theme}, ${name}`, async ({ page, server }) => {
			await page.setViewportSize(size);
			await useTheme(page, theme);
			for (const path of paths) {
				for (const answer of [answers.ready, answers.networkError]) {
					server.answer = answer;
					await page.goto(path);
					await expect(page.locator('main')).toBeAttached();
					await expect(page.getByRole('alert')).toHaveCount(answer === answers.ready ? 0 : 1);
					await expect(page.locator('html')).toHaveClass(theme === 'dark' ? 'dark' : '');
					await expect(page.locator('[aria-busy=true]')).toHaveCount(0);
					await expectNoFailure(page, path);
				}
			}
		});

		test(`the focus is always visible in reading order, ${theme}, ${name}`, async ({
			page,
			server
		}) => {
			await page.setViewportSize(size);
			await useTheme(page, theme);
			server.answer = answers.networkError;
			const isOneColumn = size.width < 1024;
			const start = ['Home', 'History', 'Settings', 'Local account Administrator', 'Try again'];
			const bothLinks = ['Skip to the list', 'Skip to the detail'];
			const themes = ['Light', 'Dark'];
			// The row has a second line, which is a part of its name.
			const rows = [expect.stringMatching(/^Joining /), 'Personal Theme'];
			const orders = {
				'/': [...bothLinks, ...start],
				// A narrow window shows the entries and then the detail, so both links have a target.
				'/history': [...bothLinks, ...start, 'Older entries'],
				'/settings': isOneColumn
					? ['Skip to the list', ...start, ...rows]
					: [...bothLinks, ...start, ...rows, ...themes],
				'/settings/joining': isOneColumn
					? ['Skip to the detail', ...start, 'Back to Settings', 'Create a proof to join']
					: [...bothLinks, ...start, ...rows, 'Create a proof to join'],
				'/settings/personal': isOneColumn
					? ['Skip to the detail', ...start, 'Back to Settings', ...themes]
					: [...bothLinks, ...start, ...rows, ...themes],
				'/nothing-here': ['Skip to the detail', ...start, 'Go to Home']
			};
			for (const [path, order] of Object.entries(orders)) {
				await page.goto(path);
				await expect(page.getByRole('alert')).toBeVisible();
				// The entries of the History have the last stop, and they come after the band.
				await expect(page.locator('[aria-busy=true]')).toHaveCount(0);
				expect(await tabThrough(page), path).toEqual(order);
			}
		});
	}

	for (const { name, ...size } of windows) {
		for (const { name: state, prepare, show, order } of signInStates) {
			test(`the page without a session: ${state}, ${theme}, ${name}`, async ({ page, server }) => {
				await page.setViewportSize(size);
				await useTheme(page, theme);
				server.session = undefined;
				prepare(server);
				await page.goto('/settings');
				await show(page, server);
				await expectNoFailure(page, state);
				// One lime action: each of these pages has one thing to do.
				await expect.poll(() => countLimeButtons(page), state).toBe(1);
				expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(size.width);
				if (order) expect(await tabThrough(page)).toEqual(order);
			});
		}
	}

	for (const { name, ...size } of windows) {
		test(`WCAG 2.2 AA: the user menu and a failed sign-out, ${theme}, ${name}`, async ({
			page,
			server
		}) => {
			await page.setViewportSize(size);
			await useTheme(page, theme);
			server.signOutAnswer = answers.networkError;
			await page.goto('/');
			await userMenu(page).focus();
			await page.keyboard.press('Enter');
			const signOut = page.getByRole('menuitem', { name: 'Sign out' });
			await expect(signOut).toBeFocused();
			await expectNoFailure(page, 'the menu');
			await page.keyboard.press('Enter');
			await expect(page.getByRole('alert')).toBeVisible();
			await expect(userMenu(page)).toBeFocused();
			await expectNoFailure(page, 'a failed sign-out');
		});
	}

	for (const { name, ...size } of windows) {
		test(`WCAG 2.2 AA: the states of the History, ${theme}, ${name}`, async ({ page, server }) => {
			await page.setViewportSize(size);
			await useTheme(page, theme);
			const list = page.locator('section#list');
			const refused = historyEntry(
				'2026-03-10T09:12:00.000000Z',
				'sign_in',
				'not_signed_in',
				'sign_in_refused',
				true
			);
			server.history = [refused];
			await page.goto('/history');
			await expect(list.getByRole('listitem')).toHaveCount(1);
			await expectNoFailure(page, 'a refusal');
			server.history = [];
			await page.goto('/history');
			await expect(list.getByText('There are no entries yet.')).toBeVisible();
			await expectNoFailure(page, 'no entry');
			await page.goto('/history?cursor=unknown');
			await expect(page.getByRole('alert')).toBeVisible();
			await expectNoFailure(page, 'an address that Infra refuses');
			server.historyAnswer = answers.databaseDown;
			await page.goto('/history');
			await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible();
			await expectNoFailure(page, 'no useful answer');
		});
	}

	for (const { name, ...size } of windows) {
		test(`WCAG 2.2 AA: the states of Joining, ${theme}, ${name}`, async ({
			page,
			context,
			server
		}) => {
			await page.setViewportSize(size);
			await useTheme(page, theme);
			await useServerClock(page);
			await context.grantPermissions(['clipboard-write']);
			const panel = page.locator('main');
			const field = panel.locator('input[type="datetime-local"]');
			const expectState = async (state: string, limeButtons: number) => {
				await expectNoFailure(page, state);
				expect(await countLimeButtons(page), state).toBe(limeButtons);
				const width = await page.evaluate(() => document.documentElement.scrollWidth);
				expect(width, state).toBe(size.width);
			};
			// With a key, because a button below the mouse has another colour.
			const press = async (name: string | RegExp) => {
				await panel.getByRole('button', { name }).first().focus();
				await page.keyboard.press('Enter');
			};
			server.joining.all = [
				joinProof(daysFromNow(2), daysFromNow(-5), 3),
				joinProof(daysFromNow(-3), daysFromNow(-10))
			];
			await page.goto('/settings/joining');
			await expect(panel.getByRole('listitem')).toHaveCount(2);
			await expectState('the list', 1);
			await press(/^Withdraw/);
			await expect(panel.getByText(/^No new Machine can join with this proof\./)).toBeFocused();
			await expectState('a confirmation', 0);
			// Nothing comes after Confirm, because the lime button is not there now.
			expect(await tabThrough(page)).toEqual(['Cancel', 'Confirm']);
			await press('Cancel');

			await press('Create a proof to join');
			await expect(field).toBeVisible();
			await expectState('the form', 1);
			await field.fill('');
			await press('Create');
			await expect(field).toHaveAttribute('aria-invalid', 'true');
			await expectState('a wrong end date', 1);
			await field.fill('2026-03-20T10:00');
			server.joining.createAnswer = answers.databaseDown;
			await press('Create');
			await expect(panel.getByRole('alert')).toBeVisible();
			await expect(page.locator('[aria-busy=true]')).toHaveCount(0);
			await expectState('a lost answer to Create', 1);
			server.joining.createAnswer = undefined;
			await press('Create');
			await expect(panel.locator('pre, code').first()).toBeVisible();
			await expectState('the new proof', 1);
			await press('Copy');
			await expect(panel.getByRole('button', { name: 'Copied' })).toBeVisible();
			await expectState('a copied proof', 1);
			await page.evaluate(() => {
				const refuse = () => Promise.reject(new DOMException('refused', 'NotAllowedError'));
				Object.defineProperty(Clipboard.prototype, 'writeText', { value: refuse });
			});
			await press('Copied');
			await expect(panel.getByText('Select the proof and copy it.')).toBeVisible();
			await expectState('a failed Copy', 1);
			await press('Done');

			server.session = { ...administrator, is_recent: false };
			await press('Create a proof to join');
			await expect(panel.getByLabel('Password')).toBeVisible();
			await expectState('an old sign-in', 1);
			server.session = { ...administrator };
			server.joining.withdrawAnswer = answers.databaseDown;
			await page.goto('/settings/joining');
			await press(/^Withdraw/);
			await press('Confirm');
			await expect(panel.getByRole('alert')).toBeVisible();
			await expectState('a withdrawal that failed', 0);
			server.joining.listAnswer = answers.databaseDown;
			await page.goto('/settings/joining');
			await expect(panel.getByRole('button', { name: 'Try again' })).toBeVisible();
			await expectState('no useful answer', 1);
		});
	}

	test(`WCAG 2.2 AA: an open tooltip, ${theme}`, async ({ page }) => {
		await page.setViewportSize({ width: 1279, height: 900 });
		await useTheme(page, theme);
		await page.goto('/');
		await page.getByRole('link', { name: 'Settings' }).hover();
		await expect(page.locator('[data-slot=tooltip-content]')).toBeVisible();
		await expectNoFailure(page, 'tooltip');
	});

	test(`the ring is visible on each target that a program focuses, ${theme}`, async ({ page }) => {
		await useTheme(page, theme);
		await page.goto('/settings/personal');
		await expect(pageName(page, 'Settings')).toBeVisible();
		await page.keyboard.press('Tab');
		for (const id of ['list', 'detail', 'page-title', 'detail-title']) {
			await page.locator(`#${id}`).focus();
			expect((await describeFocus(page))?.contrast, id).toBeGreaterThanOrEqual(3);
		}
	});
}

test('the skip links go to the list and to the detail', async ({ page }) => {
	await page.goto('/settings');
	await expect(pageName(page, 'Settings')).toBeVisible();
	await page.keyboard.press('Tab');
	await page.keyboard.press('Enter');
	await expect(page.getByRole('region', { name: 'Settings' })).toBeFocused();
	await page.keyboard.press('Tab');
	await expect(page.getByRole('link', { name: 'Joining' })).toBeFocused();

	await page.getByRole('link', { name: 'Skip to the detail' }).focus();
	await page.keyboard.press('Enter');
	await expect(page.getByRole('main')).toBeFocused();
	await page.keyboard.press('Tab');
	await expect(page.getByRole('button', { name: 'Light' })).toBeFocused();
});

test('after a page change the focus is on the page name', async ({ page }) => {
	await page.goto('/');
	await expect(pageName(page, 'Home')).toBeVisible();
	await expect(page.locator('body')).toBeFocused();
	await page.getByRole('link', { name: 'Settings' }).focus();
	await page.keyboard.press('Enter');
	await expect(pageName(page, 'Settings')).toBeFocused();
	expect((await describeFocus(page))?.contrast).toBeGreaterThanOrEqual(3);
	await page.goBack();
	await expect(pageName(page, 'Home')).toBeFocused();
});

test('Back to the address of a skip link moves the focus to the page name', async ({ page }) => {
	await page.goto('/settings');
	await page.getByRole('link', { name: 'Skip to the list' }).focus();
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL('/settings#list');
	await page.getByRole('link', { name: 'Home' }).focus();
	await page.keyboard.press('Enter');
	await expect(pageName(page, 'Home')).toBeFocused();
	await page.goBack();
	await expect(pageName(page, 'Settings')).toBeFocused();
	expect((await describeFocus(page))?.contrast).toBeGreaterThanOrEqual(3);
});

test('a row keeps the focus also when the browser does not focus a clicked link', async ({
	page
}) => {
	await page.goto('/settings');
	const row = page.getByRole('link', { name: 'Personal' });
	await row.dispatchEvent('click');
	await expect(page).toHaveURL('/settings/personal');
	await expect(row).toBeFocused();
});

test('a row that opens keeps the focus', async ({ page }) => {
	await page.goto('/settings');
	const row = page.getByRole('link', { name: 'Personal' });
	const before = await row.elementHandle();
	await row.focus();
	await page.keyboard.press('Enter');
	await expect(page).toHaveTitle('Personal - Settings - Infra');
	await expect(row).toBeFocused();
	expect(await before?.evaluate((element) => element === document.activeElement)).toBe(true);
});

test('below 1024px the focus goes to the title of the opened item, and back', async ({ page }) => {
	await page.setViewportSize({ width: 1023, height: 900 });
	await page.goto('/settings');
	await page.getByRole('link', { name: 'Personal' }).focus();
	await page.keyboard.press('Enter');
	await expect(page.getByRole('heading', { level: 2, name: 'Personal' })).toBeFocused();
	expect((await describeFocus(page))?.contrast).toBeGreaterThanOrEqual(3);
	await page.getByRole('link', { name: 'Back to Settings' }).focus();
	await page.keyboard.press('Enter');
	await expect(pageName(page, 'Settings')).toBeFocused();
});

async function expectNoFailure(page: Page, state: string) {
	const { violations, incomplete, passes } = await new AxeBuilder({ page })
		.withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
		.analyze();
	expect(violations, state).toEqual([]);
	expect(incomplete, `${state}: rules that axe could not decide`).toEqual([]);
	const passed = passes.map((rule) => rule.id);
	expect(passed).toEqual(expect.arrayContaining(['color-contrast', 'target-size']));
}

/** The names in Tab order. Each stop must have a visible ring and a target of 24px or more. */
async function tabThrough(page: Page): Promise<string[]> {
	const names: string[] = [];
	for (let step = 0; step < 15; step += 1) {
		await page.keyboard.press('Tab');
		const focus = await describeFocus(page);
		if (!focus) return names;
		expect(focus.contrast, `focus ring of ${focus.name}`).toBeGreaterThanOrEqual(3);
		expect(focus.size, `target size of ${focus.name}`).toBeGreaterThanOrEqual(24);
		names.push(focus.name);
	}
	throw new Error(`the Tab key does not leave the page: ${names.join(', ')}`);
}

/** The focused element, and the contrast of its ring with the colour that the ring is on. */
async function describeFocus(page: Page) {
	return page.evaluate(() => {
		const focused = document.activeElement;
		if (!(focused instanceof HTMLElement) || focused === document.body) return undefined;
		const style = getComputedStyle(focused);
		const isInside = parseFloat(style.outlineOffset) < 0;
		let behind = isInside ? focused : focused.parentElement;
		const isClear = (element: Element) =>
			getComputedStyle(element).backgroundColor === 'rgba(0, 0, 0, 0)';
		while (behind && isClear(behind)) behind = behind.parentElement;

		const canvas = new OffscreenCanvas(1, 1).getContext('2d', { willReadFrequently: true });
		if (!canvas) throw new Error('no canvas');
		const luminance = (colour: string) => {
			canvas.fillStyle = colour;
			canvas.fillRect(0, 0, 1, 1);
			const [red = 0, green = 0, blue = 0] = [...canvas.getImageData(0, 0, 1, 1).data].map(
				(value) => {
					const part = value / 255;
					return part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
				}
			);
			return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
		};
		const ring = luminance(style.outlineColor);
		const under = luminance(getComputedStyle(behind ?? document.body).backgroundColor);
		const box = focused.getBoundingClientRect();
		const isDrawn =
			style.outlineStyle !== 'none' &&
			parseFloat(style.outlineWidth) >= 2 &&
			box.width > 1 &&
			box.left >= 0 &&
			box.right <= innerWidth &&
			box.bottom > 0 &&
			box.top < innerHeight;
		const label = focused instanceof HTMLInputElement ? focused.labels?.[0] : undefined;
		const name = ((label ?? focused).textContent ?? '').replace(/\s+/g, ' ').trim();
		const contrast = (Math.max(ring, under) + 0.05) / (Math.min(ring, under) + 0.05);
		return { name, contrast: isDrawn ? contrast : 0, size: Math.min(box.width, box.height) };
	});
}

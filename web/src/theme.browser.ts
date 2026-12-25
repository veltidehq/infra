// Browser tests: the Light and the Dark theme.
import type { Page } from '@playwright/test';
import { expect, test } from './built-interface';

const LIGHT = 'rgb(255, 255, 255)';
const DARK = 'rgb(19, 26, 22)';
const notSaved = (page: Page) => page.getByText('This browser did not save your choice.');

test('Dark applies at once and stays after a reload', async ({ page }) => {
	await page.emulateMedia({ colorScheme: 'dark' }); // Light is the default also on a dark system.
	await page.goto('/settings/personal');
	await expect(page.locator('body')).toHaveCSS('background-color', LIGHT);
	await expect(page.getByRole('heading', { level: 3, name: 'Theme' })).toBeVisible();
	await expect(page.getByRole('group', { name: 'Theme' }).getByRole('button')).toHaveCount(2);
	await expect(page.getByRole('button', { name: 'Light' })).toHaveAttribute('aria-pressed', 'true');

	await page.getByRole('button', { name: 'Dark' }).click();
	await expect(page.locator('body')).toHaveCSS('background-color', DARK);
	await expect(page.getByRole('button', { name: 'Light' })).toHaveAttribute(
		'aria-pressed',
		'false'
	);
	// In Dark, the fill alone is too weak to show the active segment.
	await expect(page.getByRole('button', { name: 'Dark' })).toHaveCSS(
		'border-color',
		'rgb(94, 156, 130)'
	);
	await expect(notSaved(page)).toBeHidden();

	await page.reload();
	await expect(page.getByRole('button', { name: 'Dark' })).toHaveAttribute('aria-pressed', 'true');
	await expect(page.locator('body')).toHaveCSS('background-color', DARK);

	await page.getByRole('button', { name: 'Light' }).click();
	await page.reload();
	await expect(page.locator('body')).toHaveCSS('background-color', LIGHT);
});

test('a reload in Dark is dark before the program of the page runs', async ({ page }) => {
	await page.goto('/settings/personal');
	await page.getByRole('button', { name: 'Dark' }).click();
	await page.route('**/_app/**/*.js', () => undefined);
	await page.reload({ waitUntil: 'commit' });
	await expect(page.locator('body')).toHaveCSS('background-color', DARK);
	await expect(page.locator('html')).toHaveCSS('color-scheme', 'dark');
	await expect(page.getByRole('navigation')).toHaveCount(0);
});

test('without storage the theme changes and the page says that it is not saved', async ({
	page
}) => {
	await page.addInitScript(() => {
		Object.defineProperty(window, 'localStorage', {
			get: () => {
				throw new DOMException('refused', 'SecurityError');
			}
		});
	});
	await page.goto('/settings/personal');
	await page.getByRole('button', { name: 'Dark' }).click();
	await expect(page.locator('body')).toHaveCSS('background-color', DARK);
	await expect(notSaved(page)).toBeVisible();
});

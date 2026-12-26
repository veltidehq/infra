// Browser tests: WCAG rules, the lime button and the Tab order on each state of the page Machines, in both themes.
import type { Page } from '@playwright/test';
import { expectNoFailure, tabThrough, useTheme, windows } from './accessibility';
import {
	type Server,
	administrator,
	answers,
	countLimeButtons,
	expect,
	hold,
	test
} from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass, machine } from './machines';

const longest = 'a'.repeat(64);
const start = [
	'Skip to the list',
	'Skip to the detail',
	'Home',
	'Machines',
	'History',
	'Settings',
	'Local account Administrator'
];

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const button = (page: Page, name: string) => page.getByRole('button', { name, exact: true });
// With a key, because a button below the mouse has another colour.
async function press(page: Page, name: string) {
	await button(page, name).focus();
	await page.keyboard.press('Enter');
}

/** A Machine that joins while the page is open. The clock goes on, because axe needs its timers. */
async function join(page: Page, server: Server, name: string) {
	server.machines.all.push(machine(name));
	await letTimePass(page);
}

for (const theme of ['light', 'dark']) {
	for (const { name, ...size } of windows) {
		test.describe(`${theme}, ${name}`, () => {
			const expectState = async (page: Page, state: string, limeButtons: number) => {
				await expectNoFailure(page, state);
				expect(await countLimeButtons(page), state).toBe(limeButtons);
				const width = await page.evaluate(() => document.documentElement.scrollWidth);
				expect(width, state).toBe(size.width);
			};

			test.beforeEach(async ({ page }) => {
				await page.setViewportSize(size);
				await useTheme(page, theme);
				await page.clock.install({ time: new Date(NOW) });
			});

			test('WCAG 2.2 AA: from no Machine to the first one', async ({ page, server }) => {
				await page.goto('/machines');
				await expect(page.getByText('No Machines yet.')).toBeVisible();
				await expectState(page, 'the two steps', 1);
				await press(page, 'Create a proof to join');
				await expect(page.locator('input[type="datetime-local"]')).toBeVisible();
				await expectState(page, 'the form', 1);
				await press(page, 'Create');
				await expect(button(page, 'Done')).toBeVisible();
				await expectState(page, 'the command', 1);
				await join(page, server, longest);
				await expect(rows(page)).toHaveCount(1);
				await expectState(page, 'the first Machine beside the command', 1);
				await press(page, 'Done');
				await expect(button(page, 'Add a Machine')).toBeFocused();
				await expectState(page, 'the first Machine', 0);
			});

			test('WCAG 2.2 AA: a list with Machines', async ({ page, server }) => {
				server.machines.all = [machine('web-01'), machine(longest)];
				await page.goto('/machines');
				await expect(rows(page)).toHaveCount(2);
				expect(await tabThrough(page)).toEqual([...start, 'Add a Machine']);
				await join(page, server, 'web-02');
				await expect(button(page, 'Update the list')).toBeVisible();
				await expectState(page, 'the line for a new Machine', 0);
				await page.reload();
				await expect(rows(page)).toHaveCount(3);
				await join(page, server, 'web-03');
				await expect(button(page, 'Update the list')).toBeVisible();
				expect(await tabThrough(page)).toEqual([...start, 'Update the list', 'Add a Machine']);

				await press(page, 'Add a Machine');
				await expect(button(page, 'Close')).toBeVisible();
				await expectState(page, 'the steps beside the list', 1);
				// The title has the focus. Close can be before or after the steps.
				const stops = await tabThrough(page);
				expect(stops.sort()).toEqual(['Close', 'Create a proof to join']);
				server.session = { ...administrator, is_recent: false };
				await press(page, 'Create a proof to join');
				await expect(page.getByLabel('Password')).toBeVisible();
				await expectState(page, 'an old sign-in', 1);
			});

			test('WCAG 2.2 AA: no right, no answer yet and a failure', async ({ page, server }) => {
				server.session = { ...administrator, roles: [] };
				server.machines.answer = server.machines.list;
				await page.goto('/machines');
				await expect(page.getByText('Ask an Administrator to add one.')).toBeVisible();
				await expectState(page, 'no Machine and no right', 0);
				server.machines.all = [machine('web-01')];
				await page.goto('/machines');
				await expect(rows(page)).toHaveCount(1);
				await expectState(page, 'a Machine and no right', 0);

				server.session = { ...administrator };
				const held = hold(answers.databaseDown);
				server.machines.answer = held.answer;
				await page.goto('/machines');
				await expect(list(page).locator('[aria-hidden=true] div:empty').first()).toBeVisible();
				await expectState(page, 'the skeleton', 0);
				held.release();
				await expect(button(page, 'Try again')).toBeVisible();
				await expectState(page, 'no useful answer', 0);
			});
		});
	}
}

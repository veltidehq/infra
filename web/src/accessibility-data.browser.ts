// Browser tests: WCAG rules and the Tab order for the words about the Vulnerability Data, in both themes.
import type { Page } from '@playwright/test';
import { expectNoFailure, tabThrough, useTheme, windows } from './accessibility';
import { answers, countLimeButtons, expect, test } from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass, machine } from './machines';
import { DAY, SOURCE, activeSince } from './vulnerability-data';

const PANEL = '/settings/vulnerability-data';

for (const theme of ['light', 'dark']) {
	for (const { name, ...size } of windows) {
		test.describe(`${theme}, ${name}`, () => {
			const expectState = async (page: Page, state: string) => {
				await expectNoFailure(page, state);
				const width = await page.evaluate(() => document.documentElement.scrollWidth);
				expect(width, state).toBe(size.width);
			};

			test.beforeEach(async ({ page }) => {
				await page.setViewportSize(size);
				await useTheme(page, theme);
				await page.clock.install({ time: new Date(NOW) });
			});

			test('WCAG 2.2 AA: the panel Vulnerability Data', async ({ page, server }) => {
				server.data.answer = answers.databaseDown;
				await page.goto(PANEL);
				await expect(page.getByRole('alert')).toBeVisible();
				await expectState(page, 'a failure');
				server.data.answer = undefined;
				server.data.forget();
				await page.reload();
				await expect(page.getByText('The first check runs now.')).toBeVisible();
				await expectState(page, 'the first check');
				server.data.state = {
					// A long address without a place to break.
					source: SOURCE.replace('databases', 'd'.repeat(120)),
					active: activeSince(9 * DAY, { has_files: false }),
					last_check: { ended_at: '2026-03-10T09:02:00.123456Z', result: 'from_the_future' }
				};
				await page.reload();
				await expect(page.getByText(/^The data is 9 days old\./)).toBeVisible();
				await expectState(page, 'old data without files');
				expect(await countLimeButtons(page)).toBe(0);
			});

			test('WCAG 2.2 AA: Machines without data, and when it arrives', async ({ page, server }) => {
				server.data.forget();
				server.machines.all = [machine('web-01')];
				await page.goto('/machines');
				await expect(page.getByText(/^No Vulnerability Data yet\./)).toBeVisible();
				await expectState(page, 'no data');
				expect(await tabThrough(page)).toContain('Open its settings');
				server.data.state.active = activeSince(DAY);
				await letTimePass(page);
				await expect(
					page.locator('section#list p:not([role=status])', { hasText: 'Infra has' })
				).toBeVisible();
				await expectState(page, 'data that arrived');
			});
		});
	}
}

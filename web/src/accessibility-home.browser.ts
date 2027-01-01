// Browser tests: WCAG rules and the Tab order on Home, in both themes and at each width.
import { expectNoFailure, tabThrough, useTheme, windows } from './accessibility';
import { known, many, risk } from './all-findings';
import { administrator, answers, countLime, expect, test } from './built-interface';
import { assessment } from './findings';
import { askedAbout, inConflict, machine, reportedAgo } from './machines';
import { plantHome } from './pretend-home';
import { DAY, activeSince } from './vulnerability-data';

for (const theme of ['light', 'dark']) {
	for (const { name, ...size } of windows) {
		test(`WCAG 2.2 AA: Home: ${theme}, ${name}`, async ({ page, server }) => {
			const isWide = size.width >= 1024;
			const list = page.locator('section#list');
			const main = page.locator('main');
			const expectState = async (state: string, lime: number) => {
				await expect(page.locator('[aria-busy=true]')).toHaveCount(0);
				// A row that closes fades its colour, and on a busy computer axe sees a colour between both.
				await page.evaluate(() => document.getAnimations().forEach((fade) => fade.finish()));
				await expectNoFailure(page, state);
				const own = page.locator('section#list, main').locator('a:visible, button:visible');
				expect(await countLime(own), state).toBe(lime);
				const width = await page.evaluate(() => document.documentElement.scrollWidth);
				expect(width, state).toBe(size.width);
			};
			await page.setViewportSize(size);
			await useTheme(page, theme);

			server.data.forget();
			await page.goto('/');
			await expect(main.getByRole('heading', { name: 'Two steps to start' })).toBeVisible();
			await expectState('a new install', 1);

			server.data.state.active = activeSince(9 * DAY);
			const old = reportedAgo(machine('web-09'), 1);
			const machines = [
				old,
				reportedAgo(machine('a'.repeat(64)), 5),
				inConflict(reportedAgo(machine('web-02'), 1)),
				askedAbout(reportedAgo(machine('web-10'), 1), old),
				{
					...reportedAgo(machine('fed-01'), 1),
					assessment: assessment({ state: 'no_data', finding_count: null })
				}
			];
			const on = ['web-09', 'web-02'];
			plantHome(server, machines, [
				known('CVE-2024-1', { is_exploited: true, severity: 'high', on }),
				...many(12, { severity: 'critical', source: 'linux', on }, 100),
				known('CVE-2024-2', { severity: 'critical', on, accepted: { 'web-09': risk() } })
			]);
			await page.goto('/');
			await expect(list.getByRole('link', { name: /CVE-2024-1/ })).toBeVisible();
			if (isWide) await expect(main.getByText('Severity for each vendor')).toBeVisible();
			await expectState('both lists', 1);
			await list.getByRole('button', { name: /^linux/ }).click();
			await expect(list.getByRole('link', { name: /CVE-2024-00100/ })).toBeVisible();
			await expectState('an open row', 1);
			await list.getByRole('link', { name: /^web-02/ }).click();
			await expect(main.getByText('Two Agents use this identity. Infra')).toBeVisible();
			// In one column, the detail is in place of the list with its action.
			await expectState('a Machine', isWide ? 1 : 0);

			plantHome(server, [old], []);
			await page.goto('/');
			await expect(main.getByRole('heading', { name: 'Nothing needs you today' })).toBeVisible();
			await expectState('the all-clear', 0);
			await page.locator('#page-title').focus();
			expect(await tabThrough(page)).toEqual([
				'1 Machine',
				'0 Findings',
				'Actively exploited 0 Findings',
				...['Critical', 'High', 'Medium', 'Low', 'Negligible', 'Unknown'].map(
					(word) => `${word} 0 Findings`
				),
				'Reporting 1 Machine',
				'Not reporting 0 Machines',
				'Not assessed 0 Machines',
				'1 of 1 Machine reports',
				'Data settings'
			]);

			server.allFindings.summaryAnswer = server.machines.answer = answers.databaseDown;
			await page.goto('/');
			await expect(list.getByRole('alert')).toHaveCount(2);
			await expectState('no useful answer', 0);
			server.allFindings.summaryAnswer = server.machines.answer = undefined;
			server.session = { ...administrator, roles: ['viewer' as 'administrator'] };
			server.machines.all = [];
			await page.goto('/');
			await expect(main.getByText('Ask an Administrator.')).toBeVisible();
			await expectState('a person without the right', 0);
		});
	}
}

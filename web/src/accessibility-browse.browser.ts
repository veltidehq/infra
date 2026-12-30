// Browser tests: WCAG rules and the Tab order on the page Findings, in both themes and at each width.
import { describeFocus, expectNoFailure, tabThrough, useTheme, windows } from './accessibility';
import { assessed, known, many } from './all-findings';
import { answers, countLimeButtons, expect, test } from './built-interface';
import { DAY, activeSince } from './vulnerability-data';

for (const theme of ['light', 'dark']) {
	for (const { name, ...size } of windows) {
		test(`WCAG 2.2 AA: the page Findings: ${theme}, ${name}`, async ({ page, server }) => {
			const expectState = async (state: string) => {
				await expectNoFailure(page, state);
				expect(await countLimeButtons(page), state).toBe(0);
				const width = await page.evaluate(() => document.documentElement.scrollWidth);
				expect(width, state).toBe(size.width);
			};
			await page.setViewportSize(size);
			await useTheme(page, theme);
			const { allFindings } = server;
			allFindings.machines = [
				assessed('a'.repeat(64)),
				assessed('web-01'),
				assessed('db-01', 'amzn', '2023')
			];
			allFindings.notAssessed = 2;
			allFindings.waiting = 1;
			const packages = Array.from({ length: 4 }, (_, place) => `package-with-a-long-name-${place}`);
			allFindings.findings = [
				known('CVE-2024-1', { is_exploited: true, severity: 'critical', on: ['web-01', 'db-01'] }),
				known('CVE-2024-1', { is_exploited: true, fix: 'refused', on: ['a'.repeat(64)] }),
				known('CVE-2024-2', { severity: 'critical' }),
				...many(30, { source: 'linux' }, 100),
				...(['medium', 'low', 'negligible', 'unknown'] as const).map((severity, place) =>
					known(`CVE-2025-${place}`, { severity })
				),
				...packages.flatMap((source, place) =>
					many(10, { source, severity: 'low' }, 200 + place * 10)
				)
			];
			server.data.state.active = activeSince(9 * DAY);
			const list = page.locator('section#list');

			await page.goto('/findings');
			const row = list.getByRole('button', { name: /^linux · 30 vulnerabilities/ });
			await expect(row).toBeVisible();
			await expect(list.getByText('The data is 9 days old.')).toBeVisible();
			await expectState('all groups');
			// The links after the rows, which are too many for `tabThrough`.
			await list.getByRole('listitem').getByRole('link').last().focus();
			for (const link of [/more Low$/, 'Next page']) {
				await page.keyboard.press('Tab');
				await expect(list.getByRole('link', { name: link })).toBeFocused();
				const focus = await describeFocus(page);
				expect(focus?.contrast, `focus ring of ${link}`).toBeGreaterThanOrEqual(3);
				expect(focus?.size, `target size of ${link}`).toBeGreaterThanOrEqual(24);
			}
			await list.getByRole('button', { name: 'By CVE' }).focus();
			await page.keyboard.press('Shift+Tab');
			const names = await tabThroughFirst(page);
			expect(names).toEqual([
				'By CVE',
				'By Machine',
				'State',
				'Severity',
				'Actively exploited',
				'System',
				'Find a CVE or package',
				expect.stringMatching(/^openssl CVE-2024-1 /),
				expect.stringMatching(/^openssl CVE-2024-2 /),
				expect.stringMatching(/^linux · 30 vulnerabilities/)
			]);
			await row.click();
			await expect(list.getByRole('button', { name: 'Show more' })).toBeVisible();
			await expectState('an open row');
			allFindings.openedAnswer = answers.databaseDown;
			await list.getByRole('button', { name: 'Show more' }).click();
			await expect(list.getByRole('alert')).toBeVisible();
			await expectState('an open row that failed');

			await page.goto('/findings?by=machine&page=1');
			await expect(list.getByRole('listitem')).toHaveCount(3);
			await expectState('by Machine');
			await page.goto('/findings?severity=high&group=high&system=amzn-2023');
			await expect(list.getByRole('button', { name: 'Clear the filters' })).toBeVisible();
			await expectState('nothing fits');

			await page.goto('/findings/CVE-2024-1');
			await expect(page.locator('main').getByText('Severity for each vendor')).toBeVisible();
			await expectState('a detail');
			allFindings.answer = allFindings.detailAnswer = answers.databaseDown;
			await page.goto('/findings/CVE-2024-1');
			await expect(page.locator('main').getByRole('alert')).toBeVisible();
			await expectState('no useful answer about a CVE');
			await page.goto('/findings');
			await expect(list.getByRole('alert')).toBeVisible();
			await expectState('no useful answer');
		});
	}
}

/** The first stops from here. A page of the list has more than `tabThrough` permits. */
async function tabThroughFirst(page: Parameters<typeof tabThrough>[0]): Promise<string[]> {
	// Without the later rows, the Tab key leaves the page after these stops.
	await page.locator('section#list section').evaluateAll((all) => {
		for (const one of all.slice(3)) one.setAttribute('inert', '');
	});
	await page
		.getByRole('navigation', { name: 'Pages' })
		.evaluateAll((all) => all.forEach((one) => one.setAttribute('inert', '')));
	return tabThrough(page);
}

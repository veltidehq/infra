// Browser tests: WCAG rules and the Tab order for the ended Findings, in both themes and at each width.
import { expectNoFailure, tabThrough, useTheme, windows } from './accessibility';
import { type Known, assessed, change, known } from './all-findings';
import { countLimeButtons, expect, test } from './built-interface';
import { assessment, closed, confirmed, finding, fixed } from './findings';
import { machine, report } from './machines';

const LONG_NAME = 'a'.repeat(64);

for (const theme of ['light', 'dark']) {
	for (const { name, ...size } of windows) {
		test(`WCAG 2.2 AA: ended Findings: ${theme}, ${name}`, async ({ page, server }) => {
			const detail = page.locator('main');
			const expectState = async (state: string) => {
				await expectNoFailure(page, state);
				expect(await countLimeButtons(page), state).toBe(0);
				const width = await page.evaluate(() => document.documentElement.scrollWidth);
				expect(width, state).toBe(size.width);
			};
			await page.setViewportSize(size);
			await useTheme(page, theme);
			const { allFindings, machines } = server;
			const removed = { ...assessed('b'.repeat(64)), is_removed: true };
			allFindings.machines = [assessed('web-01'), assessed(LONG_NAME), assessed('web-02'), removed];
			allFindings.machines.push(assessed('web-03'));
			const ended = (state: Known['state'], on: string, more: Partial<Known> = {}) =>
				known('CVE-1', { state, fix: 'installed', on: [on], ...more });
			allFindings.findings = [
				known('CVE-1', { on: ['web-01'], came_back: true }),
				ended('fixed', LONG_NAME, { stopped_by: 'not_reporting' }),
				ended('confirmed', 'web-02'),
				ended('closed', removed.name),
				ended('closed', 'web-03', { closed_by: 'new_data' })
			];

			for (const [state, count] of [
				['fixed', 1],
				['confirmed', 1],
				['closed', 2]
			] as const) {
				await page.goto(`/findings?state=${state}&by=machine`);
				await expect(page.locator('section#list').getByRole('listitem')).toHaveCount(count);
				await expectState(`the Machines with the state ${state}`);
			}
			await page.goto('/findings/CVE-1');
			await expect(
				detail.getByText('Open on 1, Fixed on 1, Confirmed on 1, Closed on 2')
			).toBeVisible();
			await expectState('the Overview of a CVE');
			await page.goto('/findings/CVE-1/machines');
			await expect(detail.getByRole('rowheader')).toHaveCount(5);
			await expectState('the Machines of a CVE');

			const changed = { old_state: 'open', cause: 'new_data' } as const;
			const long = { machine_name: LONG_NAME, source_package: 'c'.repeat(64) };
			allFindings.changes = [
				change('web-03', '2026-12-28T08:14:00.000000Z', { ...changed, new_state: 'closed' }),
				change('web-01', '2026-12-28T08:14:00.000000Z', {
					...changed,
					...long,
					old_fix: 'not_released',
					new_fix: 'not_in_sources',
					old_severity: 'negligible',
					new_severity: 'critical',
					old_is_exploited: false,
					new_is_exploited: true
				})
			];
			await page.goto('/findings/CVE-1/history');
			await expect(detail.getByText('Severity: Critical, before Negligible')).toBeVisible();
			await expectState('the History of a CVE');

			const one = machine('web-01');
			machines.all = [one];
			machines.reports.set(one.id, report());
			machines.assessments.set(one.id, assessment({ finding_count: 1 }));
			const old = [finding('CVE-1'), fixed('CVE-2'), confirmed('CVE-3'), closed('CVE-4')];
			machines.known.findings.set(one.id, { high: { openssl: old } });
			for (const [state, words] of [
				['fixed', 'Fixed on 24 Dec'],
				['confirmed', 'Confirmed on 24 Dec'],
				['closed', 'Closed on 24 Dec']
			] as const) {
				await page.goto(`/machines/${one.id}/findings?findings=${state}`);
				await expect(detail.getByText(words)).toBeVisible();
				await expectState(`a Machine: ${state}`);
			}
			await detail.getByRole('heading', { level: 2 }).focus();
			const stops = await tabThrough(page);
			expect(stops.slice(-5)).toEqual([
				...['Now', 'Accepted 0'],
				...['Fixed 1', 'Confirmed 1', 'Closed 1']
			]);
		});
	}
}

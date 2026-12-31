// Browser tests: WCAG rules and the Tab order for the ended Findings, in both themes and at each width.
import { expectNoFailure, tabThrough, useTheme, windows } from './accessibility';
import { type Known, assessed, known } from './all-findings';
import { countLimeButtons, expect, test } from './built-interface';
import { assessment, confirmed, finding, fixed } from './findings';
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
			const ended = (state: Known['state'], on: string, more: Partial<Known> = {}) =>
				known('CVE-1', { state, fix: 'installed', on: [on], ...more });
			allFindings.findings = [
				known('CVE-1', { on: ['web-01'], came_back: true }),
				ended('fixed', LONG_NAME, { stopped_by: 'not_reporting' }),
				ended('confirmed', 'web-02'),
				ended('closed', removed.name)
			];

			for (const state of ['fixed', 'confirmed', 'closed']) {
				await page.goto(`/findings?state=${state}&by=machine`);
				await expect(page.locator('section#list').getByRole('listitem')).toHaveCount(1);
				await expectState(`the Machines with the state ${state}`);
			}
			await page.goto('/findings/CVE-1');
			await expect(
				detail.getByText('Open on 1, Fixed on 1, Confirmed on 1, Closed on 1')
			).toBeVisible();
			await expectState('the Overview of a CVE');
			await page.goto('/findings/CVE-1/machines');
			await expect(detail.getByRole('rowheader')).toHaveCount(4);
			await expectState('the Machines of a CVE');

			const one = machine('web-01');
			machines.all = [one];
			machines.reports.set(one.id, report());
			machines.assessments.set(one.id, assessment({ finding_count: 1 }));
			const old = [finding('CVE-1'), fixed('CVE-2'), confirmed('CVE-3')];
			machines.known.findings.set(one.id, { high: { openssl: old } });
			for (const [state, words] of [
				['fixed', 'Fixed on 24 Dec'],
				['confirmed', 'Confirmed on 24 Dec']
			] as const) {
				await page.goto(`/machines/${one.id}/findings?findings=${state}`);
				await expect(detail.getByText(words)).toBeVisible();
				await expectState(`a Machine: ${state}`);
			}
			await detail.getByRole('heading', { level: 2 }).focus();
			const stops = await tabThrough(page);
			expect(stops.slice(-3)).toEqual(['Now', 'Fixed 1', 'Confirmed 1']);
		});
	}
}

// Browser tests: WCAG rules, the Tab order and the width of the form "Accept the risk" and of the accepted Findings.
import { expectNoFailure, tabThrough, useTheme, windows } from './accessibility';
import { assessed, known, returned, risk } from './all-findings';
import { answers, countLimeButtons, expect, test } from './built-interface';
import { assessment, finding } from './findings';
import { useServerClock } from './join-proofs';
import { machine, report } from './machines';

const LONG_NAME = 'a'.repeat(64);

for (const theme of ['light', 'dark']) {
	for (const { name, ...size } of windows) {
		test(`WCAG 2.2 AA: an accepted risk: ${theme}, ${name}`, async ({ page, server }) => {
			const detail = page.locator('main');
			const list = page.locator('section#list');
			const expectState = async (state: string, limeButtons = 0) => {
				await expectNoFailure(page, state);
				expect(await countLimeButtons(page), state).toBe(limeButtons);
				const width = await page.evaluate(() => document.documentElement.scrollWidth);
				expect(width, state).toBe(size.width);
			};
			await page.setViewportSize(size);
			await useTheme(page, theme);
			await useServerClock(page);
			const { allFindings } = server;
			const names = [LONG_NAME, 'db-01', 'web-01'];
			allFindings.machines = names.map((name) => assessed(name));
			const long = risk(`${'word '.repeat(60)}${'x'.repeat(200)}`, '2027-03-10');
			allFindings.findings = [
				known('CVE-1', {
					on: names,
					returned: { [LONG_NAME]: returned('record_continued'), 'db-01': returned('exploited') }
				}),
				known('CVE-2', { on: names, accepted: { [LONG_NAME]: long, 'db-01': risk() } })
			];

			await page.goto('/findings/CVE-1/accept');
			await detail.getByRole('radio', { name: 'Only on some Machines' }).check();
			await expectState('the empty form', 1);
			await detail.getByRole('heading', { level: 2 }).focus();
			const stops = await tabThrough(page);
			expect(stops.slice(0, 4)).toEqual(['Accept the risk', 'Overview', 'Machines 3', 'History']);
			expect(stops[4]).toBe('Only on some Machines');
			expect(stops.slice(5, 8).map((stop) => stop.replace(' Ubuntu 24.04', ''))).toEqual(names);
			expect(stops.slice(-2)).toEqual(['Accept the risk', 'Cancel']);
			await detail.getByRole('button', { name: 'Accept the risk' }).click({ force: true });
			await expect(detail.getByRole('checkbox').first()).toBeFocused();
			await expectState('a missing answer', 1);
			await detail.getByRole('radio', { name: /^On all/ }).check();
			await detail.getByLabel(/^Until/).fill('2026-03-31');
			await detail.getByLabel(/^Why/).fill('Freeze');
			allFindings.acceptAnswer = answers.databaseDown;
			await detail.getByRole('button', { name: 'Accept on 3 Machines' }).click();
			await expect(detail.getByRole('alert')).toBeVisible();
			// A button below the mouse has another lime.
			await page.mouse.move(0, 0);
			await expectState('a lost answer', 1);

			await page.goto('/findings/CVE-2');
			await expect(detail.getByText('On 2 of 3 Machines')).toBeVisible();
			await expectState('the Overview');
			await expect(detail.getByRole('list', { name: 'Accepted risks' })).toBeVisible();
			await detail
				.getByRole('button', { name: /^End now/ })
				.last()
				.click();
			await expect(detail.getByText(/at once\.$/)).toBeFocused();
			allFindings.endAnswer = answers.databaseDown;
			await detail.getByRole('button', { name: 'Confirm' }).click();
			await expect(detail.getByRole('alert')).toBeVisible();
			await expectState('the confirmation of End now');
			for (const tab of ['', '/machines']) {
				await page.goto(`/findings/CVE-1${tab}`);
				await expect(detail.getByText(/^Back since/)).toHaveCount(2);
				await expectState(`a CVE that is back${tab}`);
			}
			await page.goto('/findings/CVE-2/machines');
			await expect(detail.getByText('Risk accepted')).toHaveCount(2);
			await expectState('the Machines');
			await page.goto('/findings');
			await expect(list.getByRole('link', { name: 'Show them' })).toBeVisible();
			await expectState('the Main List');
			for (const by of ['', '&by=machine']) {
				await page.goto(`/findings?state=accepted${by}`);
				await expect(list.getByRole('listitem')).toHaveCount(by ? 2 : 1);
				await expectState(`the accepted ones${by}`);
			}
			// The open row has other colours.
			await page.goto('/findings/CVE-2?state=accepted');
			await expect(detail.getByText('On 2 of 3 Machines')).toBeVisible();
			await expectState('an open row');

			const one = machine('web-01');
			server.machines.all = [one];
			server.machines.reports.set(one.id, report());
			server.machines.assessments.set(one.id, assessment());
			server.machines.known.findings.set(one.id, {
				high: {
					openssl: [
						finding('CVE-2', { accepted_risk: long }),
						finding('CVE-1', { returned_risk: returned() })
					]
				}
			});
			for (const query of ['', '?findings=accepted']) {
				await page.goto(`/machines/${one.id}/findings${query}`);
				await expect(detail.getByRole('button', { name: 'Accepted 1' })).toBeVisible();
				await expectState(`the tab of a Machine${query}`);
			}
		});
	}
}

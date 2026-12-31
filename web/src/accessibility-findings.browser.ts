// Browser tests: WCAG rules and the Tab order on the tabs of a Machine, in both themes and at each width.
import { expectNoFailure, tabThrough, useTheme, windows } from './accessibility';
import { answers, countLimeButtons, expect, test } from './built-interface';
import { type OfMachine, assessment, findings, update, waitingForRestart } from './findings';
import { NOW } from './join-proofs';
import { machine, report } from './machines';

const all: OfMachine = {
	exploited: { sudo: findings(1, { is_exploited: true, severity: 'critical' }) },
	critical: { xz: findings(1, { severity: 'critical', fix: 'held' }) },
	high: { linux: findings(30), openssl: findings(2) },
	medium: {
		glibc: [
			waitingForRestart('CVE-2024-77777', {
				needs: 'no_safe_restart',
				services: ['cron', 'nginx', 'php-fpm', 'x'],
				others: ['a'.repeat(200)]
			})
		],
		curl: findings(1, { severity: 'medium' })
	},
	low: { tar: findings(1, { severity: 'low' }) },
	negligible: { bash: findings(1, { severity: 'negligible' }) },
	unknown: { vim: findings(1, { severity: 'unknown', score: null }) }
};

for (const theme of ['light', 'dark']) {
	for (const { name, ...size } of windows) {
		test(`WCAG 2.2 AA: the tabs of a Machine: ${theme}, ${name}`, async ({ page, server }) => {
			const expectState = async (state: string) => {
				await expectNoFailure(page, state);
				expect(await countLimeButtons(page), state).toBe(0);
				const width = await page.evaluate(() => document.documentElement.scrollWidth);
				expect(width, state).toBe(size.width);
			};
			await page.setViewportSize(size);
			await useTheme(page, theme);
			await page.clock.install({ time: new Date(NOW) });
			const [one, unknown] = [machine('web-01'), machine('a'.repeat(64))];
			server.machines.all = [one, unknown];
			for (const { id } of [one, unknown]) server.machines.reports.set(id, report());
			const known = assessment({ finding_count: 2317, update_count: 31, is_release_ended: true });
			server.machines.assessments.set(one.id, known);
			const nothing = { state: 'no_data', finding_count: null, update_count: null } as const;
			server.machines.assessments.set(unknown.id, assessment(nothing));
			server.machines.known.findings.set(one.id, all);

			await page.goto(`/machines/${one.id}/findings`);
			const many = page.getByRole('button', { name: /^linux · 30 Findings/ });
			await expect(many).toBeVisible();
			await expect(page.getByText('This release gets no more security updates.')).toBeVisible();
			await expectState('all groups');
			const names = ['Overview', 'Findings 2,317', 'Updates 31'];
			await page.locator('main').getByRole('button', { name: /^More/ }).focus();
			expect(await tabThrough(page)).toEqual([
				...names,
				expect.stringMatching(/linux · 30 Findings/)
			]);
			await many.focus();
			await page.keyboard.press('Enter');
			await expect(page.getByRole('button', { name: 'Show more' })).toBeVisible();
			await expectState('an open row');
			server.machines.known.pageAnswer = answers.databaseDown;
			await page.getByRole('button', { name: 'Show more' }).focus();
			await page.keyboard.press('Enter');
			await expect(page.getByRole('alert')).toBeVisible();
			await expectState('a page that failed');

			server.machines.known.updates.set(one.id, {
				updates: [
					update('linux', { finding_count: 30, findings: null }),
					update('openssl', { is_held: true, finding_count: 2, findings: findings(2) }),
					update('docker-ce', { is_assessed: false })
				],
				lists_from: '2026-02-26T09:10:00.123456Z',
				are_lists_old: true
			});
			await page.goto(`/machines/${one.id}/updates`);
			await expect(page.getByText(/^Not assessed: /)).toBeVisible();
			await expectState('the updates');

			await page.goto(`/machines/${unknown.id}/findings`);
			await expect(page.getByText(/unknown, not absent/)).toBeVisible();
			await expectState('a Machine that is not assessed');
			server.machines.known.answer = answers.databaseDown;
			await page.goto(`/machines/${one.id}/findings`);
			await expect(page.getByRole('alert')).toBeVisible();
			await expectState('no useful answer');
		});
	}
}

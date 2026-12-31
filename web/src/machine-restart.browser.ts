// Browser tests: what a Machine says about old versions in use: on its Overview, in its Findings, and for a CVE with its History.
import type { Page } from '@playwright/test';
import { assessed, change, known } from './all-findings';
import { type Server, countLimeButtons, expect, test } from './built-interface';
import { assessment, finding, findings, restartOf, waitingForRestart } from './findings';
import { type Machine, machine, report } from './machines';
import type { Restart } from '#lib/restart-words.js';
import type { Report } from './reports';

const detail = (page: Page) => page.locator('main');
const table = (page: Page) => detail(page).getByRole('table', { name: 'Old versions in use' });
const HOSTILE = '<img src=x onerror=alert(1)>';

const old = (
	name: string,
	version: string | null,
	restart: Partial<NonNullable<Report['old_versions']>[number]['restart']>
): NonNullable<Report['old_versions']>[number] => ({
	package: name,
	architecture: 'amd64',
	version,
	restart: restartOf({ services: [], ...restart })
});

async function open(page: Page, server: Server, change: Partial<Report>): Promise<Machine> {
	const one = machine('web-01');
	server.machines.all = [one];
	server.machines.reports.set(one.id, report(change));
	await page.goto(`/machines/${one.id}`);
	return one;
}

test('the Overview lists each old version with what to do', async ({ page, server }) => {
	await open(page, server, {
		old_versions: [
			old('libc6', '2.39-0ubuntu8', { needs: 'reboot', services: ['cron'], others: ['dbus'] }),
			old('libssl3t64', '3.0.13-0ubuntu3', { services: ['nginx', 'systemd'] }),
			old('zlib1g', null, { needs: 'no_safe_restart', others: [HOSTILE] })
		]
	});
	const rows = table(page).getByRole('row');
	await expect(rows).toHaveCount(4);
	await expect(rows.nth(1)).toHaveText(
		/libc6\s*2\.39-0ubuntu8\s*Reboot: cron and dbus still use the old version/
	);
	await expect(rows.nth(2)).toContainText('Restart nginx and systemd');
	await expect(rows.nth(3)).toContainText('Not known');
	await expect(rows.nth(3)).toContainText(`Infra cannot restart ${HOSTILE} safely.`);
	await expect(detail(page).getByText(/systemctl daemon-reexec/)).toBeVisible();
	expect(await countLimeButtons(page)).toBe(0);
});

test('the Overview has the name of each service, also of many', async ({ page, server }) => {
	const services = Array.from({ length: 40 }, (_, place) => `a-long-service-${place}`);
	await open(page, server, { old_versions: [old('libssl3t64', '3.0.13-0ubuntu3', { services })] });
	const row = table(page).getByRole('row').nth(1);
	await expect(row).toContainText(`${services.slice(0, -1).join(', ')} and ${services.at(-1)}`);
	// The sentence breaks, so nobody has to scroll to the side for a name.
	const isCut = await table(page).evaluate(({ parentElement: box }) =>
		Boolean(box && box.scrollWidth > box.clientWidth)
	);
	expect(isCut).toBe(false);
});

test('no old version and an unknown one are different', async ({ page, server }) => {
	const none = 'No process uses an old version of a package.';
	const one = await open(page, server, {});
	await expect(detail(page).getByText(none)).toBeVisible();
	await expect(detail(page).getByText(/daemon-reexec/)).toHaveCount(0);
	const gaps: Report['gaps'] = [{ part: 'old_versions', reason: 'other' }];
	server.machines.reports.set(one.id, report({ old_versions: null, gaps }));
	await page.reload();
	await expect(
		detail(page).getByText(/^Infra does not know which processes use an old version: the Agent/)
	).toBeVisible();
	await expect(detail(page).getByText(none)).toHaveCount(0);
});

test('a Finding that needs a restart says which one', async ({ page, server }) => {
	const one = machine('web-01');
	server.machines.all = [one];
	server.machines.reports.set(one.id, report());
	server.machines.assessments.set(one.id, assessment({ finding_count: 16 }));
	const unknown: Partial<Restart> = { needs: 'unknown', services: [] };
	server.machines.known.findings.set(one.id, {
		high: {
			openssl: [
				finding('CVE-2024-1'),
				waitingForRestart('CVE-2024-2', { needs: 'no_safe_restart', others: [HOSTILE] }),
				waitingForRestart('CVE-2024-3', unknown, { old_versions: [] })
			]
		},
		low: {
			glibc: findings(13, { severity: 'low', fix: 'installed', state: 'restart_needed' }).map(
				(one) => ({ ...waitingForRestart(one.id), severity: 'low' })
			)
		}
	});
	await page.goto(`/machines/${one.id}/findings`);
	const rows = detail(page).getByRole('list', { name: 'High 3' }).getByRole('listitem');
	await expect(rows.nth(0)).toContainText('Open since');
	await expect(rows.nth(0)).not.toContainText('Still in use');
	await expect(rows.nth(1)).toContainText('Restart needed');
	await expect(rows.nth(1)).toContainText(
		`Restart nginx. Infra cannot restart ${HOSTILE} safely. Reboot, or restart it yourself`
	);
	await expect(rows.nth(1)).toContainText('Installed: openssl 3.0.13-0ubuntu3.7');
	await expect(rows.nth(1)).toContainText('Still in use: 3.0.13-0ubuntu3');
	await expect(rows.nth(1)).not.toContainText('Open since');
	await expect(rows.nth(2)).toContainText(
		'Infra does not know which processes still use the old version'
	);
	await expect(rows.nth(2)).not.toContainText('Still in use:');
	const many = detail(page).getByRole('button', {
		name: 'glibc · 13 Findings · 13 need a restart'
	});
	await expect(many).toBeVisible();
});

test('a CVE shows the Machines that only need a restart', async ({ page, server }) => {
	const { allFindings } = server;
	allFindings.machines = ['web-01', 'web-02', 'web-03'].map((name) => assessed(name));
	const fixed = { fix: 'installed', version: '3.0.13-0ubuntu3.7' } as const;
	allFindings.findings = [
		known('CVE-1', { on: ['web-01'] }),
		known('CVE-1', { ...fixed, on: ['web-02', 'web-03'] }),
		// This one is open in another package.
		known('CVE-1', { source: 'linux', version: '6.8', fix: 'not_released', on: ['web-03'] }),
		known('CVE-2', { on: ['web-01'] })
	];
	const day = '2026-12-30T09:12:00.000000Z';
	allFindings.changes = [
		change('web-02', day, { old_state: 'open', new_state: 'restart_needed' }),
		change('web-02', day)
	];
	await page.goto('/findings');
	await page.getByLabel('State').selectOption('Restart needed');
	await expect(page).toHaveURL(/\?state=restart-needed$/);
	await expect(page.getByText('1 vulnerability on 2 Machines.', { exact: false })).toBeVisible();
	await expect(page.getByRole('link', { name: /CVE-1/ })).toContainText('Restart needed');
	await expect(page.getByRole('link', { name: /CVE-2/ })).toHaveCount(0);

	await page.goto('/findings/CVE-1');
	await expect(detail(page).getByText(/An update is available for 1\. 1 needs/)).toBeVisible();
	const machines = detail(page).getByRole('list', { name: 'Machines' }).getByRole('listitem');
	// Each open one is before it.
	await expect(machines.last()).toContainText('web-02');
	await expect(machines.last()).toContainText('Restart needed · Restart nginx');

	await page.goto('/findings/CVE-1/machines');
	const row = (name: string) => detail(page).getByRole('row', { name: new RegExp(name) });
	const words = ['Restart needed', 'Restart nginx', '3.0.13-0ubuntu3.7', 'Already installed'];
	for (const word of [...words, 'Still in use: 3.0.13-0ubuntu3'])
		await expect(row('web-02')).toContainText(word);
	await expect(row('web-02').getByRole('cell').last()).toHaveText('Installed');
	await expect(row('web-03')).toContainText('Open since 23 Dec');
	await expect(row('web-03')).toContainText('Not released yet');
	await expect(row('web-03')).not.toContainText('Restart');

	await page.goto('/findings/CVE-1/history');
	const changes = detail(page).getByRole('listitem');
	await expect(changes.first()).toContainText('Restart needed');
	await expect(changes.last()).toContainText('Open');
	await expect(detail(page).getByText(/“No longer found” says that it is fixed/)).toBeVisible();
});

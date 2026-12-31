// Browser tests: an old kernel that still runs, on the Overview of its Machine, in its Findings, and the other installed kernels.
import type { Page } from '@playwright/test';
import { type Server, countLimeButtons, expect, test } from './built-interface';
import {
	type Assessment,
	assessment,
	finding,
	oldKernel,
	restartOf,
	waitingForRestart
} from './findings';
import { machine, report } from './machines';
import type { Report } from './reports';

const REBOOT = 'Reboot: the old kernel still runs';
const NOTE = 'Infra does not count them, because they do not run.';
const detail = (page: Page) => page.locator('main');
/** The value of a fact on the Overview. */
const fact = (page: Page, name: string) =>
	detail(page).locator('dt').getByText(name, { exact: true }).locator('xpath=following::dd[1]');

function plant(server: Server, known: Partial<Assessment>, change: Partial<Report> = {}) {
	const one = machine('web-01');
	server.machines.all = [one];
	server.machines.reports.set(one.id, report(change));
	server.machines.assessments.set(one.id, assessment(known));
	return one;
}

for (const width of [1440, 320]) {
	test(`the Overview names both kernels and what to do, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		const one = plant(server, { restart: oldKernel }, { other_kernels: ['6.8.0-71-generic'] });
		await page.goto(`/machines/${one.id}`);
		const sentence = detail(page).getByText(`${REBOOT}.`, { exact: true });
		await expect(sentence).toBeVisible();
		const chip = detail(page).getByText('Restart needed', { exact: true });
		await expect(chip).toBeVisible();
		await expect(fact(page, 'Kernel in use')).toHaveText('6.8.0-88-generic');
		await expect(fact(page, 'Kernel after a reboot')).toHaveText('6.8.0-90-generic');
		const others = fact(page, 'Other installed kernels');
		await expect(others).toContainText('6.8.0-71-generic');
		await expect(others).toContainText(NOTE);
		// The sentence is above the facts.
		const top = async (one: typeof chip) => (await one.boundingBox())?.y ?? 0;
		expect(await top(sentence)).toBeLessThan(await top(fact(page, 'System')));
		// This version of Infra reboots nothing.
		await expect(page.getByRole('button', { name: /reboot/i })).toHaveCount(0);
		expect(await countLimeButtons(page)).toBe(0);
		expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
	});
}

test('without another kernel and without a restart, the Overview says nothing about them', async ({
	page,
	server
}) => {
	const one = plant(server, {}, { running_kernel: '6.8.0-90-generic' });
	await page.goto(`/machines/${one.id}`);
	await expect(fact(page, 'Kernel in use')).toHaveText('6.8.0-90-generic');
	await expect(detail(page).getByText('Other installed kernels')).toHaveCount(0);
	await expect(detail(page).getByText('Restart needed')).toHaveCount(0);
});

test('old libraries alone have their own sentence on the Overview', async ({ page, server }) => {
	const one = plant(server, { restart: restartOf({ services: ['nginx', 'php-fpm'] }) });
	await page.goto(`/machines/${one.id}`);
	await expect(detail(page).getByText('Restart nginx and php-fpm.', { exact: true })).toBeVisible();
	await expect(detail(page).getByText(REBOOT)).toHaveCount(0);
});

test('a Finding of the old kernel has the same sentence', async ({ page, server }) => {
	const one = plant(server, { restart: oldKernel, finding_count: 2 });
	const kernel = [
		{ name: 'linux-image-6.8.0-88-generic', version: '6.8.0-88.89', architecture: 'amd64' }
	];
	const old = { packages: kernel, old_versions: ['6.8.0-88.89'] };
	server.machines.known.findings.set(one.id, {
		high: { linux: [waitingForRestart('CVE-2024-1', oldKernel, old), finding('CVE-2024-2')] }
	});
	await page.goto(`/machines/${one.id}/findings`);
	const rows = detail(page).getByRole('list', { name: 'High 2' }).getByRole('listitem');
	await expect(rows.nth(0)).toContainText('Restart needed');
	await expect(rows.nth(0)).toContainText(REBOOT);
	await expect(rows.nth(1)).toContainText('Open since');
	await expect(rows.nth(1)).not.toContainText(REBOOT);
});

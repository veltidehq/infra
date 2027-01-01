// Browser tests: each number of Home opens its list, which has exactly the things that the number counts.
import type { Page } from '@playwright/test';
import { known, risk } from './all-findings';
import { type Server, expect, test } from './built-interface';
import { assessment } from './findings';
import { useServerClock } from './join-proofs';
import { type Machine, machine, reportedAgo } from './machines';
import { plantHome } from './pretend-home';

const shown = (page: Page) => page.locator('section#list, main');
const rows = (page: Page) => page.locator('section#list').getByRole('listitem');

const good = (name: string) => reportedAgo(machine(name), 1);
const noData: Machine = {
	...good('fed-01'),
	assessment: assessment({ state: 'no_data', finding_count: null, update_count: null })
};

function plant(server: Server) {
	const silent = ['s-1', 's-2'].map((name) => reportedAgo(machine(name), 5));
	plantHome(
		server,
		[good('web-01'), good('web-02'), ...silent, noData],
		[
			known('CVE-1', { severity: 'critical', is_exploited: true, on: ['web-01', 'web-02'] }),
			known('CVE-2', { severity: 'critical', accepted: { 'web-01': risk() } }),
			known('CVE-3', { severity: 'high', on: ['web-01', 'web-02'] }),
			known('CVE-3', { severity: 'medium', on: ['s-1'] }),
			known('CVE-4', { severity: 'negligible', source: 'bash' }),
			known('CVE-5', { severity: 'low', on: ['s-1'] }),
			known('CVE-6', { severity: 'unknown', score: null })
		]
	);
}

/** The name of each link, the address of the table in EXPERIENCE.md, and the number of rows there. */
const ofMachines = [
	['2 Machines', '/machines?state=to-check', 2],
	['Reporting 3 Machines', '/machines?state=reporting', 3],
	['Not reporting 2 Machines', '/machines?state=not-reporting', 2],
	['Not assessed 1 Machine', '/machines?state=not-assessed', 1],
	['3 of 5 Machines report', '/machines?state=reporting', 3]
] as const;
const ofVulnerabilities = [
	['1 vulnerability', '/findings?state=needs-attention', 1],
	['Review 1 vulnerability', '/findings?state=needs-attention', 1]
] as const;
/** These count Findings, so the rows by Machine have their sum. */
const ofFindings = [
	['8 Findings', '/findings', 8],
	['Actively exploited 2 Findings', '/findings?exploited=yes', 2],
	['Critical 2 Findings', '/findings?severity=critical', 2],
	['High 2 Findings', '/findings?severity=high', 2],
	['Medium 1 Finding', '/findings?severity=medium', 1],
	['Low 1 Finding', '/findings?severity=low', 1],
	['Negligible 1 Finding', '/findings?severity=negligible', 1],
	['Unknown 1 Finding', '/findings?severity=unknown', 1],
	['1 Accepted Finding', '/findings?state=accepted', 1]
] as const;

for (const [name, address, count] of [...ofMachines, ...ofVulnerabilities])
	test(`"${name}" opens ${address}`, async ({ page, server }) => {
		await useServerClock(page);
		plant(server);
		await page.goto('/');
		await shown(page).getByRole('link', { name, exact: true }).first().click();
		await expect(page).toHaveURL(address);
		await expect(rows(page)).toHaveCount(count);
	});

for (const [name, address, count] of ofFindings)
	test(`"${name}" opens ${address}`, async ({ page, server }) => {
		await useServerClock(page);
		plant(server);
		await page.goto('/');
		await shown(page).getByRole('link', { name, exact: true }).click();
		await expect(page).toHaveURL(address);
		await page.getByRole('button', { name: 'By Machine' }).click();
		await expect(rows(page).first()).toContainText(/\d Findings?$/);
		const texts = await rows(page).allInnerTexts();
		const sum = texts.reduce((sum, text) => sum + Number(/(\d+) Findings?$/.exec(text)?.[1]), 0);
		expect(sum).toBe(count);
	});

test('no other number is on Home without a link', async ({ page, server }) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/');
	await expect(shown(page).getByRole('link', { name: 'Review 1 vulnerability' })).toBeVisible();
	const loose = await page.locator('section#list').evaluate((list) => {
		const copy = list.cloneNode(true) as Element;
		for (const link of copy.querySelectorAll('a')) link.remove();
		return copy.textContent?.match(/\d+/g) ?? [];
	});
	expect(loose).toEqual([]);
});

test('the all-clear opens all Machines', async ({ page, server }) => {
	plantHome(server, [good('web-01'), good('web-02'), noData]);
	await page.goto('/');
	await shown(page).getByRole('link', { name: '2 of 3 Machines' }).click();
	await expect(page).toHaveURL('/machines');
	await expect(rows(page)).toHaveCount(3);
});

for (const [count, name] of [
	[1, 'Check 1 Machine'],
	[6, 'Check 6 Machines'],
	[6, 'All 6 Machines to check']
] as const)
	test(`"${name}" opens the Machines to check`, async ({ page, server }) => {
		const silent = Array.from({ length: count }, (_, place) =>
			reportedAgo(machine(`s-${place}`), 5)
		);
		plantHome(server, [good('web-01'), ...silent]);
		await page.goto('/');
		await shown(page).getByRole('link', { name, exact: true }).click();
		await expect(page).toHaveURL('/machines?state=to-check');
		await expect(rows(page)).toHaveCount(count);
	});

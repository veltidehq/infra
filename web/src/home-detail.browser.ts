// Browser tests: the detail of Home: the first row, a choice in the address, a narrow window, and what an own change does.
import type { Page } from '@playwright/test';
import { known, risk } from './all-findings';
import { type Server, expect, expectSeen, test } from './built-interface';
import { NOW, useServerClock } from './join-proofs';
import { askedAbout, letTimePass, machine, report, reportedAgo } from './machines';
import { plantHome } from './pretend-home';

const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const title = (page: Page, name: string) =>
	detail(page).getByRole('heading', { level: 2, name, exact: true });
const row = (page: Page, name: RegExp) =>
	list(page).getByRole('listitem').getByRole('link', { name });
const sentence = (page: Page) => list(page).locator('header').getByRole('paragraph');
const badge = (page: Page, name: string) =>
	page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name, exact: true });
const button = (page: Page, name: string) =>
	detail(page).getByRole('button', { name, exact: true });

function plant(server: Server) {
	const [edge, web] = [reportedAgo(machine('edge-07'), 5), reportedAgo(machine('web-01'), 1)];
	plantHome(
		server,
		[edge, web],
		[
			known('CVE-1', { severity: 'critical', on: ['web-01', 'edge-07'] }),
			known('CVE-2', { severity: 'critical' })
		]
	);
	server.machines.reports.set(edge.id, report());
	return { edge, web };
}

test('the first row is open, with its tabs and its Overview', async ({ page, server }) => {
	plant(server);
	await page.goto('/');
	await expectSeen(title(page, 'CVE-1'));
	await expect(page).toHaveURL('/');
	await expect(row(page, /CVE-1/)).toHaveAttribute('aria-current', 'true');
	await expectSeen(detail(page).getByText('A flaw in a library.'));
	await expect(
		detail(page).getByRole('heading', { level: 3, name: 'Severity for each vendor' })
	).toBeVisible();
	await expect(title(page, 'Across all Machines')).toBeVisible();
	const tabs = detail(page).getByRole('navigation');
	await expect(tabs.getByRole('link', { name: 'Overview' })).toHaveAttribute(
		'aria-current',
		'page'
	);
	await tabs.getByRole('link', { name: 'Machines, 2' }).click();
	await expect(page).toHaveURL('/findings/CVE-1/machines');
	await page.goBack();
	await button(page, 'Accept the risk').click();
	await expect(page).toHaveURL('/findings/CVE-1/accept');
});

test('a row opens beside the list, and the address names it', async ({ page, server }) => {
	const { edge } = plant(server);
	await page.goto('/');
	await row(page, /CVE-2/).click();
	await expect(page).toHaveURL('/?cve=CVE-2');
	await expect(page).toHaveTitle('CVE-2 - Home - Infra');
	await expectSeen(title(page, 'CVE-2'));
	await expect(row(page, /CVE-2/)).toBeFocused();
	await row(page, /^edge-07/).click();
	await expect(page).toHaveURL(`/?machine=${edge.id}`);
	await expectSeen(title(page, 'edge-07'));
	await expect(detail(page).locator('dl')).toContainText('6.8.0-88-generic');
	await expect(row(page, /^edge-07/)).toHaveAttribute('aria-current', 'true');
	await expect(row(page, /CVE-/).and(page.locator('[aria-current]'))).toHaveCount(0);
	await page.goBack();
	await expectSeen(title(page, 'CVE-2'));
	await page.reload();
	await expectSeen(title(page, 'CVE-2'));
});

test('in a narrow window, a row opens in place of the list, and Back returns', async ({
	page,
	server
}) => {
	plant(server);
	await page.setViewportSize({ width: 1023, height: 900 });
	await page.goto('/');
	await expect(title(page, 'Across all Machines')).toBeVisible();
	await expect(title(page, 'CVE-1')).toHaveCount(0);
	expect(server.allFindings.asked.filter((one) => one.startsWith('CVE-'))).toEqual([]);
	await row(page, /CVE-1/).click();
	await expect(title(page, 'CVE-1')).toBeFocused();
	await expect(list(page)).toBeHidden();
	await expect(title(page, 'Across all Machines')).toBeVisible();
	await detail(page).getByRole('link', { name: 'Back to Home' }).click();
	await expect(page).toHaveURL('/');
	await expect(list(page)).toBeVisible();
	await expect(page.getByRole('heading', { level: 1, name: 'Home' })).toBeFocused();
});

test('End now changes the numbers, the badge and the rows at once', async ({ page, server }) => {
	await useServerClock(page);
	plantHome(
		server,
		[reportedAgo(machine('web-01'), 1)],
		[
			known('CVE-1', { severity: 'critical', accepted: { 'web-01': risk('Later', '2026-03-31') } }),
			known('CVE-2', { severity: 'critical' })
		]
	);
	await page.goto('/?cve=CVE-1');
	await expect(sentence(page)).toContainText('1 vulnerability needs attention.');
	await expect(row(page, /CVE-/)).toHaveCount(1);
	await detail(page)
		.getByRole('button', { name: /^End now/ })
		.click();
	await button(page, 'Confirm').click();
	await expect(row(page, /CVE-/)).toHaveCount(2);
	await expect(sentence(page)).toContainText('2 vulnerabilities need attention.');
	await expectSeen(badge(page, 'Findings, 2 need attention'));
	await expect(title(page, 'CVE-1')).toBeFocused();
	await expect(list(page).getByText('The list changed.')).toHaveCount(0);
	await expect(page.getByRole('status').filter({ hasText: 'The acceptance ended.' })).toHaveCount(
		1
	);
});

test('a risk that the person accepts from Home is gone from it', async ({ page, server }) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/?cve=CVE-2');
	await expect(row(page, /CVE-/)).toHaveCount(2);
	await button(page, 'Accept the risk').click();
	await detail(page)
		.getByLabel(/^Until when/)
		.fill('2026-03-31');
	await detail(page).getByLabel(/^Why/).fill('Payment freeze');
	await button(page, 'Accept on 1 Machine').click();
	await expect(page).toHaveURL('/findings/CVE-2');
	await badge(page, 'Home').click();
	await expect(row(page, /CVE-/)).toHaveCount(1);
	await expect(sentence(page)).toContainText('1 vulnerability needs attention.');
	await expectSeen(badge(page, 'Findings, 1 needs attention'));
});

for (const width of [1440, 320]) {
	test(`Remove takes the Machine out of Home at once, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.clock.install({ time: Date.parse(NOW) });
		await page.setViewportSize({ width, height: 900 });
		const { edge } = plant(server);
		await page.goto(`/?machine=${edge.id}`);
		await button(page, 'More for edge-07').click();
		await page.getByRole('menuitem', { name: 'Remove the Machine' }).click();
		// The real server closes the Findings of the Machine.
		server.allFindings.machines = server.allFindings.machines.filter(({ id }) => id !== edge.id);
		await button(page, 'Confirm').click();
		await expect(page).toHaveURL('/');
		await expect(row(page, /^edge-07/)).toHaveCount(0);
		await expect(sentence(page)).toHaveText(
			'2 vulnerabilities need attention. No Machine needs a check.'
		);
		await expectSeen(badge(page, 'Machines'));
		await expect(page.getByRole('heading', { level: 1, name: 'Home' })).toBeFocused();
		await expect(page.getByRole('status').filter({ hasText: 'edge-07 was removed' })).toHaveCount(
			1
		);
		await expect(title(page, width === 1440 ? 'CVE-1' : 'Across all Machines')).toBeVisible();
	});
}

test('after Yes, the older Machine is open', async ({ page, server }) => {
	const old = reportedAgo(machine('web-09', '2026-03-03T14:30:00.123456Z'), 5);
	const again = askedAbout(reportedAgo(machine('web-10'), 0), old);
	plantHome(server, [old, again]);
	server.machines.reports.set(again.id, report());
	await page.goto(`/?machine=${again.id}`);
	await button(page, 'Yes, continue its record').click();
	await expect(page).toHaveURL(`/?machine=${old.id}`);
	await expect(title(page, 'web-10')).toBeFocused();
	await expect(row(page, /^web-/)).toHaveCount(0);
	await expect(sentence(page)).toContainText('Nothing needs you today. This covers 1 Machine.');
});

for (const width of [1440, 320]) {
	test(`what nobody has gets the words of the other pages, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		plant(server);
		for (const id of ['CVE-9', '[id]', '../machines']) {
			await page.goto(`/?cve=${encodeURIComponent(id)}`);
			await expectSeen(
				detail(page)
					.getByText(/No Machine has this vulnerability now/)
					.first()
			);
			await expect(title(page, id)).toHaveCount(0);
		}
		for (const id of [crypto.randomUUID(), 'nobody']) {
			await page.goto(`/?machine=${id}`);
			await expectSeen(title(page, 'Infra did not find this.'));
			await expect(title(page, 'Across all Machines')).toBeVisible();
		}
	});
}

test('after Remove, the detail is one that a row still has', async ({ page, server }) => {
	const [edge, web] = [reportedAgo(machine('edge-07'), 5), reportedAgo(machine('web-01'), 1)];
	plantHome(
		server,
		[edge, web],
		[
			known('CVE-1', { severity: 'critical', is_exploited: true, on: ['edge-07'] }),
			known('CVE-2', { severity: 'critical' })
		]
	);
	await page.goto('/');
	await row(page, /^edge-07/).click();
	await button(page, 'More for edge-07').click();
	await page.getByRole('menuitem', { name: 'Remove the Machine' }).click();
	server.allFindings.machines = server.allFindings.machines.filter(({ id }) => id !== edge.id);
	await button(page, 'Confirm').click();
	await expect(row(page, /CVE-/)).toHaveText([/CVE-2/]);
	await expectSeen(title(page, 'CVE-2'));
});

for (const width of [1440, 320]) {
	test(`a Machine that another person removed gives its focus to the words about it, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		const start = Date.parse(NOW);
		await page.clock.install({ time: start });
		await page.clock.pauseAt(start + 1000);
		await page.setViewportSize({ width, height: 900 });
		const { edge } = plant(server);
		await page.goto(`/?machine=${edge.id}`);
		await expect(detail(page).locator('dl')).toBeVisible();
		server.machines.remove(edge.id);
		await letTimePass(page, 65_000);
		await expect(title(page, 'Infra did not find this.')).toBeFocused();
		if (width === 1440) await expect(row(page, /^edge-07/)).toContainText('Removed');
	});
}

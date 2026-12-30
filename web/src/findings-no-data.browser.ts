// Browser tests: missing or old data on the page Findings never looks good.
import type { Page } from '@playwright/test';
import { assessed, known } from './all-findings';
import { type Server, expect, expectSeen, test } from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass } from './machines';
import { DAY, activeSince } from './vulnerability-data';

const list = (page: Page) => page.locator('section#list');
const line = (page: Page, words: string) => list(page).getByText(words, { exact: true });
const rows = (page: Page) => list(page).getByRole('listitem');
const MISSING = 'No Vulnerability Data yet. Nothing is assessed.';
const OLD = 'The data is 9 days old. Newer vulnerabilities are missing here.';
const NONE = 'Infra knows no open vulnerability in the packages that it assesses.';

function plant(server: Server) {
	server.allFindings.machines = [assessed('web-01')];
	server.allFindings.findings = [known('CVE-1')];
}

for (const width of [1440, 320]) {
	test(`without data, the page has no number, in a window of ${width}px`, async ({
		page,
		server
	}) => {
		await page.setViewportSize({ width, height: 900 });
		server.data.forget();
		server.allFindings.notAssessed = 2;
		await page.goto('/findings');
		await expectSeen(line(page, MISSING));
		await expectSeen(line(page, 'What to fix first, and where.'));
		await expectSeen(
			line(page, '2 Machines are not assessed. Their vulnerabilities are unknown, not absent.')
		);
		await expect(list(page).getByText(/\b0\b|no open vulnerability|None needs/i)).toHaveCount(0);
		await expect(list(page).getByLabel('State', { exact: true })).toHaveCount(0);
		await list(page).getByRole('link', { name: 'Open its settings' }).click();
		await expect(page).toHaveURL('/settings/vulnerability-data');
	});
}

test('old data has its age, and newer data takes the line away', async ({ page, server }) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	plant(server);
	server.data.state.active = activeSince(9 * DAY + 3600);
	await page.goto('/findings');
	await expectSeen(line(page, OLD));
	const amber = await page.evaluate(() => {
		const probe = document.body.appendChild(document.createElement('i'));
		probe.style.color = 'var(--amber)';
		const { color } = getComputedStyle(probe);
		probe.remove();
		return color;
	});
	await expect(line(page, OLD)).toHaveCSS('color', amber);
	await expect(rows(page)).toHaveCount(1);
	await expect(line(page, MISSING)).toHaveCount(0);
	server.data.state.active = activeSince(DAY);
	await letTimePass(page, 65_000);
	await expect(line(page, OLD)).toHaveCount(0);
	// After that, the page asks one time in a minute.
	const { asked } = server.data;
	await letTimePass(page, 60_000);
	expect(server.data.asked - asked).toBeLessThanOrEqual(1);
});

test('the words for data that arrived stay, so that no row moves', async ({ page, server }) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	plant(server);
	server.data.forget();
	await page.goto('/findings');
	await expectSeen(line(page, MISSING));
	const top = async () => (await rows(page).first().boundingBox())?.y;
	const before = await top();
	server.data.state.active = activeSince(DAY);
	await letTimePass(page);
	const arrived = list(page)
		.getByRole('paragraph')
		.filter({ hasText: /^Infra has Vulnerability Data now\.$/, visible: true });
	await expect(arrived.last()).toBeVisible();
	const { asked } = server.data;
	await letTimePass(page, 65_000);
	expect(server.data.asked).toBeGreaterThan(asked);
	await expect(arrived.last()).toBeVisible();
	expect(await top()).toBe(before);
});

test('Machines without an answer have their number beside the list', async ({ page, server }) => {
	plant(server);
	server.allFindings.notAssessed = 1;
	server.allFindings.waiting = 3;
	await page.goto('/findings');
	await expect(rows(page)).toHaveCount(1);
	await expectSeen(
		line(page, '1 Machine is not assessed. Its vulnerabilities are unknown, not absent.')
	);
	await expectSeen(line(page, '3 Machines wait for their first match.'));
	// The numbers are for the whole install, also with a filter.
	await page.goto('/findings?severity=low');
	await expectSeen(line(page, '3 Machines wait for their first match.'));
});

test('without a Machine, and without a vulnerability, the page has its own words', async ({
	page,
	server
}) => {
	await page.goto('/findings');
	await expectSeen(line(page, 'No Machines yet.'));
	await expect(list(page).getByLabel('State', { exact: true })).toHaveCount(0);
	server.allFindings.machines = [assessed('web-01')];
	await page.reload();
	await expectSeen(line(page, NONE));
	await expectSeen(line(page, '0 vulnerabilities on 0 Machines. None needs attention.'));

	server.allFindings.machines = [];
	server.allFindings.waiting = 1;
	await page.reload();
	await expectSeen(line(page, '1 Machine waits for its first match.'));
	await expect(line(page, NONE)).toHaveCount(0);
	server.allFindings.waiting = 0;
	await page.reload();
	await list(page).getByRole('link', { name: 'Open Machines' }).click();
	await expect(page).toHaveURL('/machines');
});

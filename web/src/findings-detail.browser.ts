// Browser tests: the detail of one CVE with the word of each vendor.
import type { Page } from '@playwright/test';
import { assessed, known } from './all-findings';
import { type Server, answers, expect, expectSeen, test } from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass } from './machines';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const detail = (page: Page) => page.locator('main');
const title = (page: Page, name: string) =>
	detail(page).getByRole('heading', { level: 2, name, exact: true });
const vendors = (page: Page) =>
	detail(page).getByRole('list', { name: 'Severity for each vendor' }).getByRole('listitem');

function plant(server: Server) {
	server.allFindings.machines = [
		assessed('web-01'),
		assessed('db-01', 'debian', '13'),
		assessed('app-01', 'rocky', '9'),
		assessed('app-02', 'almalinux', '9')
	];
	const change = { is_exploited: true, source: 'linux' };
	server.allFindings.findings = [
		known('CVE-1', { ...change, on: ['web-01'], severity: 'medium', fix: 'held' }),
		known('CVE-1', { ...change, on: ['db-01'], severity: 'high', score: 9.8 }),
		known('CVE-1', { ...change, source: 'kernel', on: ['app-01', 'app-02'], severity: 'low' }),
		known('CVE-12', { on: ['web-01'], severity: 'low', score: null })
	];
}

test('the row has the highest severity, and the detail names each vendor', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto('/findings?exploited=yes');
	await expect(rows(page)).toHaveText(/^kernel, linux CVE-1\s+High\s+Update available · 1 blocked/);
	await rows(page).getByRole('link').click();
	await expect(page).toHaveURL('/findings/CVE-1?exploited=yes');
	await expect(page).toHaveTitle('CVE-1 - Findings - Infra');
	await expectSeen(title(page, 'CVE-1'));
	await expect(rows(page).getByRole('link')).toBeFocused();
	await expect(vendors(page)).toHaveText([
		/^Debian\s+High CVSS 9\.8 1 Machine$/,
		/^Ubuntu\s+Medium CVSS 7\.8 1 Machine$/,
		// The word for Rocky Linux and AlmaLinux is from Red Hat.
		/^Red Hat\s+Low CVSS 7\.8 2 Machines$/
	]);
	const facts = detail(page).locator('dl');
	await expect(facts).toContainText('kernel, linux');
	await expect(facts).toContainText('9.8');
	await expect(facts).toContainText('Update available · 1 blocked by a hold');
	await expect(facts).toContainText('4 Machines');
	await expectSeen(detail(page).getByText('Actively exploited', { exact: true }));

	// Only the Machines of this CVE, and not the ones of CVE-12.
	await detail(page).getByRole('link', { name: 'Show its Machines' }).click();
	await expect(page).toHaveURL('/findings?by=machine&q=CVE-1');
	await expect(rows(page)).toHaveCount(4);
	await expect(rows(page).first()).toContainText('1 Finding');
});

test('a CVE that no Machine has says so, and the list stays', async ({ page, server }) => {
	plant(server);
	await page.goto('/findings/CVE-3');
	await expectSeen(title(page, 'Infra did not find this.'));
	await expect(rows(page)).toHaveCount(2);
	await rows(page)
		.getByRole('link', { name: /CVE-12/ })
		.click();
	await expectSeen(title(page, 'CVE-12'));
	await expect(detail(page).getByText('CVSS')).toHaveCount(0);
	await page.goBack();
	await expectSeen(title(page, 'Infra did not find this.'));
});

test('the open detail follows Infra, and a failure keeps it', async ({ page, server }) => {
	const start = Date.parse(NOW);
	await page.clock.install({ time: start });
	await page.clock.pauseAt(start + 1000);
	plant(server);
	await page.goto('/findings/CVE-1');
	await expect(vendors(page)).toHaveCount(3);
	server.allFindings.detailAnswer = answers.databaseDown;
	await letTimePass(page, 60_000);
	await expect(vendors(page)).toHaveCount(3);
	await expect(detail(page).getByRole('alert')).toHaveCount(0);
	server.allFindings.detailAnswer = undefined;
	server.allFindings.findings.shift();
	await letTimePass(page, 60_000);
	await expect(vendors(page)).toHaveCount(2);
	server.allFindings.findings = [];
	await letTimePass(page, 60_000);
	await expectSeen(title(page, 'Infra did not find this.'));
});

test('a first answer that fails has "Try again"', async ({ page, server }) => {
	plant(server);
	server.allFindings.detailAnswer = answers.proxyPage;
	await page.goto('/findings/CVE-1');
	await expect(detail(page).getByRole('alert')).toHaveText('Infra cannot show this vulnerability.');
	server.allFindings.detailAnswer = undefined;
	await detail(page).getByRole('button', { name: 'Try again' }).click();
	await expect(vendors(page)).toHaveCount(3);
	await expect(title(page, 'CVE-1')).toBeFocused();
});

test('before the evaluation of its Machines, a CVE has no vendor', async ({ page, server }) => {
	server.allFindings.machines = [assessed('web-01', 'later', '1')];
	server.allFindings.findings = [known('CVE-1')];
	await page.goto('/findings/CVE-1');
	await expectSeen(
		detail(page).getByText('Infra does not know the systems of its Machines yet.', { exact: true })
	);
});

test('below 1024px the detail takes the place of the list, and Back keeps the filter', async ({
	page,
	server
}) => {
	await page.setViewportSize({ width: 1023, height: 900 });
	plant(server);
	await page.goto('/findings?exploited=yes');
	await rows(page).getByRole('link').click();
	await expect(title(page, 'CVE-1')).toBeFocused();
	await expect(list(page)).toBeHidden();
	await page.getByRole('link', { name: 'Back to Findings' }).click();
	await expect(page).toHaveURL('/findings?exploited=yes');
	await expect(rows(page)).toHaveCount(1);
	await expect(detail(page)).toBeHidden();
});

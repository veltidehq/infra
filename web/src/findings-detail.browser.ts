// Browser tests: the Overview of one CVE: its description, the word of each vendor, where the fix is, and its first Machines.
import type { Page } from '@playwright/test';
import { assessed, known } from './all-findings';
import { type Server, answers, expect, expectSeen, hold, test } from './built-interface';
import { NOW } from './join-proofs';
import { letTimePass } from './machines';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const detail = (page: Page) => page.locator('main');
const title = (page: Page, name: string) =>
	detail(page).getByRole('heading', { level: 2, name, exact: true });
const vendors = (page: Page) =>
	detail(page).getByRole('list', { name: 'Severity for each vendor' }).getByRole('listitem');
const tab = (page: Page, name: string) =>
	detail(page)
		.getByRole('navigation', { name: 'Parts of this vulnerability' })
		.getByRole('link', { name, exact: true });
const firstMachines = (page: Page) =>
	detail(page).getByRole('list', { name: 'Machines' }).getByRole('listitem');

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
	await expect(facts).toContainText('4 Machines, first on 23 Dec');
	await expectSeen(detail(page).getByText('Actively exploited', { exact: true }));
	await expectSeen(detail(page).getByText('KEV', { exact: true }));

	// Only the Machines of this CVE, and not the ones of CVE-12.
	await expect(tab(page, 'Machines, 4')).toBeVisible();
	await tab(page, 'Machines, 4').click();
	await expect(page).toHaveURL('/findings/CVE-1/machines?exploited=yes');
	await expect(detail(page).getByRole('rowheader')).toHaveCount(4);
});

test('the address opens the same tab for another person, and a filter of the list keeps it', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto('/findings/CVE-1/machines');
	await expect(tab(page, 'Machines, 4')).toHaveAttribute('aria-current', 'page');
	await list(page).getByLabel('Severity').selectOption('low');
	await expect(page).toHaveURL('/findings/CVE-1/machines?severity=low');
	await expect(rows(page)).toHaveCount(1 + 1);
	await expect(detail(page).getByRole('rowheader')).toHaveCount(4);
	await tab(page, 'History').click();
	await expect(page).toHaveURL('/findings/CVE-1/history?severity=low');
	await expect(tab(page, 'History')).toBeFocused();
	// Another CVE opens with its Overview.
	await rows(page)
		.getByRole('link', { name: /CVE-12/ })
		.click();
	await expect(page).toHaveURL('/findings/CVE-12?severity=low');
	await expect(tab(page, 'Overview')).toHaveAttribute('aria-current', 'page');
});

test('the description names its source, and a long one opens with a button', async ({
	page,
	server
}) => {
	plant(server);
	const text = `In the Linux kernel:\n\n<b>media</b>: ${'a long word '.repeat(80)}the end`;
	server.allFindings.description = { text, source: 'red_hat', is_shortened: true };
	await page.goto('/findings/CVE-1');
	const shown = detail(page).getByText('In the Linux kernel:');
	// It is text and never a part of the page.
	await expect(shown).toContainText('<b>media</b>');
	await expect(shown).not.toContainText('the end');
	await expect(shown).toHaveCSS('white-space', 'pre-line');
	await expectSeen(detail(page).getByText('From Red Hat. The text goes on there.'));
	const button = detail(page).getByRole('button', { name: 'Show all' });
	await expect(button).toHaveAttribute('aria-expanded', 'false');
	await button.click();
	await expect(shown).toContainText('the end');
	const less = detail(page).getByRole('button', { name: 'Show less' });
	await expect(less).toHaveAttribute('aria-expanded', 'true');
	await expect(less).toBeFocused();
});

test('a description that is late, missing or away never stops the other facts', async ({
	page,
	server
}) => {
	plant(server);
	const late = hold(answers.databaseDown);
	server.allFindings.descriptionAnswer = late.answer;
	await page.goto('/findings/CVE-1');
	await expect(vendors(page)).toHaveCount(3);
	await expect(firstMachines(page)).toHaveCount(4);
	late.release();
	await expect(detail(page).getByRole('alert')).toHaveText('Infra cannot show the description.');
	server.allFindings.descriptionAnswer = undefined;
	server.allFindings.description = null;
	await detail(page).getByRole('button', { name: 'Try again' }).click();
	await expectSeen(detail(page).getByText('The Vulnerability Data does not describe it.'));
	await expect(title(page, 'CVE-1')).toBeFocused();
	await expect(vendors(page)).toHaveCount(3);
});

test('the first Machines are beside the facts, with all, the ones to update and the others', async ({
	page,
	server
}) => {
	const names = Array.from({ length: 7 }, (_, place) => `web-0${place + 1}`);
	server.allFindings.machines = names.map((name) => assessed(name));
	server.allFindings.findings = [
		known('CVE-1', { on: names.slice(1) }),
		known('CVE-1', { on: ['web-01'], fix: 'held' })
	];
	await page.goto('/findings/CVE-1?severity=high');
	await expectSeen(
		detail(page).getByText('7 Machines have it. An update is available for 6.', { exact: true })
	);
	await expect(firstMachines(page)).toHaveCount(5);
	await expect(firstMachines(page).first()).toHaveText(
		/^web-01\s+Ubuntu 24\.04 · Blocked by a hold on the Machine$/
	);
	const place = async (name: string) =>
		(await detail(page).getByRole('heading', { level: 3, name }).boundingBox())!;
	const facts = (await detail(page).locator('dl').boundingBox())!;
	expect((await place('Machines')).x).toBeGreaterThan(facts.x + facts.width);
	await detail(page).getByRole('button', { name: 'Can update' }).click();
	await expect(firstMachines(page).first()).toContainText('web-02');
	await detail(page).getByRole('button', { name: 'Others' }).click();
	await expect(firstMachines(page)).toHaveText([/^web-01/]);
	server.allFindings.findings.pop();
	await page.reload();
	await detail(page).getByRole('button', { name: 'Others' }).click();
	await expectSeen(detail(page).getByText('An update is available for each Machine.'));

	// In a narrow detail, they are below the facts.
	await page.setViewportSize({ width: 1024, height: 900 });
	const vendorsBox = await place('Severity for each vendor');
	expect((await place('Machines')).y).toBeGreaterThan(vendorsBox.y);
	await detail(page).getByRole('link', { name: 'See all 6' }).click();
	await expect(page).toHaveURL('/findings/CVE-1/machines?severity=high');
});

test('the Machines have their own "Try again"', async ({ page, server }) => {
	plant(server);
	server.allFindings.affectedAnswer = answers.databaseDown;
	await page.goto('/findings/CVE-1');
	await expect(vendors(page)).toHaveCount(3);
	await expect(detail(page).getByRole('alert')).toHaveText('Infra cannot show the Machines.');
	// Without them, the number is there and the day is not.
	await expect(detail(page).locator('dl')).toContainText(/Found on\s*4 Machines$/);
	server.allFindings.affectedAnswer = undefined;
	await detail(page).getByRole('button', { name: 'Try again' }).click();
	await expect(firstMachines(page)).toHaveCount(4);
	await expect(title(page, 'CVE-1')).toBeFocused();
});

test('a CVE that no Machine has says so, and the list stays', async ({ page, server }) => {
	plant(server);
	await page.goto('/findings/CVE-3');
	await expectSeen(title(page, 'Infra did not find this.'));
	await expectSeen(detail(page).getByText('No Machine has this vulnerability now.'));
	await expect(rows(page)).toHaveCount(2);
	await tab(page, 'Machines').click();
	await expectSeen(detail(page).getByText('No Machine has this vulnerability now.'));
	// Its changes are still there, so the page about them has its name.
	await tab(page, 'History').click();
	await expectSeen(title(page, 'CVE-3'));
	await expectSeen(detail(page).getByText('Infra has no change of this vulnerability.'));
	await expect(tab(page, 'History')).toBeFocused();
	await rows(page)
		.getByRole('link', { name: /CVE-12/ })
		.click();
	await expectSeen(title(page, 'CVE-12'));
	await expect(detail(page).getByText('CVSS')).toHaveCount(0);
	await page.goBack();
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

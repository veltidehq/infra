// Browser tests: the filters of the page Findings, their address, and the list by Machine.
import type { Page } from '@playwright/test';
import { assessed, known } from './all-findings';
import { type Server, answers, expect, expectSeen, hold, test } from './built-interface';
import { finding } from './findings';
import { machine, report } from './machines';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const field = (page: Page, name: string) => list(page).getByLabel(name, { exact: true });
const search = (page: Page) => field(page, 'Find a CVE or package');
const order = (page: Page, name: string) => list(page).getByRole('button', { name, exact: true });
const summary = (page: Page) => list(page).locator('header').getByRole('paragraph');
const said = (page: Page, sentence: string) =>
	list(page).getByRole('status').getByText(sentence, { exact: true });
const GAP = 'This vendor lists only vulnerabilities that have a fix.';

/** `CVE-1` is High on Ubuntu and Medium on Debian. */
function plant(server: Server) {
	server.allFindings.machines = [
		assessed('web-01'),
		assessed('web-02'),
		assessed('db-01', 'debian', '13'),
		assessed('ora-01', 'ol', '9')
	];
	server.allFindings.findings = [
		known('CVE-1', { on: ['web-01', 'web-02'] }),
		known('CVE-1', { on: ['db-01'], severity: 'medium', fix: 'held' }),
		known('CVE-2', { source: 'sudo', packages: ['sudo'], is_exploited: true, on: ['ora-01'] }),
		known('CVE-3', { source: 'xz', packages: ['xz-utils'], severity: 'critical' })
	];
}

test('each filter changes the rows, their numbers, the summary and the address', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto('/findings');
	await expect(rows(page)).toHaveText([/CVE-2/, /CVE-3/, /CVE-1 .* 3 Machines$/]);
	await expect(field(page, 'State').getByRole('option')).toHaveText([
		'Main List',
		'Needs attention',
		'Restart needed',
		'Accepted',
		'Fixed',
		'Confirmed',
		'Closed'
	]);
	await expect(field(page, 'System').getByRole('option')).toHaveText([
		'All',
		'Debian 13',
		'Oracle Linux 9',
		'Ubuntu 24.04'
	]);

	await field(page, 'System').selectOption('Debian 13');
	await expect(page).toHaveURL('/findings?system=debian-13');
	await expect(rows(page)).toHaveText([/CVE-1\s+Blocked by a hold on the Machine 1 Machine$/]);
	await expect(list(page).getByRole('heading', { level: 2 })).toHaveText(['Medium 1']);
	await expect(summary(page)).toHaveText('1 vulnerability on 1 Machine. None needs attention.');
	await expect(said(page, '1 vulnerability')).toHaveCount(1);
	await field(page, 'System').selectOption('All');

	await field(page, 'Severity').selectOption('Medium');
	await expect(page).toHaveURL('/findings?severity=medium');
	await expect(rows(page)).toHaveText([/CVE-1 .* 1 Machine$/]);
	await field(page, 'Severity').selectOption('All');

	await field(page, 'State').selectOption('Needs attention');
	await expect(page).toHaveURL('/findings?state=needs-attention');
	await expect(rows(page)).toHaveText([/CVE-2/, /CVE-3/]);
	await field(page, 'Actively exploited').selectOption('No');
	await expect(page).toHaveURL('/findings?state=needs-attention&exploited=no');
	await expect(rows(page)).toHaveText([/CVE-3/]);
	await field(page, 'Actively exploited').selectOption('Yes');
	await expect(rows(page)).toHaveText([/CVE-2/]);

	// Each of them is a step of Back.
	await page.goBack();
	await expect(rows(page)).toHaveText([/CVE-3/]);
	await expect(field(page, 'Actively exploited')).toHaveValue('no');
	await page.goBack();
	await expect(page).toHaveURL('/findings?state=needs-attention');
	await expect(rows(page)).toHaveCount(2);
});

test('a search waits for the last key, and it is no step of Back', async ({ page, server }) => {
	plant(server);
	await page.goto('/history');
	await page
		.getByRole('navigation')
		.getByRole('link', { name: /^Findings/ })
		.click();
	await expect(rows(page)).toHaveCount(2);
	await field(page, 'State').selectOption('Main List');
	await expect(rows(page)).toHaveCount(3);
	await search(page).pressSequentially(' LIBSSL ');
	await expect(page).toHaveURL('/findings?q=LIBSSL');
	await expect(rows(page)).toHaveText([/CVE-1/]);
	await expect(search(page)).toBeFocused();
	await expect(search(page)).toHaveValue(' LIBSSL ');
	const searches = () => server.allFindings.asked.filter((one) => one.includes('search='));
	expect(searches()).toEqual(['by-vulnerability?search=LIBSSL']);
	await search(page).fill('cve-3');
	await expect(rows(page)).toHaveText([/CVE-3/]);
	await page.goBack();
	await expect(page).toHaveURL('/findings?state=needs-attention');
	await expect(search(page)).toHaveValue('');
	await expect(rows(page)).toHaveCount(2);
});

test('no match and no fit have their own words and a way out', async ({ page, server }) => {
	plant(server);
	const text = '<b>x</b>';
	await page.goto('/findings');
	await search(page).fill(text);
	await expectSeen(list(page).getByText(`No vulnerabilities match “${text}”.`, { exact: true }));
	await expect(said(page, '0 vulnerabilities')).toHaveCount(1);
	// Before the answer to another search, nobody knows that it finds nothing.
	const late = hold(answers.databaseDown);
	server.allFindings.answer = late.answer;
	await search(page).fill('CVE-3');
	await expect.poll(() => server.allFindings.asked).toContain('by-vulnerability?search=CVE-3');
	await expect(list(page).getByText(/^No vulnerabilities match/)).toHaveText(
		`No vulnerabilities match “${text}”.`
	);
	server.allFindings.answer = undefined;
	await list(page).getByRole('button', { name: 'Clear search' }).click();
	await expect(search(page)).toBeFocused();
	await expect(rows(page)).toHaveCount(3);
	await expect(page).toHaveURL('/findings');

	await field(page, 'Severity').selectOption('Negligible');
	await field(page, 'System').selectOption('Debian 13');
	await expectSeen(list(page).getByText('No vulnerability fits these filters.', { exact: true }));
	await list(page).getByRole('button', { name: 'Clear the filters' }).click();
	await expect(page).toHaveURL('/findings');
	await expect(field(page, 'State')).toBeFocused();
	await expect(rows(page)).toHaveCount(3);
});

test('an address opens its list, and a wrong value is no filter', async ({ page, server }) => {
	plant(server);
	await page.goto('/findings?severity=medium&system=debian-13&q=cve');
	await expect(rows(page)).toHaveCount(1);
	await expect(field(page, 'Severity')).toHaveValue('medium');
	await expect(search(page)).toHaveValue('cve');
	await page.goto('/findings?severity=red&state=ended&system=plan9-4&page=x');
	await expect(rows(page)).toHaveCount(3);
	expect(server.allFindings.asked.at(-1)).toBe('by-vulnerability?');
	// A system that no Machine has is still in the field.
	await page.goto('/findings?system=rocky-9');
	await expectSeen(list(page).getByText('No vulnerability fits these filters.'));
	await expect(field(page, 'System').locator('option:checked')).toHaveText('Rocky Linux 9');
});

test('By Machine has the same filter, and a row opens the Findings of its Machine', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto('/findings');
	await order(page, 'By Machine').click();
	await expect(page).toHaveURL('/findings?by=machine');
	await expect(order(page, 'By Machine')).toHaveAttribute('aria-pressed', 'true');
	await expect(rows(page)).toHaveText([
		'web-01 Ubuntu 24.04 · 1 critical or actively exploited 2 Findings',
		'ora-01 Oracle Linux 9 · 1 critical or actively exploited 1 Finding',
		'db-01 Debian 13 1 Finding',
		'web-02 Ubuntu 24.04 1 Finding'
	]);
	await expectSeen(list(page).getByText(/^The Machine with the most critical/));
	await expect(said(page, '4 Machines')).toHaveCount(1);
	await field(page, 'Severity').selectOption('High');
	await expect(page).toHaveURL('/findings?by=machine&severity=high');
	await expect(rows(page)).toHaveCount(3);
	await order(page, 'By CVE').click();
	await expect(page).toHaveURL('/findings?severity=high');
	await expect(rows(page)).toHaveText([/CVE-2/, /CVE-1/]);

	await page.goto('/findings?by=machine&system=debian-13');
	const { id } = server.allFindings.machines[2]!;
	server.machines.all = [{ ...machine('db-01'), id }];
	server.machines.reports.set(id, report());
	server.machines.known.findings.set(id, { medium: { openssl: [finding('CVE-1')] } });
	await rows(page).getByRole('link').click();
	await expect(page).toHaveURL(`/machines/${id}/findings`);
	await expect(page.locator('main').getByText('CVE-1')).toBeVisible();
});

test('only Oracle Linux and Amazon Linux say that they list only repaired ones', async ({
	page,
	server
}) => {
	plant(server);
	await page.goto('/findings');
	await expect(rows(page)).toHaveCount(3);
	await expect(list(page).getByText(GAP)).toHaveCount(0);
	await field(page, 'System').selectOption('Oracle Linux 9');
	await expect(rows(page)).toHaveCount(1);
	await expectSeen(list(page).getByText(GAP, { exact: true }));
	await field(page, 'Severity').selectOption('Low');
	await expect(rows(page)).toHaveCount(0);
	await expectSeen(list(page).getByText(GAP));

	server.allFindings.machines = [assessed('ora-01', 'ol', '9')];
	await page.goto('/findings');
	await expectSeen(list(page).getByText(GAP));
});

test('a filter whose answer fails shows no row of another filter', async ({ page, server }) => {
	plant(server);
	await page.goto('/findings');
	await expect(rows(page)).toHaveCount(3);
	server.allFindings.answer = answers.networkError;
	server.allFindings.notAssessed = 1;
	await field(page, 'Severity').focus();
	await field(page, 'Severity').selectOption('Low');
	await expect(list(page).getByRole('alert')).toHaveText('Infra cannot show the Findings.');
	await expect(rows(page)).toHaveCount(0);
	// The person can go on with another filter.
	await expect(field(page, 'Severity')).toBeFocused();
	await expect(field(page, 'System').getByRole('option')).toHaveCount(4);
	server.allFindings.answer = undefined;
	await list(page).getByRole('button', { name: 'Try again' }).click();
	await expectSeen(list(page).getByText('No vulnerability fits these filters.'));
	await expect(field(page, 'Severity')).toHaveValue('low');
});

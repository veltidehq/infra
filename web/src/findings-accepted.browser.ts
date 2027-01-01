// Browser tests: the Findings with an accepted risk: the line below each list, their own list, and the tab of a Machine.
import type { Page } from '@playwright/test';
import { assessed, known, many, risk } from './all-findings';
import { type Server, expect, expectSeen, test } from './built-interface';
import { assessment, finding, findings, update, waitingForRestart } from './findings';
import { useServerClock } from './join-proofs';
import { machine, report } from './machines';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const detail = (page: Page) => page.locator('main');
const show = (page: Page) => list(page).getByRole('link', { name: 'Show them' });
const field = (page: Page, name: string) => list(page).getByLabel(name, { exact: true });

function plant(server: Server) {
	server.allFindings.machines = ['web-01', 'web-02', 'web-03'].map((name) => assessed(name));
	const first = risk('Payment freeze', '2026-03-31');
	server.allFindings.findings = [
		known('CVE-1', {
			severity: 'critical',
			on: ['web-01', 'web-02', 'web-03'],
			accepted: { 'web-01': risk('Only inside', '2026-04-30'), 'web-02': first }
		}),
		known('CVE-2', { on: ['web-01'], fix: 'installed', accepted: { 'web-01': first } }),
		known('CVE-3', { on: ['web-01'], severity: 'low' })
	];
}

test('a line below each list gives the number, and "Show them" opens exactly these', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/findings');
	await expect(rows(page)).toHaveText([/CVE-1 .* 1 Machine$/, /CVE-3 .* 1 Machine$/]);
	const line = list(page).getByText(/not in this list/);
	await expect(line).toHaveText('3 Accepted Findings are not in this list. Show them');
	const last = (await rows(page).last().boundingBox())!;
	expect((await line.boundingBox())!.y).toBeGreaterThan(last.y + last.height);
	await show(page).click();
	await expect(page).toHaveURL('/findings?state=accepted');
	await expect(field(page, 'State')).toHaveValue('accepted');
	await expect(rows(page)).toHaveText([
		// The one that ends first, and how many there are.
		/CVE-1\s+Update available\s+Risk accepted Local account, until 31 Mar: Payment freeze and 1 more 2 Machines$/,
		/CVE-2\s+Restart needed\s+Risk accepted Local account, until 31 Mar: Payment freeze\s+1 Machine$/
	]);
	await expect(list(page).locator('header').getByRole('paragraph')).toHaveText(
		'3 Accepted Findings: 2 vulnerabilities on 2 Machines.'
	);
	await expect(list(page).getByText(/this list/)).toHaveCount(0);

	// The other filters stay, and the number follows them.
	await page.goto('/findings?state=restart-needed&severity=high&by=machine');
	await expect(line).toHaveText('1 Accepted Finding is not in this list. Show them');
	await show(page).click();
	await expect(page).toHaveURL('/findings?by=machine&state=accepted&severity=high');
	await expect(rows(page)).toHaveText([/^web-01/]);
	const { id } = server.allFindings.machines[0]!;
	const path = `/machines/${id}/findings?findings=accepted`;
	await expect(rows(page).getByRole('link')).toHaveAttribute('href', path);

	await field(page, 'State').selectOption('main-list');
	await field(page, 'Severity').selectOption('low');
	await expectSeen(list(page).getByText('This list leaves out no Accepted Findings.'));
	await expect(show(page)).toHaveCount(0);
	await page.goto('/findings?state=fixed');
	await expect(list(page).getByText(/Accepted Finding/)).toHaveCount(0);
});

test('an empty Main List says why it is empty', async ({ page, server }) => {
	await useServerClock(page);
	server.allFindings.machines = [assessed('web-01')];
	server.allFindings.findings = many(2, { accepted: { 'web-01': risk() } });
	await page.goto('/findings');
	await expectSeen(
		list(page).getByText('Each open vulnerability that Infra knows has an accepted risk.')
	);
	await expect(list(page).getByText(/^Infra knows no open vulnerability/)).toHaveCount(0);
	await expectSeen(list(page).getByText(/^2 Accepted Findings are not in this list\./));
	server.allFindings.findings = [];
	await page.reload();
	await expectSeen(list(page).getByText(/^Infra knows no open vulnerability/));
	await expectSeen(list(page).getByText('This list leaves out no Accepted Findings.'));
});

test('more than 10 of a package are one row, which opens them with their risk', async ({
	page,
	server
}) => {
	await useServerClock(page);
	server.allFindings.machines = [assessed('web-01')];
	server.allFindings.findings = many(12, {
		source: 'linux',
		accepted: { 'web-01': risk('Rebuild', '2026-03-31') }
	});
	await page.goto('/findings?state=accepted');
	await list(page)
		.getByRole('button', { name: /^linux · 12 vulnerabilities/ })
		.click();
	await expect(rows(page)).toHaveCount(13);
	await expect(rows(page).last()).toContainText('Local account, until 31 Mar: Rebuild');
	expect(server.allFindings.asked.at(-1)).toContain('state=accepted');
});

test('the tab of a Machine leaves them out, and the choice Accepted shows them', async ({
	page,
	server
}) => {
	await useServerClock(page);
	const one = machine('web-01');
	server.machines.all = [one];
	server.machines.reports.set(one.id, report());
	server.machines.assessments.set(one.id, assessment({ finding_count: 1, update_count: 1 }));
	const accepted_risk = risk('Payment <b>freeze</b>', '2026-03-31');
	const { known: ofMachine } = server.machines;
	const accepted = [
		finding('CVE-2', { accepted_risk }),
		waitingForRestart('CVE-3', {}, { accepted_risk })
	];
	ofMachine.findings.set(one.id, { high: { openssl: [finding('CVE-1'), ...accepted] } });
	await page.goto(`/machines/${one.id}/findings`);
	const button = (name: string) => detail(page).getByRole('button', { name, exact: true });
	const items = detail(page).getByRole('list', { name: /^High/ }).getByRole('listitem');
	await expect(items).toHaveText([/CVE-1/]);
	await button('Accepted 2').click();
	await expect(page).toHaveURL(`/machines/${one.id}/findings?findings=accepted`);
	const words = 'Risk accepted Local account, until 31 Mar: Payment <b>freeze</b>';
	await expect(items).toHaveCount(2);
	// The state stays, and the risk is beside it.
	await expect(items.first()).toContainText(new RegExp(`Open since 23 Dec\\s+${words}`));
	await expect(items.last()).toContainText('Restart needed');
	await expect(items.last()).toContainText(words);
	expect(ofMachine.asked.at(-1)).toBe('findings?state=accepted');

	// Only accepted ones are left, and the list of now says so.
	ofMachine.findings.set(one.id, { high: { openssl: accepted } });
	await page.goto(`/machines/${one.id}/findings`);
	await expectSeen(
		detail(page).getByText(
			'Each open Finding that Infra knows on this Machine has an accepted risk.'
		)
	);
	ofMachine.findings.set(one.id, { high: { openssl: findings(1) } });
	await page.goto(`/machines/${one.id}/findings?findings=accepted`);
	await expectSeen(detail(page).getByText('No Finding of this Machine has an accepted risk.'));

	// An update closes an accepted one too.
	ofMachine.updates.set(one.id, {
		updates: [update('openssl', { finding_count: 1, findings: accepted.slice(0, 1) })]
	});
	await page.goto(`/machines/${one.id}/updates`);
	await expect(
		detail(page).getByRole('listitem').filter({ hasText: 'CVE-2' }).last()
	).toContainText(words);
});

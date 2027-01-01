// Browser tests: a person accepts the risk of a CVE on some or on all Machines, and what the pages say after it.
import type { Page } from '@playwright/test';
import { assessed, known } from './all-findings';
import {
	type Server,
	administrator,
	answers,
	countLimeButtons,
	expect,
	expectSeen,
	historyEntry,
	hold,
	test
} from './built-interface';
import { useServerClock } from './join-proofs';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const detail = (page: Page) => page.locator('main');
const button = (page: Page, name: string) =>
	detail(page).getByRole('button', { name, exact: true });
const tab = (page: Page, name: string) =>
	detail(page)
		.getByRole('navigation', { name: 'Parts of this vulnerability' })
		.getByRole('link', { name, exact: true });
const badge = (page: Page) =>
	page.getByRole('navigation', { name: 'Main' }).locator('a[href*="/findings"] span[aria-hidden]');
const NAMES = ['web-01', 'web-02', 'web-03'];

function plant(server: Server) {
	server.allFindings.machines = NAMES.map((name) => assessed(name));
	server.allFindings.findings = [
		known('CVE-1', { severity: 'critical', on: NAMES.slice(0, 2) }),
		known('CVE-1', { severity: 'critical', on: ['web-03'], fix: 'not_released' })
	];
}

const idOf = (server: Server, name: string) =>
	server.allFindings.machines.find((one) => one.name === name)!.id;

test('on some Machines: the form chooses nothing, and the lists change at once', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/findings?severity=critical');
	await rows(page).getByRole('link').click();
	await expect(tab(page, 'Accept the risk')).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(0);
	await button(page, 'Accept the risk').click();
	await expect(page).toHaveURL('/findings/CVE-1/accept?severity=critical');
	await expect(tab(page, 'Accept the risk')).toHaveAttribute('aria-current', 'page');
	const tabs = detail(page).getByRole('navigation').getByRole('link');
	await expect(tabs).toHaveText([/^Accept the risk/, /^Overview/, /^Machines/, /^History/]);
	expect(await countLimeButtons(page)).toBe(1);

	// Where, until when and why, and no answer is there before.
	for (const name of ['On all 3 Machines', 'Only on some Machines'])
		await expect(detail(page).getByRole('radio', { name })).not.toBeChecked();
	const day = detail(page).getByLabel('Until when, a day in UTC, at most 10 March 2027');
	await expect(day).toHaveValue('');
	await expect(day).toHaveAttribute('min', '2026-03-11');
	await expect(day).toHaveAttribute('max', '2027-03-10');
	await expect(detail(page).getByLabel(/^Why/)).toHaveValue('');
	await expectSeen(detail(page).getByText(/^An update is available for 2 of these Machines\./));
	await expectSeen(
		detail(page).getByText(
			'It ends earlier if the Finding is Fixed or Closed, if the CVE becomes actively exploited, if its severity increases, if somebody ends it, or if the Machine gets a new Agent.'
		)
	);

	await detail(page).getByRole('radio', { name: 'Only on some Machines' }).check();
	const boxes = detail(page).getByRole('checkbox');
	await expect(boxes).toHaveCount(3);
	for (const box of await boxes.all()) await expect(box).not.toBeChecked();
	await detail(page)
		.getByRole('checkbox', { name: /^web-03/ })
		.check();
	// No update for this one.
	await expect(detail(page).getByText(/^An update is available/)).toHaveCount(0);
	await detail(page)
		.getByRole('checkbox', { name: /^web-01/ })
		.check();
	await day.fill('2026-03-31');
	await detail(page).getByLabel(/^Why/).fill(' Payment <b>freeze</b> ');
	const send = button(page, 'Accept on 2 Machines');
	await send.scrollIntoViewIfNeeded();
	await expectSeen(detail(page).getByText('Saved with your name in the History.'));
	await expect(send).toHaveAttribute('aria-disabled', 'false');
	await send.click();

	await expect(page).toHaveURL('/findings/CVE-1?severity=critical');
	expect(server.allFindings.acceptances).toEqual([
		{
			machine_ids: [idOf(server, 'web-01'), idOf(server, 'web-03')],
			until: '2026-03-31',
			reason: 'Payment <b>freeze</b>'
		}
	]);
	await expect(page.getByText('Risk accepted on 2 Machines until 31 Mar.')).toBeAttached();
	await expect(detail(page).getByRole('heading', { level: 2, name: 'CVE-1' })).toBeFocused();
	await expect(tab(page, 'Accept the risk')).toHaveCount(0);
	// The list and the CVE say the same at once.
	await expect(rows(page)).toHaveText([/CVE-1\s+Update available 1 Machine$/]);
	await expectSeen(list(page).getByText('2 Accepted Findings are not in this list.'));
	await expect(detail(page).locator('dl')).toContainText(/Risk accepted\s*On 2 of 3 Machines/);
	await expect(badge(page)).toHaveText('1');
	const first = detail(page).getByRole('list', { name: 'Machines' }).getByRole('listitem');
	const own = first.filter({ hasText: 'web-01' });
	await expect(own).toContainText('Risk accepted');
	const path = `/machines/${idOf(server, 'web-01')}/findings?findings=accepted`;
	await expect(own.getByRole('link')).toHaveAttribute('href', path);
	await expect(first.filter({ hasText: 'web-02' })).not.toContainText('Risk accepted');

	await tab(page, 'Machines, 3').click();
	const row = detail(page).getByRole('row', { name: /^web-01/ });
	await expect(row).toContainText(/Open since 23 Dec\s+Risk accepted/);
	await expect(row).toContainText('Local account, until 31 Mar: Payment <b>freeze</b>');
	await expect(row.getByRole('link')).toHaveAttribute('href', path);
	await expect(detail(page).getByRole('row', { name: /^web-02/ })).not.toContainText('Risk');
});

test('on all Machines: the badge asks at once, also with a filter, and nothing is left to accept', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	// With a filter, the list has no number for the badge.
	await page.goto('/findings/CVE-1/accept?q=cve-1');
	await expect(badge(page)).toHaveText('1');
	await detail(page).getByRole('radio', { name: 'On all 3 Machines' }).check();
	await detail(page)
		.getByLabel(/^Until/)
		.fill('2026-03-31');
	await detail(page).getByLabel(/^Why/).fill('Freeze');
	// Another Machine gets it while the form is open.
	server.allFindings.machines.push(assessed('web-04'));
	server.allFindings.findings.push(known('CVE-1', { severity: 'low', on: ['web-04'] }));
	await button(page, 'Accept on 3 Machines').click();
	await expect(page).toHaveURL('/findings/CVE-1?q=cve-1');
	expect(server.allFindings.acceptances[0]?.machine_ids).toHaveLength(3);
	await expect(rows(page)).toHaveText([/CVE-1\s+Update available 1 Machine$/]);
	await expect(badge(page)).toHaveCount(0);

	server.allFindings.findings.pop();
	await page.goto('/findings/CVE-1');
	await expect(detail(page).locator('dl')).toContainText(/Risk accepted\s*On 3 Machines/);
	await expect(button(page, 'Accept the risk')).toHaveCount(0);
	await expectSeen(
		list(page).getByText('Each open vulnerability that Infra knows has an accepted risk.')
	);
	await expect(list(page).locator('header')).not.toContainText('None needs attention');
	await page.goto('/findings/CVE-1/accept');
	await expectSeen(
		detail(page).getByText('No Machine has this vulnerability without an accepted risk.')
	);
	await button(page, 'Back to the Overview').click();
	await expect(page).toHaveURL('/findings/CVE-1');
});

test('with one Machine there is no choice, and one press sends one request', async ({
	page,
	server
}) => {
	await useServerClock(page);
	server.allFindings.machines = [assessed('web-01')];
	server.allFindings.findings = [known('CVE-1')];
	await page.goto('/findings/CVE-1/accept');
	await expectSeen(detail(page).getByText('web-01', { exact: true }));
	await expect(detail(page).getByRole('radio')).toHaveCount(0);
	await expectSeen(detail(page).getByText(/^An update is available for this Machine\./));
	// The first press sends one request, also when a person presses again.
	const late = hold(answers.databaseDown);
	server.allFindings.acceptAnswer = late.answer;
	await detail(page)
		.getByLabel(/^Until/)
		.fill('2026-03-11');
	await detail(page).getByLabel(/^Why/).fill('Freeze');
	await button(page, 'Accept on 1 Machine').click();
	const sending = button(page, 'Accepting…');
	await expect(sending).toHaveAttribute('aria-disabled', 'true');
	await sending.click({ force: true });
	expect(server.allFindings.acceptances).toHaveLength(1);
	server.allFindings.acceptAnswer = undefined;
	late.release();
	await expect(detail(page).getByRole('alert')).toBeVisible();
});

test('without the right, nobody sees the button or the form', async ({ page, server }) => {
	plant(server);
	server.session = { ...administrator, roles: [] };
	// NOTE: the real server gives nothing to a person without a Role. Here the answer comes, so only the right decides.
	const { allFindings } = server;
	const handle = allFindings.handle.bind(allFindings);
	allFindings.handle = (route) => handle(route, administrator);
	await page.goto('/findings/CVE-1');
	await expect(detail(page).getByRole('list', { name: 'Machines' })).toBeVisible();
	await expect(button(page, 'Accept the risk')).toHaveCount(0);
	await page.goto('/findings/CVE-1/accept');
	await expectSeen(detail(page).getByText('Your Roles do not permit this.'));
	await expect(detail(page).getByRole('radio')).toHaveCount(0);
});

test('the History has the CVE, the end date and the reason as text', async ({ page, server }) => {
	await useServerClock(page);
	const accepted = {
		vulnerability_id: 'CVE-1',
		reason: 'Payment <b>freeze</b>',
		until: '2026-03-31'
	};
	const time = '2026-03-10T09:12:00.000000Z';
	server.history = [
		historyEntry(time, 'risk_accepted', 'local_account', null, false, accepted),
		historyEntry('2026-03-10T09:11:00.000000Z', 'risk_accepted', 'not_signed_in', 'signed_out')
	];
	await page.goto('/history');
	await expect(rows(page)).toHaveText([
		/^Risk accepted 09:12 Local account CVE-1, until 31 March 2026: Payment <b>freeze<\/b>\s*$/,
		/^Acceptance of a risk refused 09:11 Not signed in\s+There was no session\.\s*$/
	]);
});

// Browser tests: the saved changes of one CVE: the days, the causes, a removed Machine, and more than one page.
import type { Page } from '@playwright/test';
import { change, assessed, known } from './all-findings';
import { answers, expect, expectSeen, test } from './built-interface';
import { refuse } from './join-proofs';
import { refusals } from './server-answers';

const PATH = '/findings/CVE-1/history';
const detail = (page: Page) => page.locator('main');
const changes = (page: Page) => detail(page).getByRole('listitem');
const title = (page: Page) => detail(page).getByRole('heading', { level: 2, name: 'CVE-1' });
const alert = (page: Page) => detail(page).getByRole('alert');

test.beforeEach(({ server }) => {
	server.allFindings.machines = [assessed('web-01')];
	server.allFindings.findings = [known('CVE-1')];
});

test('each change has its Machine, its state and its cause below its day', async ({
	page,
	server
}) => {
	const first = change('web-01', '2026-12-23T08:14:00.000000Z');
	server.allFindings.changes = [
		change('web-02', '2026-12-30T09:12:00.000000Z', {
			old_state: 'open',
			new_state: 'closed',
			cause: 'new_data',
			data_published_at: '2026-12-30T06:20:26.000000Z'
		}),
		change('web-03', '2026-12-30T08:30:00.000000Z', { old_state: 'open', new_state: null }),
		change('db-01', '2026-12-30T08:00:00.000000Z', { is_machine_removed: true }),
		first
	];
	await page.goto(PATH);
	await expect(detail(page).getByRole('heading', { level: 3 })).toHaveText([
		'30 December 2026',
		'23 December 2026'
	]);
	await expect(changes(page)).toHaveText([
		/^web-02\s+09:12\s+Closed\s+openssl\s+New Vulnerability Data, published on 30 Dec$/,
		/^web-03\s+08:30\s+No longer found\s+openssl\s+Outside Infra$/,
		/^db-01\s+removed\s+08:00\s+Open\s+openssl\s+Outside Infra$/,
		/^web-01\s+08:14\s+Open\s+openssl\s+Outside Infra$/
	]);
	// The page of a removed Machine does not exist any more.
	await expect(changes(page).nth(2).getByRole('link')).toHaveCount(0);
	await expect(changes(page).nth(3).getByRole('link')).toHaveAttribute(
		'href',
		`/machines/${first.machine_id}/findings`
	);
	await expectSeen(
		detail(page).getByText(/Neither “Closed” nor “No longer found” says that it is fixed/)
	);
	await expect(detail(page).getByRole('button', { name: 'Show more' })).toHaveCount(0);
});

test('another fix, severity or mark is a change, and the state is there only when it changed', async ({
	page,
	server
}) => {
	const data = { cause: 'new_data', data_published_at: '2026-12-30T06:20:26.000000Z' } as const;
	const worse = { old_severity: 'medium', new_severity: 'high' } as const;
	server.allFindings.changes = [
		change('web-01', '2026-12-30T11:12:00.000000Z', {
			old_state: 'open',
			old_fix: 'not_released',
			new_fix: 'available'
		}),
		change('web-01', '2026-12-30T10:12:00.000000Z', {
			old_state: 'open',
			new_state: 'restart_needed',
			old_is_exploited: true,
			new_is_exploited: false,
			...data
		}),
		change('web-01', '2026-12-30T09:12:00.000000Z', {
			old_state: 'open',
			old_is_exploited: false,
			new_is_exploited: true,
			...worse,
			...data
		})
	];
	await page.goto(PATH);
	const published = 'New Vulnerability Data, published on 30 Dec';
	await expect(changes(page)).toHaveText([
		/^web-01\s+11:12\s+Update available, before: Not released yet\s+openssl\s+Outside Infra$/,
		new RegExp(
			`^web-01\\s+10:12\\s+Restart needed\\s+No longer actively exploited\\s+openssl\\s+${published}$`
		),
		new RegExp(
			`^web-01\\s+09:12\\s+Severity: High, before Medium · Actively exploited now\\s+openssl\\s+${published}$`
		)
	]);
});

test('"Show more" adds the next changes, and a failure keeps the rows', async ({
	page,
	server
}) => {
	server.allFindings.changes = Array.from({ length: 30 }, (_, place) =>
		change(`web-${place + 1}`, `2026-12-30T${place < 20 ? '09' : '08'}:12:00.000000Z`)
	);
	await page.goto(PATH);
	await expect(changes(page)).toHaveCount(25);
	server.allFindings.changesAnswer = answers.databaseDown;
	await detail(page).getByRole('button', { name: 'Show more' }).click();
	await expect(alert(page)).toHaveText('Infra cannot show more changes.');
	await expect(changes(page)).toHaveCount(25);
	server.allFindings.changesAnswer = undefined;
	const again = detail(page).getByRole('button', { name: 'Try again' });
	await expect(again).toBeFocused();
	await page.keyboard.press('Enter');
	await expect(changes(page)).toHaveCount(30);
	await expect(alert(page)).toHaveCount(0);
	await expect(changes(page).nth(25)).toBeFocused();
	await expect(changes(page).nth(25)).toContainText('web-26');
	await expect(detail(page).getByRole('button')).toHaveCount(0);
	// The two pages have the same day, so there is one title.
	await expect(detail(page).getByRole('heading', { level: 3 })).toHaveCount(1);
});

test('an ID that no vulnerability can have has no change, and no failure', async ({
	page,
	server
}) => {
	server.allFindings.changesAnswer = refuse(refusals.noVulnerability);
	await page.goto('/findings/CVE%201/history');
	await expectSeen(detail(page).getByText('Infra has no change of this vulnerability.'));
	await expect(alert(page)).toHaveCount(0);
});

test('a CVE without a change says so, and a first answer that fails has "Try again"', async ({
	page,
	server
}) => {
	server.allFindings.changesAnswer = answers.databaseDown;
	await page.goto(PATH);
	await expect(alert(page)).toHaveText('Infra cannot show the History.');
	server.allFindings.changesAnswer = undefined;
	await detail(page).getByRole('button', { name: 'Try again' }).click();
	await expectSeen(detail(page).getByText('Infra has no change of this vulnerability.'));
	await expect(title(page)).toBeFocused();
});

// Browser tests: a Finding that is back says since when and why: in the list, in both tables of its CVE and on its Machine.
import type { Page } from '@playwright/test';
import { assessed, known, returned, risk } from './all-findings';
import { type Server, expect, expectSeen, test } from './built-interface';
import { assessment, finding, update } from './findings';
import { useServerClock } from './join-proofs';
import { machine, report } from './machines';

const list = (page: Page) => page.locator('section#list');
const rows = (page: Page) => list(page).getByRole('listitem');
const detail = (page: Page) => page.locator('main');
const ENDED = 'Back since 1 Mar: the accepted time ended.';
const NAMES = ['web-01', 'web-02', 'web-03', 'web-04', 'web-05'];

function plant(server: Server) {
	server.allFindings.machines = NAMES.map((name) => assessed(name));
	const ended = returned('time', '2026-03-01');
	server.allFindings.findings = [
		known('CVE-1', { on: NAMES, returned: { 'web-01': ended, 'web-02': ended } }),
		known('CVE-2', {
			severity: 'medium',
			on: NAMES.slice(0, 2),
			returned: { 'web-01': returned('exploited', '2026-03-05'), 'web-02': ended }
		}),
		known('CVE-3', { severity: 'low', on: ['web-01'] }),
		known('CVE-4', {
			severity: 'low',
			on: ['web-02'],
			accepted: { 'web-02': risk('Freeze', '2026-03-31') }
		})
	];
}

test('a row has the newest day with its reason, and for how many of its Machines', async ({
	page,
	server
}) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/findings');
	await expect(rows(page)).toHaveText([
		/CVE-1\s+Update available\s+Back since 1 Mar on 2 of 5 Machines: the accepted time ended\.\s+5 Machines$/,
		/CVE-2\s+Update available\s+Back since 5 Mar on 1 of 2 Machines: the CVE is actively exploited now\.\s+2 Machines$/,
		/CVE-3\s+Update available\s+1 Machine$/
	]);
	await page.goto('/findings?state=accepted');
	await expect(rows(page)).toHaveText([/CVE-4/]);
	await expect(rows(page)).not.toContainText('Back since');
});

test('both tables of the CVE say it for each Machine', async ({ page, server }) => {
	await useServerClock(page);
	plant(server);
	await page.goto('/findings/CVE-1');
	const first = detail(page).getByRole('list', { name: 'Machines' }).getByRole('listitem');
	await expect(first).toHaveCount(5);
	await expectSeen(first.filter({ hasText: 'web-01' }).getByText(ENDED));
	await expect(first.filter({ hasText: 'web-03' })).not.toContainText('Back since');
	await page.goto('/findings/CVE-1/machines');
	const row = (name: string) => detail(page).getByRole('row', { name: new RegExp(`^${name}`) });
	await expect(row('web-01')).toContainText(ENDED);
	await expect(row('web-03')).not.toContainText('Back since');
});

test('the Machine says it for its Finding, also below an update', async ({ page, server }) => {
	await useServerClock(page);
	const one = machine('web-01');
	server.machines.all = [one];
	server.machines.reports.set(one.id, report());
	server.machines.assessments.set(one.id, assessment({ finding_count: 2, update_count: 1 }));
	const back = finding('CVE-1', { returned_risk: returned('record_continued', '2026-03-09') });
	const { known: ofMachine } = server.machines;
	ofMachine.findings.set(one.id, { high: { openssl: [back, finding('CVE-2')] } });
	ofMachine.updates.set(one.id, {
		updates: [update('openssl', { finding_count: 1, findings: [back] })]
	});
	const words = 'Back since 9 Mar: this Machine has a new Agent.';
	await page.goto(`/machines/${one.id}/findings`);
	const items = detail(page).getByRole('list', { name: /^High/ }).getByRole('listitem');
	await expectSeen(items.first().getByText(words));
	await expect(items.last()).not.toContainText('Back since');
	await page.goto(`/machines/${one.id}/updates`);
	await expect(
		detail(page).getByRole('listitem').filter({ hasText: 'CVE-1' }).last()
	).toContainText(words);
});

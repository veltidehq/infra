// Browser tests: a Finding that new data closed: the CVE with its Machines, and the choice Closed on the tab of a Machine.
import type { Page } from '@playwright/test';
import { assessed, known } from './all-findings';
import { expect, expectSeen, test } from './built-interface';
import { assessment, closed, finding, findings, fixed } from './findings';
import { machine, report } from './machines';

const detail = (page: Page) => page.locator('main');
const row = (page: Page, name: string) =>
	detail(page).getByRole('row', { name: new RegExp(`^${name}`) });
const REASON = 'No longer applies: the Vulnerability Data changed';

test('the Machines of a CVE say why it is closed, and a link opens the closed ones', async ({
	page,
	server
}) => {
	const ended = {
		state: 'closed',
		fix: 'installed',
		since: '2026-12-28T08:14:00.000000Z'
	} as const;
	server.allFindings.machines = ['web-01', 'a-old', 'b-old', 'web-04'].map((name) =>
		assessed(name)
	);
	for (const place of [1, 2]) server.allFindings.machines[place]!.is_removed = true;
	server.allFindings.findings = [
		known('CVE-1', { ...ended, on: ['web-01'], closed_by: 'new_data' }),
		// Somebody removed this one after the data closed its Finding, so the reason stays.
		known('CVE-1', { ...ended, on: ['a-old'], closed_by: 'new_data' }),
		known('CVE-1', { ...ended, on: ['b-old'] }),
		known('CVE-1', { ...ended, on: ['web-04'], state: 'fixed', stopped_by: 'not_assessed' })
	];
	await page.goto('/findings/CVE-1/machines');
	for (const [name, chip, note] of [
		['web-01', 'Closed on 28 Dec', REASON],
		['a-old', 'Closed on 28 Dec', REASON],
		['b-old', 'Closed: Machine removed', ''],
		['web-04', 'Fixed on 28 Dec', 'Not confirmed: Infra does not assess the installed package']
	] as const) {
		const state = row(page, name).getByRole('cell').first();
		await expect(state).toHaveText(new RegExp(`^\\s*${chip}\\s*${note}\\s*$`));
	}
	const { id } = server.allFindings.machines[0]!;
	const path = `/machines/${id}/findings?findings=closed`;
	await expect(row(page, 'web-01').getByRole('link')).toHaveAttribute('href', path);
	await expect(row(page, 'a-old').getByRole('link')).toHaveCount(0);

	// The list By Machine opens the same list.
	await page.goto('/findings?state=closed&by=machine');
	const link = page.locator('section#list').getByRole('listitem').getByRole('link');
	await expect(link).toHaveAttribute('href', path);
});

test('the tab of a Machine has the choice Closed, and no number counts them', async ({
	page,
	server
}) => {
	const one = machine('web-01');
	server.machines.all = [one];
	server.machines.reports.set(one.id, report());
	server.machines.assessments.set(one.id, assessment({ finding_count: 1 }));
	const many = findings(11, { ...closed('CVE-9'), id: undefined });
	server.machines.known.findings.set(one.id, {
		high: {
			openssl: [finding('CVE-1'), closed('CVE-2')],
			linux: many.map((one, place) => ({ ...one, id: `CVE-2024-${place}` }))
		}
	});
	await page.goto(`/machines/${one.id}/findings`);
	const button = (name: string) => detail(page).getByRole('button', { name, exact: true });
	const items = detail(page).getByRole('list', { name: /^High/ }).getByRole('listitem');
	await expect(items).toHaveText([/CVE-1.*Open since 23 Dec/]);
	await expect(detail(page).getByRole('link', { name: 'Findings, 1', exact: true })).toBeVisible();
	await button('Closed 12').click();
	await expect(button('Closed 12')).toBeFocused();
	await expect(page).toHaveURL(`/machines/${one.id}/findings?findings=closed`);
	await expect(items.first()).toHaveText(new RegExp(`CVE-2.*Closed on 24 Dec 2025\\s+${REASON}`));
	await expectSeen(detail(page).getByText(/^New Vulnerability Data says .* This proves no fix\.$/));
	await button('linux · 11 Findings').click();
	await expect(items.nth(2)).toContainText(REASON);
	expect(server.machines.known.asked.at(-1)).toBe(
		'findings/page?source_package=linux&group=high&state=closed'
	);

	// The address opens it, also without one.
	server.machines.known.findings.set(one.id, { high: { openssl: [fixed('CVE-2')] } });
	await page.reload();
	await expect(button('Closed 0')).toHaveAttribute('aria-pressed', 'true');
	await expectSeen(
		detail(page).getByText('New Vulnerability Data closed no Finding of this Machine.')
	);
});

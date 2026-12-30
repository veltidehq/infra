// Browser tests: the tab Updates of a Machine, with holds, Findings, the age of the package lists, and what is not known.
import type { Page } from '@playwright/test';
import { type Server, answers, expect, expectSeen, test } from './built-interface';
import { assessment, finding, findings, update } from './findings';
import { machine, report } from './machines';

const detail = (page: Page) => page.locator('main');
const says = (page: Page, words: string) => detail(page).getByText(words, { exact: true });
const updates = (page: Page) =>
	detail(page).getByRole('list', { name: 'Updates' }).locator(':scope > li');

type Planted = Parameters<Server['machines']['known']['updates']['set']>[1];

async function open(page: Page, server: Server, planted: Planted) {
	const one = machine('web-01');
	server.machines.all = [one];
	server.machines.reports.set(one.id, report());
	const update_count = planted.updates === null ? null : (planted.updates?.length ?? 0);
	server.machines.assessments.set(one.id, assessment({ update_count }));
	server.machines.known.updates.set(one.id, planted);
	await page.goto(`/machines/${one.id}/updates`);
}

test('each update has its versions, its hold and its Findings', async ({ page, server }) => {
	const kernel = findings(30);
	server.machines.known.closed.set('linux-image-generic', kernel);
	await open(page, server, {
		updates: [
			update('linux-image-generic', { finding_count: 30, findings: null }),
			update('openssl', {
				is_held: true,
				installed_versions: ['3.0-1', '3.0-2'],
				offered_version: '3.0-3',
				finding_count: 1,
				findings: [finding('CVE-2024-9', { is_exploited: true })]
			}),
			update('bash'),
			update('docker-ce', { is_assessed: false })
		]
	});
	await expect(detail(page).getByRole('link', { name: 'Updates, 4', exact: true })).toHaveAttribute(
		'aria-current',
		'page'
	);
	await expect(updates(page)).toHaveCount(4);
	const [linux, openssl, bash, docker] = [0, 1, 2, 3].map((place) => updates(page).nth(place));
	for (const words of [
		'openssl amd64',
		'3.0-1, 3.0-2 to 3.0-3',
		'Blocked by a hold on the Machine',
		'Fixes 1 Finding',
		'CVE-2024-9',
		'High',
		'Actively exploited'
	])
		await expect(openssl!).toContainText(words);
	await expect(bash!).toContainText('Fixes no known Finding');
	await expect(bash!).not.toContainText('hold');
	await expect(docker!).toContainText('Not assessed: Infra does not know what this version fixes');
	await expect(docker!).not.toContainText('Fixes');
	await linux!.getByRole('button', { name: 'Fixes 30 Findings' }).click();
	const rows = linux!.getByRole('list', { name: 'Fixes 30 Findings' }).getByRole('listitem');
	await expect(rows).toHaveCount(25);
	await linux!.getByRole('button', { name: 'Show more' }).click();
	await expect(rows).toHaveCount(30);
	expect(server.machines.known.asked).toContain(
		'updates/findings?name=linux-image-generic&architecture=amd64'
	);
	// This version installs nothing.
	await expect(detail(page).getByRole('button', { name: /^Update/ })).toHaveCount(0);
});

test('old package lists have an amber line, and new ones only their time', async ({
	page,
	server
}) => {
	const lists_from = '2026-02-26T09:10:00.123456Z';
	await open(page, server, { updates: [], lists_from, are_lists_old: true });
	const old = says(
		page,
		'The newest package list on this Machine was published on 26 February 2026, 09:10. Newer versions are possibly missing here.'
	);
	await expectSeen(old);
	const colours = await old.evaluate((line) => {
		const probe = document.body.appendChild(document.createElement('i'));
		probe.style.color = 'var(--amber)';
		const amber = getComputedStyle(probe).color;
		probe.remove();
		return [getComputedStyle(line).color, amber];
	});
	expect(colours[0]).toBe(colours[1]);
	await expectSeen(says(page, 'The package sources of this Machine offer no newer version.'));
	await open(page, server, { updates: [], lists_from });
	await expectSeen(
		says(page, 'The newest package list on this Machine was published on 26 February 2026, 09:10.')
	);
	// For `dnf` and an older Agent, nobody knows this time.
	await open(page, server, { updates: [update('bash')] });
	await expect(updates(page)).toHaveCount(1);
	await expect(detail(page).getByText(/package list/)).toHaveCount(0);
});

test('updates that nobody knows are never an empty list', async ({ page, server }) => {
	await open(page, server, { updates: null, missing: 'no_package_lists' });
	await expectSeen(
		detail(page).getByText(
			/^Infra does not know the offered updates: this Machine does not have all package lists/
		)
	);
	await expect(detail(page).getByRole('link', { name: 'Updates', exact: true })).toBeVisible();
	await expect(detail(page).getByText(/no newer version/)).toHaveCount(0);
	server.machines.known.answer = answers.badGateway;
	await page.reload();
	await expect(detail(page).getByRole('alert')).toHaveText('Infra cannot show the updates.');
});

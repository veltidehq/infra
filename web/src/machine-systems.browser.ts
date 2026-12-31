// Browser tests: the page of a Machine with an rpm system, and why Infra cannot update a system.
import type { Locator, Page } from '@playwright/test';
import { type Server, expect, expectSeen, test } from './built-interface';
import { type Report, installed, machine, report } from './machines';

const CANNOT_UPDATE = 'Infra can read this system but cannot update it.';

const detail = (page: Page) => page.locator('main');
const fact = (page: Page, name: string) =>
	detail(page)
		.locator('dt')
		.filter({ hasText: new RegExp(`^${name}$`) })
		.locator('xpath=following-sibling::dd[1]');

async function open(page: Page, server: Server, last?: Report) {
	const one = machine('db-01');
	server.machines.all = [one];
	if (last) server.machines.reports.set(one.id, last);
	await page.goto(`/machines/${one.id}`);
}

const rocky = { id: 'rocky', version: '9.9', name: 'Rocky Linux 9.9 (Blue Onyx)' };
const system = { ...rocky, architecture: 'x86_64', is_image_based: false };
const origins = ['Rocky Enterprise Software Foundation'];

test('a package has its epoch, its module stream and its hold', async ({ page, server }) => {
	const packages = [
		installed('nginx-filesystem', {
			version: '1:1.24.0-5.el9',
			offered_version: '1:1.24.0-6.el9',
			architecture: 'noarch',
			source: 'nginx',
			module_stream: 'nginx:1.24',
			origins,
			is_held: true
		}),
		installed('epel-tools', { origins: ['Fedora Project'], not_assessed: 'other_source' })
	];
	await open(page, server, report({ system, packages }));
	const rows = detail(page).getByRole('table', { name: 'Packages' }).locator('tbody tr');
	await expect(rows.first().locator('th, td')).toHaveText([
		'nginx-filesystem',
		'1:1.24.0-5.el9',
		'1:1.24.0-6.el9',
		'noarch',
		'nginx',
		'Rocky Enterprise Software Foundation',
		'Held. Module nginx:1.24'
	]);
	await expect(rows.last().locator('td').last()).toHaveText(
		'Not assessed: from another repository'
	);
	await expect(detail(page).getByText(CANNOT_UPDATE)).toHaveCount(0);
	await expect(fact(page, 'Repository version')).toHaveCount(0);
});

test('the repository version of Amazon Linux is locked or not', async ({ page, server }) => {
	const amazon = { id: 'amzn', version: '2023', name: 'Amazon Linux 2023.12.20261219' };
	for (const [repository_version, words] of [
		['2023.12.20261219', 'Locked to 2023.12.20261219'],
		['latest', 'Not locked']
	] as const) {
		await open(page, server, report({ system: { ...system, ...amazon }, repository_version }));
		await expect(fact(page, 'Repository version')).toHaveText(words);
	}
});

test('a system that Infra cannot update has the reason', async ({ page, server }) => {
	for (const [cannot_update, reason] of [
		['image_based', 'It is image-based.'],
		['unsupported_system', 'Infra does not support it.']
	] as const) {
		const is_image_based = cannot_update === 'image_based';
		const last = report({ system: { ...system, is_image_based }, cannot_update });
		await open(page, server, last);
		const sentence = `${CANNOT_UPDATE} ${reason}`;
		await expectSeen(detail(page).getByText(sentence, { exact: true }));
		await expect(detail(page).getByRole('table', { name: 'Packages' })).toHaveCount(1);
	}
	// Before the first report, nobody knows the system.
	await open(page, server);
	await expectSeen(detail(page).getByText(/^There is no report yet\./));
	await expect(detail(page).getByText(CANNOT_UPDATE)).toHaveCount(0);
});

/** The tables before it can fill the window, so a person scrolls to it. */
async function seeBelow(sentence: Locator) {
	await sentence.evaluate((one) => one.scrollIntoView({ block: 'center' }));
	await expectSeen(sentence);
}

test('without package lists, only the offered versions of an rpm are unknown', async ({
	page,
	server
}) => {
	const gaps: Report['gaps'] = [{ part: 'updates', reason: 'no_package_lists' }];
	await open(page, server, report({ system, gaps, packages: [installed('bash', { origins })] }));
	const sentence =
		'Infra does not know the offered versions and the excluded packages: this Machine does not have all package lists, so run apt-get update or dnf makecache on it.';
	await seeBelow(detail(page).getByText(sentence, { exact: true }));

	// The Agent reads the packages of Fedora, and not its version of dnf.
	const fedora: Report['gaps'] = [{ part: 'updates', reason: 'unsupported_system' }];
	const packages = [installed('bash', { origins })];
	await open(page, server, report({ system, gaps: fedora, packages }));
	const other =
		'Infra does not know the offered versions and the excluded packages: the Agent cannot read them on this system.';
	await seeBelow(detail(page).getByText(other, { exact: true }));
});

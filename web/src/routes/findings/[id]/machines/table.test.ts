// Tests of the order of the table of Machines, and of the versions in one cell.
import { expect, test } from 'vitest';
import type { AffectedMachine } from '#lib/api/client.js';
import { COLUMNS, FIRST_ORDER, hasOthers, sorted, versionsOf } from './table';

const installed = (name: string, version: string) => ({ name, version, architecture: 'amd64' });
const machine = (name: string, change: Partial<AffectedMachine> = {}): AffectedMachine => ({
	id: name,
	name,
	system: 'ubuntu',
	release: '24.04',
	state: 'open',
	since: '2026-12-23T08:14:00.000000Z',
	is_removed: false,
	came_back: false,
	confirmation: null,
	closed_by: null,
	fix: 'available',
	installed: [installed('openssl', '1')],
	removed_packages: [],
	offered_versions: ['2'],
	restart: null,
	old_versions: [],
	accepted_risk: null,
	returned_risk: null,
	...change
});
const names = (machines: AffectedMachine[]) => machines.map(({ name }) => name).join(' ');

test('each column sorts in both directions', () => {
	const machines = [
		machine('web-10', {
			since: '2026-12-01T08:14:00.000000Z',
			installed: [installed('openssl', '3.0.13-0ubuntu3')],
			offered_versions: ['3.0.13-0ubuntu3.10'],
			fix: 'refused'
		}),
		machine('web-9', {
			installed: [installed('openssl', '3.0.2-0ubuntu1')],
			offered_versions: ['3.0.13-0ubuntu3.7'],
			fix: 'held'
		}),
		machine('web-100', {
			since: '2025-12-24T08:14:00.000000Z',
			installed: [installed('openssl', '10')],
			offered_versions: ['1'],
			fix: 'available'
		})
	];
	const expected = {
		name: 'web-9 web-10 web-100',
		state: 'web-100 web-10 web-9',
		// By the numbers, and not by the signs.
		installed: 'web-9 web-10 web-100',
		offered: 'web-100 web-9 web-10',
		// In the order of the six words.
		fix: 'web-100 web-9 web-10'
	};
	for (const column of COLUMNS) {
		expect(names(sorted(machines, { column, isDescending: false })), column).toBe(expected[column]);
		const other = expected[column].split(' ').reverse().join(' ');
		expect(names(sorted(machines, { column, isDescending: true })), column).toBe(other);
	}
});

test('a row without a value is last in both directions, and the names decide a tie', () => {
	const machines = [
		machine('b', { offered_versions: null }),
		machine('d'),
		machine('a', { offered_versions: [] }),
		machine('c'),
		machine('e', { offered_versions: ['3'] })
	];
	const of = (isDescending: boolean) =>
		names(sorted(machines, { column: 'offered', isDescending }));
	expect(of(false)).toBe('c d e a b');
	expect(of(true)).toBe('e c d a b');
});

test('a Machine that needs a restart comes after each date, and it has the first fix', () => {
	const machines = [
		machine('a', { state: 'restart_needed', fix: 'installed' }),
		machine('b'),
		machine('c', { fix: 'held' })
	];
	expect(names(sorted(machines, { column: 'state', isDescending: false }))).toBe('b c a');
	expect(names(sorted(machines, { column: 'state', isDescending: true }))).toBe('a b c');
	expect(names(sorted(machines, { column: 'fix', isDescending: false }))).toBe('a b c');
});

test('five fixed Machines never hide the open one', () => {
	const ended = (name: string, state: AffectedMachine['state']) =>
		machine(name, { state, fix: null });
	const machines = [
		ended('a', 'closed'),
		ended('b', 'confirmed'),
		ended('c', 'fixed'),
		ended('d', 'fixed'),
		machine('e', { state: 'restart_needed', fix: 'installed' }),
		machine('g'),
		machine('f', { since: '2026-12-24T08:14:00.000000Z' })
	];
	expect(names(sorted(machines, FIRST_ORDER))).toBe('f g e c d b a');
	expect(names(sorted(machines, { column: 'state', isDescending: false }))).toBe('g f e c d b a');
	// Without a fix, a row is last in both directions.
	for (const isDescending of [false, true])
		expect(names(sorted(machines, { column: 'fix', isDescending }))).toMatch(/a b c d$/);
});

test('packages with the same version are one version', () => {
	const openssl = [installed('openssl', '3.0'), installed('libssl3t64', '3.0')];
	expect(versionsOf(openssl)).toEqual([{ version: '3.0', packages: ['libssl3t64', 'openssl'] }]);
	const kernels = [
		installed('linux-aws', '6.10'),
		installed('linux', '6.9'),
		installed('linux', '6.9')
	];
	expect(versionsOf(kernels)).toEqual([
		{ version: '6.9', packages: ['linux'] },
		{ version: '6.10', packages: ['linux-aws'] }
	]);
});

test('only another set of Machines is a change of the table', () => {
	const [one, two, three] = [machine('one'), machine('two'), machine('three')];
	expect(hasOthers([one, two], [two, { ...one, fix: 'held' }])).toBe(false);
	for (const latest of [[one], [one, two, three], [one, three]])
		expect(hasOthers([one, two], latest), names(latest)).toBe(true);
});

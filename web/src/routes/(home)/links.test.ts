// Tests of the addresses that Home reads and writes.
import { expect, test } from 'vitest';
import { isPossible, linkTo, lists, readChoice } from './links';

const read = (query: string) => readChoice(new URLSearchParams(query));
const MACHINE = '019b5000-0000-7000-8000-202603100912';

test('the address names one CVE or one Machine', () => {
	expect(read('')).toBeUndefined();
	expect(read('cve=')).toBeUndefined();
	expect(read('cve=CVE-1&machine=x')).toEqual({ kind: 'cve', id: 'CVE-1' });
	for (const choice of [
		{ kind: 'cve', id: 'CVE-2024-1' },
		{ kind: 'machine', id: MACHINE }
	] as const)
		expect(read(linkTo(choice).query)).toEqual(choice);
});

test('an ID with other signs opens nothing', () => {
	for (const id of ['CVE-2024-1', 'ALAS2023-2024-1', 'RHSA-2024:1'])
		expect(isPossible({ kind: 'cve', id }), id).toBe(true);
	for (const id of ['../machines', '[id]', 'CVE 1', '-1', 'a'.repeat(101)])
		expect(isPossible({ kind: 'cve', id }), id).toBe(false);
	expect(isPossible({ kind: 'machine', id: MACHINE })).toBe(true);
	expect(isPossible({ kind: 'machine', id: 'web-01' })).toBe(false);
});

test('each list has the address of the table in EXPERIENCE.md', () => {
	expect(lists.mainList).toEqual({ path: 'findings', query: '' });
	expect(lists.needsAttention.query).toBe('state=needs-attention');
	expect(lists.exploited.query).toBe('exploited=yes');
	expect(lists.accepted.query).toBe('state=accepted');
	expect(lists.withSeverity('high').query).toBe('severity=high');
	expect(lists.machines('not-reporting').query).toBe('state=not-reporting');
});

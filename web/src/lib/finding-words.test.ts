// Tests of the words that Infra makes from numbers on the page Findings.
import { expect, test } from 'vitest';
import { browseWords, findingWords, stepsInWords, systemInWords } from './finding-words';

const fixes = (change: object) => ({
	installed: 0,
	available: 0,
	held: 0,
	not_in_sources: 0,
	not_released: 0,
	refused: 0,
	...change
});

test('the next step of most Machines is first, and then each exception with its number', () => {
	for (const [numbers, words] of [
		[{ available: 41, held: 3 }, 'Update available · 3 blocked by a hold'],
		[
			{ available: 2, held: 1, refused: 1200 },
			'The vendor will not fix this · 2 with an update · 1 blocked by a hold'
		],
		[{ not_released: 1 }, 'Not released yet'],
		[{ installed: 3 }, 'Restart needed'],
		[{ available: 5, installed: 3 }, 'Update available · 3 need a restart'],
		[{ held: 2, installed: 1 }, 'Blocked by a hold on the Machine · 1 needs a restart'],
		// The first of the six words decides a tie.
		[{ available: 2, installed: 2 }, 'Restart needed · 2 with an update'],
		[
			{ not_in_sources: 5, not_released: 5 },
			"Not in the Machine's package sources · 5 not released yet"
		],
		[
			{ held: 9, not_in_sources: 3 },
			'Blocked by a hold on the Machine · 3 not in the package sources'
		],
		[
			{ held: 2000, refused: 1000 },
			'Blocked by a hold on the Machine · 1,000 that the vendor will not fix'
		]
	] as const)
		expect(stepsInWords(fixes(numbers))).toBe(words);
});

test('more than 3 packages are a number', () => {
	expect(browseWords.packages(['linux', 'kernel', 'linux-aws'])).toBe('linux, kernel, linux-aws');
	const names = ['linux', 'kernel', 'linux-aws', 'a', 'b', 'c', 'd'];
	expect(browseWords.packages(names)).toBe('linux, kernel, linux-aws and 4 more');
});

test('one thing has its own word, and a large number has a comma', () => {
	const numbers = (vulnerabilities: number, machines: number, need_attention: number) =>
		browseWords.numbers({ vulnerabilities, machines, need_attention });
	expect(numbers(412, 48, 3)).toBe('412 vulnerabilities on 48 Machines. 3 need attention.');
	expect(numbers(1, 1, 1)).toBe('1 vulnerability on 1 Machine. 1 needs attention.');
	expect(numbers(21651, 1000, 0)).toBe(
		'21,651 vulnerabilities on 1,000 Machines. None needs attention.'
	);
	expect(browseWords.collapsed(11, fixes({ available: 9, held: 2 }))).toBe(
		'11 vulnerabilities · an update fixes 9'
	);
	expect(browseWords.collapsed(11, fixes({ available: 11 }))).toContain('an update fixes all');
	expect(browseWords.collapsed(11, fixes({ held: 11 }))).toBe('11 vulnerabilities');
	expect(browseWords.collapsed(12, fixes({ installed: 12 }))).toBe(
		'12 vulnerabilities · 12 need a restart'
	);
	expect(findingWords.collapsed(15, fixes({ available: 3, installed: 12 }))).toBe(
		'15 Findings · an update fixes 3 · 12 need a restart'
	);
	expect(browseWords.notAssessed(2)).toContain('2 Machines are not assessed. Their');
});

test('a system has the name of its vendor, and an unknown one keeps its own', () => {
	expect(systemInWords('rocky', '9')).toBe('Rocky Linux 9');
	expect(systemInWords('later', '1')).toBe('later 1');
});

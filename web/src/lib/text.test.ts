// Tests that the page names the program as the image has it, and of the time since a report.
import { expect, test, vi } from 'vitest';
import dockerfile from '../../../deploy/Dockerfile?raw';
import { agoInWords, shortDayInWords, text } from './text';

test('the Compose command starts the program of the image', () => {
	const program = /^ENTRYPOINT \["([^"]+)"\]$/m.exec(dockerfile)?.[1];
	expect(program).toBeDefined();
	expect(text.noPassword.composeCommand).toContain(` exec server ${program} set-password`);
});

test('the time since a report is rounded down', () => {
	const [minute, hour] = [60, 3600];
	const said = [0, 59, minute, hour - 1, hour, 3 * hour - 1, 48 * hour - 1, 48 * hour, 95 * hour];
	expect(said.map(agoInWords)).toEqual([
		'less than 1 min ago',
		'less than 1 min ago',
		'1 min ago',
		'59 min ago',
		'1 h ago',
		'2 h ago',
		'47 h ago',
		'2 days ago',
		'3 days ago'
	]);
});

test('a day has its year only when it is long ago', () => {
	vi.useFakeTimers({ now: new Date('2026-03-10T09:12:00Z') });
	expect(shortDayInWords('2025-12-23T12:00:00.123456Z')).toBe('23 Dec');
	expect(shortDayInWords('2024-12-23T12:00:00.123456Z')).toBe('23 Dec 2024');
	vi.useRealTimers();
});

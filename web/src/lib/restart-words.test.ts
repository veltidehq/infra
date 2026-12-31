// Tests of the sentences about what must restart.
import { expect, test } from 'vitest';
import { missingPartInWords } from './report-words';
import { type Restart, hasSystemd, restartInWords } from './restart-words';

const restart = (
	needs: Restart['needs'],
	services: string[] = [],
	others: string[] = []
): Restart => ({ needs, services, others, is_old_kernel: false });

test('each need has its sentence with the names', () => {
	for (const [one, words] of [
		[restart('service_restart', ['nginx']), 'Restart nginx'],
		[restart('service_restart', ['nginx', 'php-fpm']), 'Restart nginx and php-fpm'],
		[restart('service_restart', ['a', 'b', 'c']), 'Restart a, b and c'],
		[
			restart('service_restart', ['cron', 'nginx', 'php-fpm', 'sshd', 'zed']),
			'Restart cron, nginx, php-fpm and 2 more'
		],
		[
			restart('no_safe_restart', ['nginx'], ['qemu-kvm']),
			'Restart nginx. Infra cannot restart qemu-kvm safely. Reboot, or restart it yourself'
		],
		[
			restart('no_safe_restart', [], ['libvirtd']),
			'Infra cannot restart libvirtd safely. Reboot, or restart it yourself'
		],
		[
			restart('no_safe_restart', [], ['dbus', 'docker']),
			'Infra cannot restart dbus and docker safely. Reboot, or restart them yourself'
		],
		[
			restart('reboot', ['cron', 'sshd', 'udev'], ['dbus', 'user@0']),
			'Reboot: cron, dbus, sshd and 2 more still use the old version'
		],
		[restart('reboot', [], ['dbus']), 'Reboot: dbus still uses the old version'],
		[restart('unknown'), 'Infra does not know which processes still use the old version']
	] as const)
		expect(restartInWords(one)).toBe(words);
});

test('the old kernel comes before each old version, because a reboot ends all of them', () => {
	const kernel = { ...restart('reboot', ['nginx'], ['dbus']), is_old_kernel: true };
	for (const hasAll of [false, true])
		expect(restartInWords(kernel, hasAll)).toBe('Reboot: the old kernel still runs');
});

test('one place has all names', () => {
	const many = restart('no_safe_restart', ['a', 'b', 'c', 'd'], ['e', 'f', 'g', 'h']);
	expect(restartInWords(many, true)).toBe(
		'Restart a, b, c and d. Infra cannot restart e, f, g and h safely. Reboot, or restart them yourself'
	);
});

test('only systemd itself has a command of its own', () => {
	expect(hasSystemd([{ restart: restart('service_restart', ['nginx', 'systemd']) }])).toBe(true);
	expect(
		hasSystemd([{ restart: restart('no_safe_restart', ['systemd-logind'], ['systemd']) }])
	).toBe(false);
	expect(hasSystemd([])).toBe(false);
});

test('an older Agent is a reason of its own only for the old versions', () => {
	expect(missingPartInWords('old_versions', 'other')).toContain('is too old for it');
	expect(missingPartInWords('old_versions', 'failed')).toBe(
		'Infra does not know which processes use an old version: a program on this Machine failed.'
	);
	expect(missingPartInWords('snaps', 'other')).toContain('a newer Agent gave a reason');
});

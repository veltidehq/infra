// The words for an old version that a process still uses, and for what must restart. The names are text of a Machine.
import type { components } from './api/generated/schema.js';
import { countInWords } from './report-words.js';

export type Restart = components['schemas']['Restart'];

const MOST_NAMES = 3;

/** "nginx and php-fpm", or "cron, nginx, php-fpm and 2 more". */
function namesInWords(names: string[], hasAll: boolean): string {
	const rest = names.length - MOST_NAMES;
	if (rest > 0 && !hasAll)
		return `${names.slice(0, MOST_NAMES).join(', ')} and ${countInWords(rest)} more`;
	return names.length > 1 ? `${names.slice(0, -1).join(', ')} and ${names.at(-1)}` : names.join();
}

/** What a person must do. The Server decided it, and this only says it. `hasAll`: with each name, for the one place that has them all. */
export function restartInWords(
	{ needs, services, others, is_old_kernel }: Restart,
	hasAll = false
): string {
	// A reboot also ends each other use, so the names say nothing more.
	if (is_old_kernel) return 'Reboot: the old kernel still runs';
	if (needs === 'unknown') return 'Infra does not know which processes still use the old version';
	const restart = services.length ? `Restart ${namesInWords(services, hasAll)}` : '';
	if (needs === 'service_restart') return restart;
	if (needs === 'reboot') {
		const all = [...new Set([...services, ...others])].sort();
		return `Reboot: ${namesInWords(all, hasAll)} still ${all.length === 1 ? 'uses' : 'use'} the old version`;
	}
	const them = others.length === 1 ? 'it' : 'them';
	const byHand = `Infra cannot restart ${namesInWords(others, hasAll)} safely. Reboot, or restart ${them} yourself`;
	return restart ? `${restart}. ${byHand}` : byHand;
}

export const needRestart = (count: number): string =>
	count === 1 ? '1 needs a restart' : `${countInWords(count)} need a restart`;

export const restartWords = {
	state: 'Restart needed',
	stillInUse: 'Still in use:',
	/** The table on the Overview of a Machine. */
	table: {
		title: 'Old versions in use',
		columns: ['Package', 'Old version', 'What to do'],
		unknownVersion: 'Not known',
		none: 'No process uses an old version of an installed package.',
		systemd:
			'The command systemctl daemon-reexec restarts systemd itself, and no service stops for it.'
	}
};

/** The name that the Server gives to the first process of a Machine. */
const SYSTEMD = 'systemd';
export const hasSystemd = (all: { restart: Restart }[]): boolean =>
	all.some(({ restart }) => restart.services.includes(SYSTEMD));

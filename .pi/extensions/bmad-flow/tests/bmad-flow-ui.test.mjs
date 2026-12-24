// BMAD loop UI: the footer status, the panel above the editor, the terminal title and the working message.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';

const EXT = '../extensions/bmad-orchestrator';
const { renderLoop, stagesOf } = await import(`${EXT}/ui.ts`);
const { default: extension } = await import(`${EXT}/index.ts`);

const CONFIG = { highRiskStories: ['1.3'], maxLaunchesPerStory: 12, unattended: true, maxNudgesPerStage: 3, stopAtEpicEnd: true };
const story = (key, fields = {}) => ({
	key,
	id: key.split('-').slice(0, 2).join('.'),
	epic: key.split('-')[0],
	sprintStatus: 'backlog',
	specPath: `spec-${key}.md`,
	highRisk: false,
	atddDone: false,
	...fields,
});
const STORIES = [
	story('1-3-sign-in', { sprintStatus: 'done', highRisk: true }),
	story('1-9-banned-pattern-guards', { sprintStatus: 'review', title: 'Story 1.9: Banned-pattern guards' }),
	story('2-1-ledger', { highRisk: true }),
];
const RUNNING = {
	active: true,
	storyKey: '1-9-banned-pattern-guards',
	stage: 'close',
	launches: 2,
	nudges: 1,
	sessionFile: 'stage-2',
	startedAt: '2026-12-04T12:33:00Z',
	updatedAt: '',
};
const NEXT = { kind: 'run', story: STORIES[1], stage: 'close', prompt: '', reason: 'Build and review are complete.' };

const view = (loop, fields = {}) => ({
	loop,
	step: NEXT,
	stories: STORIES,
	config: CONFIG,
	model: 'anthropic/claude-opus-5-6',
	thisSession: true,
	project: 'armoury',
	...fields,
});

test('a running loop shows its story, epic progress, stages, counts and session in the panel', () => {
	const shown = renderLoop(view(RUNNING), { pinned: false, titleSet: false });
	assert.equal(shown.status, '◆ BMAD 1.9 close · 2/12');
	assert.equal(shown.title, 'π - ▶ BMAD 1.9 close - armoury');
	assert.equal(shown.working, 'BMAD 1.9 close: working');
	const [header, title, stages, facts, hint] = shown.panel;
	assert.match(header, /^● BMAD loop running unattended {2}│ {2}epic 1 █{5}░{5} 1\/2 done$/);
	assert.equal(title, 'Story 1.9  Banned-pattern guards  normal risk');
	assert.equal(stages, 'Stages  ✓ build › ● close');
	assert.match(facts, /^model claude-opus-5-6 · launch 2\/12 · continue messages 1\/3 · since \d\d:\d\d$/);
	assert.match(hint, /^This session runs the stage\./);

	const elsewhere = renderLoop(view({ ...RUNNING, kickoffPending: true }, { thisSession: false }), { pinned: false, titleSet: false });
	assert.match(elsewhere.panel[0], /BMAD loop starting/);
	assert.match(elsewhere.panel.at(-1), /^Another session runs the stage\./);
	assert.equal(elsewhere.working, undefined, 'only the stage session shows the working message');
});

test('a stopped loop shows a short status, and its panel only when /bmad-status pins it', () => {
	const idle = { active: false, launches: 2, updatedAt: '' };
	const quiet = renderLoop(view(idle), { pinned: false, titleSet: false });
	assert.deepEqual(quiet, { status: '◇ BMAD off · next 1.9 close' });

	const pinned = renderLoop(view(idle), { pinned: true, titleSet: true });
	assert.equal(pinned.title, 'π - armoury', 'the title that the loop set is restored');
	assert.match(pinned.panel[0], /^○ BMAD loop off unattended/);
	assert.equal(pinned.panel[2], 'Stages  ✓ build › ▷ close');
	assert.equal(pinned.panel[3], 'model claude-opus-5-6', 'no run counts while the loop is off');
	assert.match(pinned.panel.at(-1), /^Next: Build and review are complete\. \/bmad-loop starts it\./);

	const done = renderLoop(view(idle, { step: { kind: 'stop', reason: 'No open story.' } }), { pinned: true, titleSet: false });
	assert.equal(done.status, '◇ BMAD off · next none');
	assert.deepEqual(done.panel.slice(1), ['Nothing to run: No open story.']);
});

test('a high-risk story shows all six stages; a story title falls back to its key', () => {
	assert.deepEqual(stagesOf(STORIES[2]), ['plan', 'atdd', 'build', 'review', 'test-review', 'close']);
	assert.deepEqual(stagesOf(STORIES[1]), ['build', 'close']);
	const shown = renderLoop(view({ ...RUNNING, storyKey: '2-1-ledger', stage: 'build' }), { pinned: false, titleSet: false });
	assert.equal(shown.panel[1], 'Story 2.1  ledger  high risk');
	assert.equal(shown.panel[2], 'Stages  ✓ plan › ✓ atdd › ● build › ○ review › ○ test-review › ○ close');
	assert.match(shown.panel[0], /epic 2 ░{10} 0\/1 done/);
	// The epic trace runs on the last story of the epic and shows after its close.
	const trace = renderLoop(view({ ...RUNNING, storyKey: '2-1-ledger', stage: 'trace' }), { pinned: false, titleSet: false });
	assert.equal(trace.panel[2], 'Stages  ✓ plan › ✓ atdd › ✓ build › ✓ review › ✓ test-review › ✓ close › ● trace');
});

test('the extension shows the loop in the Pi UI at session start and /bmad-status toggles the panel', async (t) => {
	const root = mkdtempSync(join(tmpdir(), 'bmad-flow-ui-'));
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const write = (path, text) => (mkdirSync(dirname(join(root, path)), { recursive: true }), writeFileSync(join(root, path), text));
	write('_bmad/_config/manifest.yaml', 'modules: []\n');
	write('.pi/extensions/bmad-flow/flow.json', '{}');
	write('_bmad-output/implementation-artifacts/sprint-status.yaml', 'development_status:\n  1-5-tokens: backlog\n');
	const origin = process.cwd();
	process.chdir(root);
	t.after(() => process.chdir(origin));

	const pi = { handlers: {}, commands: {} };
	pi.on = (name, handler) => (pi.handlers[name] = handler);
	pi.registerCommand = (name, options) => (pi.commands[name] = options.handler);
	pi.registerTool = () => {};
	extension(pi);
	const ui = { status: [], widget: [], notes: [] };
	const ctx = {
		hasUI: true,
		ui: {
			notify: (message) => ui.notes.push(message),
			setStatus: (key, text) => ui.status.push([key, text]),
			setWidget: (key, lines) => ui.widget.push([key, lines]),
			setTitle: () => {},
			setWorkingMessage: () => {},
		},
		sessionManager: { getSessionFile: () => 'main' },
	};

	await pi.handlers.session_start({}, ctx);
	assert.deepEqual(ui.status.at(-1), ['bmad', '◇ BMAD off · next 1.5 build']);
	assert.deepEqual(ui.widget.at(-1), ['bmad', undefined]);

	await pi.commands['bmad-status']('', ctx);
	assert.match(ui.widget.at(-1)[1][2], /^Stages {2}▷ build › ○ close$/);
	assert.match(ui.notes.at(-1), /^BMAD loop off\. Next: story 1\.5 build\./);
	await pi.commands['bmad-status']('', ctx);
	assert.deepEqual(ui.widget.at(-1), ['bmad', undefined], 'a second /bmad-status hides the panel');
});

// Shared setup of the BMAD loop tests: a project folder with sprint status and specs, a stub Pi and a stub context.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

export const EXT = '../extensions/bmad-orchestrator';
export const NORMAL = '1-5-design-tokens';
export const RISKY = '1-3-sign-in';
export const OPUS = { provider: 'anthropic', id: 'claude-opus-5-6' };
export const FABLE = { provider: 'anthropic', id: 'claude-fable-5-2' };
export const SPEC_DIR = '_bmad-output/implementation-artifacts';

export function write(root, path, text) {
	mkdirSync(dirname(join(root, path)), { recursive: true });
	writeFileSync(join(root, path), text);
}

// A project with the given sprint statuses, spec frontmatter per story, ATDD checklists and flow settings.
export function project(t, { stories, specs = {}, atdd = [], flow = {} }) {
	const root = mkdtempSync(join(tmpdir(), 'bmad-flow-'));
	t.after(() => rmSync(root, { recursive: true, force: true }));
	write(root, '_bmad/_config/manifest.yaml', 'modules: []\n');
	write(root, '.pi/extensions/bmad-flow/flow.json', JSON.stringify({ highRiskStories: ['1.3'], cleanBelowGiB: 0, stopBelowGiB: 0, ...flow }));
	const lines = Object.entries(stories).map(([key, status]) => `  ${key}: ${status}`);
	write(root, `${SPEC_DIR}/sprint-status.yaml`, `story_location: ${SPEC_DIR}\ndevelopment_status:\n  epic-1: in-progress\n${lines.join('\n')}\n`);
	for (const [key, fields] of Object.entries(specs)) spec(root, key, fields);
	for (const key of atdd) write(root, `_bmad-output/test-artifacts/atdd-checklist-${key}.md`, '# ATDD\n');
	return root;
}

export function spec(root, key, fields) {
	const frontmatter = Object.entries(fields).map(([name, value]) => `${name}: '${value}'`);
	write(root, `${SPEC_DIR}/spec-${key}.md`, `---\n${frontmatter.join('\n')}\n---\n\n# Spec\n`);
}

// A stub Pi: records what the extension registers, sends and sets.
export function stubPi() {
	const pi = { handlers: {}, commands: {}, tools: {}, sent: [], models: [], names: [], thinking: 'low' };
	pi.on = (name, handler) => (pi.handlers[name] = handler);
	pi.registerCommand = (name, options) => (pi.commands[name] = options.handler);
	pi.registerTool = (tool) => (pi.tools[tool.name] = tool);
	pi.sendUserMessage = (text, options) => pi.sent.push([text, options]);
	pi.setModel = async (model) => (pi.models.push(`${model.provider}/${model.id}`), true);
	pi.getThinkingLevel = () => pi.thinking;
	pi.setThinkingLevel = (level) => (pi.thinking = level);
	pi.setSessionName = (name) => pi.names.push(name);
	return pi;
}

// A stub context for the session `file`. `newSession` hands a context for `nextFile` to `withSession`.
export function stubCtx(file, { model = OPUS, available = [OPUS, FABLE], nextFile, kickoffs = [], notes = [], aborts = [] } = {}) {
	const ctx = {
		hasUI: true,
		abort: () => aborts.push(file),
		model,
		ui: {
			notify: (message, level) => notes.push([level, message]),
			setStatus: () => {},
			setWidget: () => {},
			setTitle: () => {},
			setWorkingMessage: () => {},
		},
		modelRegistry: { getAvailable: () => available },
		sessionManager: { getSessionFile: () => file },
		waitForIdle: async () => {},
		newSession: async ({ withSession }) => {
			const replaced = stubCtx(nextFile, { notes });
			replaced.sendUserMessage = async (text, options) => kickoffs.push([text, options]);
			await withSession(replaced);
			return { cancelled: false };
		},
	};
	return ctx;
}

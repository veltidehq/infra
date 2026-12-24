// Each check must name a planted mistake and accept the correct form.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const ci = readFileSync(join(here, '../../.github/workflows/ci.yml'), 'utf8');

function check(step, files) {
	const root = mkdtempSync(join(tmpdir(), 'infra-check-'));
	try {
		for (const [path, text] of Object.entries(files)) {
			mkdirSync(dirname(join(root, path)), { recursive: true });
			writeFileSync(join(root, path), text);
		}
		if (step === 'secrets') cpSync(join(here, '../../.gitleaks.toml'), join(root, '.gitleaks.toml'));
		const { status, stdout, stderr } = spawnSync(join(here, step), [root], { encoding: 'utf8' });
		return { status, output: stdout + stderr };
	} finally {
		rmSync(root, { recursive: true, force: true });
	}
}

const refuses = (step, files, message) => {
	const { status, output } = check(step, files);
	assert.equal(status, 1, output);
	assert.match(output, message);
};
const accepts = (step, files) => {
	const { status, output } = check(step, files);
	assert.equal(status, 0, output);
};
const rust = (path, text) => ({ [`server/src/${path}`]: text });

test('structure refuses a call that the architecture does not allow', () => {
	refuses('structure', rust('tags/mod.rs', 'use crate::actions::Plan;'), /R3 server\/src\/tags\/mod.rs:1: tags may not call actions/);
	refuses('structure', rust('secrets/mod.rs', 'fn a() { super::super::history::add() }'), /secrets may not call history/);
	refuses('structure', rust('actions/mod.rs', 'use crate::{tags, secrets};'), /one `use crate::<module>` line/);
	refuses('structure', rust('inventory/mod.rs', 'use crate::findings::Finding;'), /inventory may not call findings/);
	refuses('structure', rust('billing.rs', 'fn a() {}'), /module billing is not in/);
	refuses('structure', rust('actions/mod.rs', 'use openidconnect::Nonce;'), /only access may use openidconnect/);
});
test('structure accepts allowed calls and wiring in main.rs', () => {
	accepts('structure', {
		...rust('main.rs', 'use crate::secrets::Store;\nuse anyhow::Result;'),
		...rust('actions/mod.rs', 'use crate::findings::State;\nuse crate::history::Entry;\nuse crate::secrets::Store;\nuse crate::actions::state;'),
	});
});
test('structure refuses switched-off lints, global state and skipped tests', () => {
	refuses('structure', rust('actions/mod.rs', '#[allow(clippy::unwrap_used)]'), /R5/);
	refuses('structure', rust('actions/mod.rs', 'static CACHE: LazyLock<u8> = x;'), /R2/);
	refuses('structure', rust('actions/mod.rs', '#[ignore = "slow"]'), /R9/);
	refuses('structure', { 'web/src/a.test.ts': "test.skip('a', () => {});" }, /R9/);
	refuses('structure', { 'web/src/utils/a.ts': '' }, /R1/);
	refuses('structure', { 'web/src/a.ts': 'x\n'.repeat(501) }, /R1 .*501 lines/);
});
test('workflows accepts this repository and refuses unsafe settings', () => {
	const workflow = (text) => ({ '.github/workflows/ci.yml': text });
	accepts('workflows', { ...workflow(ci), 'Cargo.toml': '' });
	const change = (from, to) => {
		assert.ok(ci.includes(from), from);
		return workflow(ci.replace(from, to));
	};
	refuses('workflows', change('  pull_request:\n', '  pull_request_target:\n'), /pull_request_target gives secrets/);
	refuses('workflows', change('contents: read', 'contents: write'), /read-only/);
	refuses('workflows', change('runs-on: ubuntu-24.04', 'runs-on: self-hosted'), /must run on ubuntu-24.04/);
	refuses('workflows', change('needs: [check, containers, codeql]', 'needs: [check, codeql]'), /ci-gate must need: containers/);
	refuses('workflows', change('    if: always()\n', ''), /always\(\)/);
	refuses('workflows', change('    timeout-minutes: 30\n', '    continue-on-error: true\n'), /hides a failure/);
	refuses('workflows', change('    timeout-minutes: 30\n', '    if: false\n'), /may not have an `if:`/);
	refuses('workflows', { ...change('  codeql:\n', '  analysis:\n'), 'Cargo.toml': '' }, /add the job codeql/);
});
test('pins refuses a floating version', () => {
	const lock = { 'mise.lock': '' };
	accepts('pins', { ...lock, 'mise.toml': '[tools]\nnode = "26.13.1"\n' });
	refuses('pins', { ...lock, 'mise.toml': '[tools]\nnode = "26"\n' }, /node is not pinned/);
	refuses('pins', { ...lock, 'Cargo.lock': '', 'Cargo.toml': '[dependencies]\nserde = "1"\n' }, /serde requirement "1" is not exact/);
	refuses('pins', { ...lock, 'deploy/compose.yaml': 'services:\n  db:\n    image: postgres:18\n' }, /postgres:18 is not pinned/);
	refuses('pins', { ...lock, '.github/workflows/a.yml': 'x:\n  - uses: actions/checkout@v7\n' }, /not pinned to a 40-character/);
	refuses('pins', {}, /mise.lock: missing/);
});
test('secrets refuses a private key and hides it', () => {
	const body = 'MIIEowIBAAKCAQEA'.repeat(8);
	const key = `-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----\n`;
	const { status, output } = check('secrets', { 'server/key.pem': key });
	assert.equal(status, 1, output);
	assert.match(output, /server\/key.pem/);
	assert.ok(!output.includes(body));
});

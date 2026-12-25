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
const PURPOSE = '//! What this file is for.\n';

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
		...rust('main.rs', PURPOSE + 'use crate::secrets::Store;\nuse anyhow::Result;'),
		...rust('actions/mod.rs', PURPOSE + 'use crate::findings::State;\nuse crate::history::Entry;\nuse crate::secrets::Store;\nuse crate::actions::state;'),
	});
});
test('structure refuses SQL for the schema of another module', () => {
	const sql = (text) => rust('tags/store.rs', `fn a() {\n\tquery(${text});\n}`);
	const migration = (name, text) => ({ [`server/migrations/${name}`]: text });
	refuses('structure', sql('"SELECT id FROM access.people"'), /R4 server\/src\/tags\/store.rs:2: tags may not use the schema of access/);
	refuses('structure', sql('r#"\n\tSELECT id\n\tFROM "machines"."machines""#'), /store.rs:4: tags may not use the schema of machines/);
	refuses('structure', sql('"DELETE FROM \\"access\\".people"'), /tags may not use the schema of access/);
	refuses('structure', sql('"SELECT 1 /* a */ FROM tags.tags JOIN history . entries e ON true"'), /schema of history/);
	for (const text of ['REFRESH MATERIALIZED VIEW access.a', ' JOIN access.people', "SELECT E'it\\\\'s', 'x' FROM access.people"]) refuses('structure', sql(`"${text}"`), /schema of access/);
	refuses('structure', sql('"SET search_path TO access"'), /no search_path/);
	refuses('structure', sql(`"SET LOCAL SCHEMA 'access'"`), /no SET SCHEMA/);
	refuses('structure', sql(`"SELECT '--', set_config('search_path', $1, false)"`), /no search_path/);
	refuses('structure', sql('"search_path"'), /no search_path/);
	refuses('structure', sql(`"SELECT set_config('search_path', 'access', false)"`), /no search_path/);
	refuses('structure', rust('main.rs', 'query("DELETE FROM access.people")'), /main may not use the schema of access/);
	refuses('structure', migration('0002_tags_tables.sql', '-- a\nALTER TABLE access.people ADD x int;'), /0002_tags_tables.sql:2: tags may not use the schema of access/);
	refuses('structure', migration('0002_tags_tables.sql', 'CREATE SCHEMA IF NOT EXISTS access;'), /schema of access/);
	refuses('structure', migration('0002_tags_tables.sql', '\nCREATE TABLE IF NOT EXISTS uses (id uuid);'), /tables.sql:2: write tags.uses/);
	refuses('structure', migration('0002_billing_tables.sql', ''), /name a migration/);
	refuses('structure', migration('0002_constructor_tables.sql', ''), /name a migration/);
	refuses('structure', migration('0002.sql', ''), /name a migration/);
});
test('structure accepts SQL for the own schema and a foreign key to another', () => {
	accepts('structure', {
		...rust('tags/store.rs', `// SELECT 1 FROM access.people\nfn a() { query("SELECT t.id FROM tags.tags t WHERE t.name <> 'access.people' -- access.x"); }`),
		...rust('tags/mod.rs', PURPOSE + 'fn a(access: Access) { log("cannot update the tag from access.toml"); access.check("tags.read"); query("SELECT tags.machines.id FROM tags.machines") }'),
		'server/migrations/0002_tags_tables.sql': '-- Purpose.\nCREATE SCHEMA tags;\nCREATE TABLE IF NOT EXISTS tags.uses (\n  machine_id uuid REFERENCES machines.machines (id)\n);\nCREATE INDEX uses_machine ON tags.uses (machine_id);\nALTER TABLE "tags"."uses" ADD a int;',
		'server/tests/seed.sql': '-- Purpose.\nINSERT INTO access.people DEFAULT VALUES;',
	});
});
test('structure keeps protocol free of network, file and process code', () => {
	const cargo = (text) => ({ 'protocol/Cargo.toml': text });
	refuses('structure', { 'protocol/src/lib.rs': '\nuse std::net::TcpStream;' }, /R11 protocol\/src\/lib.rs:2: protocol may not use std::net/);
	for (const part of ['fs::read(a)', 'process::Command', 'env::var(a)', 'path::Path', 'os::unix::net::UnixStream']) refuses('structure', { 'protocol/src/plan/a.rs': `fn a() { std::${part} }` }, /R11/);
	refuses('structure', { 'protocol/src/lib.rs': 'use std::{fmt, fs};' }, /one `use std::<module>` line/);
	refuses('structure', { 'protocol/src/lib.rs': 'use std as s;' }, /one `use std::<module>` line/);
	refuses('structure', cargo('[dependencies]\nserde.workspace = true\nreqwest.workspace = true\n'), /Cargo.toml:3: protocol may not use the crate reqwest/);
	refuses('structure', cargo('[dependencies]\nserde = { package = "sqlx", version = "=1.0.0" }\n'), /may not use the crate sqlx/);
	refuses('structure', cargo('[ build-dependencies ]\nreqwest.workspace = true\n'), /may not use the crate reqwest/);
	refuses('structure', cargo("[target.'cfg(unix)'.dependencies.tokio]\nworkspace = true\n"), /may not use the crate tokio/);
	accepts('structure', {
		...cargo('[package]\nname = "infra-protocol"\n[dependencies]\nserde.workspace = true\n[dev-dependencies]\nserde_json.workspace = true\n'),
		'protocol/src/lib.rs': '//! Purpose.\nuse std::fmt::Display;\nuse serde::Serialize;',
	});
});
test('the gate names each CI job that it did not run', () => {
	const jobs = [...ci.split('\njobs:\n')[1].matchAll(/^  ([\w-]+):$/gm)].map(([, name]) => name);
	const last = readFileSync(join(here, '_default'), 'utf8').trimEnd().split('\n').at(-1);
	const named = last.match(/did NOT run here: ([^.]+)\./)[1].split(', ');
	assert.deepEqual(named.sort(), jobs.filter((name) => !['check', 'ci-gate'].includes(name)).sort());
});
test('structure refuses switched-off lints, global state and skipped tests', () => {
	refuses('structure', rust('actions/mod.rs', '#[allow(clippy::unwrap_used)]'), /R5/);
	refuses('structure', rust('actions/mod.rs', 'static CACHE: LazyLock<u8> = x;'), /R2/);
	refuses('structure', rust('actions/mod.rs', '#[ignore = "slow"]'), /R9/);
	refuses('structure', { 'web/src/a.test.ts': "test.skip('a', () => {});" }, /R9/);
	refuses('structure', { 'web/src/utils/a.ts': '' }, /R1/);
	refuses('structure', { 'web/src/a.ts': 'x\n'.repeat(501) }, /R1 .*501 lines/);
});
test('structure refuses a file without a purpose line, a log file, and warns above 300 lines', () => {
	refuses('structure', { 'web/src/a.ts': 'export const a = 1;\n' }, /R1 web\/src\/a.ts:1: open the file with one comment line/);
	refuses('structure', { 'web/src/A.svelte': '<p>a</p>\n' }, /R1 web\/src\/A.svelte:1/);
	refuses('structure', rust('tags/mod.rs', '#[derive(Debug)]\nstruct A;\n'), /R1 server\/src\/tags\/mod.rs:1/);
	refuses('structure', { 'docs/runs/gate.log': '' }, /R1 docs\/runs\/gate.log: no log file/);
	accepts('structure', { 'web/src/a.ts': '// Purpose.\n', 'web/src/A.svelte': '<!-- Purpose. -->\n<p>a</p>\n', ...rust('tags/mod.rs', PURPOSE) });
	const long = (lines) => check('structure', { 'web/src/a.ts': '// a\n'.repeat(lines) });
	assert.match(long(301).output, /warning R1 web\/src\/a.ts: 301 lines/);
	assert.equal(long(301).status, 0);
	assert.doesNotMatch(long(300).output, /warning/);
});
test('workflows accepts this repository and refuses unsafe settings', () => {
	const runners = readFileSync(join(here, '../../.github/actionlint.yaml'), 'utf8');
	const workflow = (text) => ({ '.github/workflows/ci.yml': text, '.github/actionlint.yaml': runners });
	accepts('workflows', { ...workflow(ci), 'Cargo.toml': '' });
	const change = (from, to) => {
		assert.ok(ci.includes(from), from);
		return workflow(ci.replace(from, to));
	};
	refuses('workflows', change('  pull_request:\n', '  pull_request_target:\n'), /pull_request_target gives secrets/);
	refuses('workflows', change('contents: read', 'contents: write'), /read-only/);
	refuses('workflows', change('runs-on: ubuntu-24.04', 'runs-on: self-hosted'), /must run on ubuntu-24.04/);
	refuses('workflows', change('needs: [check, agent, agent-arm64, containers, codeql, e2e]', 'needs: [check, agent, codeql]'), /ci-gate must need: containers, agent-arm64/);
	refuses('workflows', change('    if: always()\n', ''), /always\(\)/);
	const guard = "    if: github.event_name == 'push' && github.ref == 'refs/heads/develop'\n    runs-on: veltide-arc\n";
	refuses('workflows', change(guard, '    runs-on: veltide-arc\n'), /job e2e on veltide-arc needs/);
	refuses('workflows', change(guard, "    if: github.event_name == 'push'\n    runs-on: veltide-arc\n"), /job e2e on veltide-arc needs/);
	refuses('workflows', change(guard, guard.replace('veltide-arc', '[self-hosted, veltide-arc]')), /must run on ubuntu-24.04/);
	refuses('workflows', change('    timeout-minutes: 30\n', '    continue-on-error: true\n'), /hides a failure/);
	refuses('workflows', change('    timeout-minutes: 30\n', '    if: false\n'), /may not have an `if:`/);
	refuses('workflows', change('  agent:\n', '  linux:\n'), /job agent is missing/);
	refuses('workflows', change('  agent-arm64:\n', '  arm:\n'), /job agent-arm64 is missing/);
	refuses('workflows', change('  agent:\n    runs-on: ubuntu-24.04\n', '  agent:\n    runs-on: ubuntu-24.04-arm\n'), /agent must run on ubuntu-24.04,/);
	refuses('workflows', change('runs-on: ubuntu-24.04-arm', 'runs-on: ubuntu-24.04'), /agent-arm64 must run on ubuntu-24.04-arm/);
	refuses('workflows', change('runs-on: ubuntu-24.04-arm', 'runs-on: ${{ matrix.runner }}'), /agent-arm64 must run on/);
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
	accepts('pins', { ...lock, 'okteto.yaml': 'dev:\n  image: ${OKTETO_BUILD_SERVER_DEV_IMAGE}\n' });
	refuses('pins', { ...lock, 'okteto.yaml': 'dev:\n  image: ${SOME_IMAGE}\n' }, /is not pinned/);
});
test('secrets refuses a private key and hides it', () => {
	const body = 'MIIEowIBAAKCAQEA'.repeat(8);
	const key = `-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----\n`;
	const { status, output } = check('secrets', { 'server/key.pem': key });
	assert.equal(status, 1, output);
	assert.match(output, /server\/key.pem/);
	assert.ok(!output.includes(body));
});

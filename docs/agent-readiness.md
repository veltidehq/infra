# Agent readiness: Infra

How a coding agent finds its own mistakes here: which check runs, what it catches and how we know that
it works. Owner: Daniel decides, Vera (`bmad-agent-steward`) maintains.

## Status

**designing** (2026-12-24). The decisions A1 to A7 are agreed. The rules, the gate and CI below are a
design: **nothing in them is built or proven yet**. They become active only with a proof in
[Feedback loops](#feedback-loops).

`ready` needs: each applicable loop proven, the environment checked, the agreed score, and Daniel's acceptance.

## Decisions

Agreed with Daniel on 2026-12-24. The base is the setup of Fixes.

| ID | Decision |
| --- | --- |
| A1 | Agents work directly on Daniel's Mac, with mise. This is **not sandboxed**. A devcontainer was offered and declined |
| A2 | The broad GitHub token in agent sessions is an accepted risk until 2027-02-06, as in Fixes. Then replace it with a limited token |
| A3 | GitHub Actions on GitHub-hosted runners, with mise tasks as the one place for the logic. No Dagger |
| A4 | Checks that need Linux or a container run only in CI. The local gate names each one that it did not run |
| A5 | The repository becomes public now. The planning documents stay private in `_bmad-output/`, outside the repository |
| A6 | `main` needs a green `ci-gate`. Only Daniel moves `main` |
| A7 | The principles of Fixes, and Agent safety as a critical one |

**What A4 gives up:** the Agent does not build on macOS, and a story pushes one time, at its close. A
failure in the Agent or in a database test therefore shows late. See [Open points](#open-points), O1.

## Project gate and CI

| | Command or job | Contains |
| --- | --- | --- |
| **Project gate** | `mise run check` | The steps `pins`, `workflows`, `structure`, `secrets`, `tasks`, `rust`, `web`. Budget: 5 minutes |
| **CI** | `ci-gate` | Needs every job below. A failed, skipped or cancelled job fails it. Budget: 20 minutes |
| CI job | `check` | The same `mise run check`, on x86-64 Linux. Here the step `rust` also covers the Agent |
| CI job | `agent` | The Agent as a static program, and its tests, on x86-64 and on ARM64 |
| CI job | `containers` | Tests named `container_*`: PostgreSQL, the Compose file, and later `apt` and `dnf` in containers |
| CI job | `codeql` | Rust, TypeScript and Actions. It fails on each result |

- CI runs for each push to `develop` and each pull request.
- One command runs one step: `mise run check:<step>`. `gh run view --log-failed` shows a failed CI run.
- On macOS, the step `rust` checks `protocol` and `server`. It must print that the Agent was not tested.
- Until Story 1.1 adds code, `rust`, `web`, `agent` and `containers` print `NOT RUN`. This is not a pass.

## Principles

| ID | Principle | Weight |
| --- | --- | --- |
| P1 | Code that changes together stays together; modules call each other only as the architecture permits | critical |
| P2 | Security and supply chain | critical |
| P3 | Type safety | critical |
| P4 | Agent safety: a closed set of root operations, and tests change only throwaway machines | critical |
| P5 | Tests that can fail | important |
| P6 | Delivery speed | important |
| P7 | Documentation | lightweight |

Conflict between speed and complete checks: the local gate has everything that runs on macOS without a
container. Other steps move to CI. They are not removed.

## Rules and their enforcement

All are planned. `gate` means `mise run check`. `edit` means that Pi refuses the write; a shell command can
still make it, so each `edit` rule needs the gate too.

| Rule | For | Text | Enforced by |
| --- | --- | --- | --- |
| R1 | P1 | No `utils/`, `helpers/`, `common/`; a file has 500 lines or less | edit (folders); gate `structure` |
| R2 | P1 | No global state; `anyhow` only in `main.rs` | gate `structure` |
| R3 | P1 | Only the module calls in `mise-tasks/check/modules.json`, a copy of the dependency diagram. The message names both modules | gate `structure` |
| R4 | P1 | SQL names only the schema of its own module. Foreign keys to an ID in another schema are permitted | gate `structure` |
| R5 | P3 | No manual change in a `generated/` folder | edit; gate `web` |
| R6 | P3 | No warnings, `unwrap`, `expect` or `unsafe` outside tests; no lint switched off | gate `rust`, `web`, `structure` |
| R7 | P2 | Exact versions and committed lockfiles; builds use `--locked` | gate `pins`, `rust` |
| R8 | P2 | No secret in the repository | gate `secrets`; GitHub push protection |
| R9 | P2 | No known vulnerable, unlicensed or unsigned dependency; `aws-lc-rs` is the only TLS crypto provider | gate `rust` (cargo-deny), `web` (npm signatures) |
| R10 | P2 | Workflows are read-only, hide no failure and give no secret to a fork; `ci-gate` needs every job | gate `workflows` |
| R11 | P4 | `protocol` has no network, file or database code | gate `structure` |
| R12 | P4 | Only the Agent's `executor` and `packages`, and the Server's `vulndata`, may start a program | gate `structure` |
| R13 | P4 | A test that installs, restarts, reboots or runs a script has a name that starts with `container_` or `machine_`, and stops unless its runner says that the machine is a throwaway | gate `structure`; the test itself |
| R14 | P5 | Tests pass; none is skipped, ignored or focused | gate `rust`, `web`, `structure` |
| R15 | P5 | The CI jobs `agent` and `containers` cannot be empty once there is Rust code | the jobs themselves |
| R16 | P2 | No merge to `main` without a green `ci-gate` | GitHub ruleset, possible after A5 |
| R17 | P7 | `AGENTS.md` is the only context file for agents | edit |
| R18 | P2 | `.pi/readiness.rules.json` is valid. Without this, a damaged file switches off every `edit` rule | gate `tasks` |

R3, R4, R11 and R12 read text, not Rust syntax. A macro can hide a call, so the review checks them too.

Manual checks in the review of each story, because no reliable check exists yet. The evidence goes in the story's spec:

- **M1:** wiring only in `main.rs`; a trait only for a second implementation.
- **M2:** no token, secret, script text or script output in a log.
- **M3:** each acceptance criterion has a test that can fail.
- **M4:** the CI tests that a story needs really ran in its CI run.
- **M5:** each root operation of the Agent goes through `policy`, `journal` and `executor`, in this order. **Blocks the approval.**
- **M6:** the Agent sends only observations, and the Server decides. **Blocks the approval.**

A review finding that comes back becomes a test or a gate rule.

## Feedback loops

No loop is proven yet. For each one, plant a mistake, see the message where the agent reads it, repair it and
run the check again. Then write the evidence and the time here.

| Loop | Mistake | Where the agent sees it | Can be proven |
| --- | --- | --- | --- |
| L1 | Type or lint error while editing | pi-lens, after each write. Rust needs the component `rust-analyzer`, which Fixes does not have | With the scaffold; the Agent's code in Story 1.1 |
| L2 | File in a forbidden folder | The write is refused with the reason | With the scaffold |
| L3 | Forbidden module call or schema, a program started in the wrong place | `check:structure`, file and line | With the scaffold, on planted files |
| L4 | Floating version, unsafe workflow, secret, damaged rules file | `check:pins`, `check:workflows`, `check:secrets`, `check:tasks` | With the scaffold, on planted files |
| L5 | `unwrap`, or wrong behaviour, in `protocol` or `server` | `check:rust`, file and line, expected and actual value | With a throwaway crate; again in Story 1.1 |
| L6 | Wrong web code | `check:web` | Story 1.1 |
| L7 | Agent code that fails only on Linux | CI job `agent`, read with `gh run view --log-failed` | Story 1.1 |
| L8 | Wrong migration, lock or Compose file | CI job `containers`, read in the same way | Story 1.1 |
| L9 | A failed or skipped job that looks green | `ci-gate` | With the first CI run |

## Open points

| ID | Question | Proposal |
| --- | --- | --- |
| O1 | An Agent failure shows only at the close of a story (A4) | Permit a push of a bookmark `ci/<story>` during a story that changes the Agent or the database, and run CI for it. This is an exception to `jj-vcs.md`, so only Daniel can permit it |
| O2 | Can the Mac at least compile and lint the Agent for Linux? | Try it with a cross compiler during the build. If it works, add it to the step `rust` |
| O3 | The last criterion of Story 1.1 says that the same checks run on the computer and in CI. A4 does not meet it | Change the criterion with `bmad-correct-course` before the plan of Story 1.1 |
| O4 | Score threshold | 8/10, as a second measure after the proven loops |

## Deferred, with the event that ends it

| ID | Item | Trigger |
| --- | --- | --- |
| D1 | CI job `codeql` | Story 1.1 adds code, and the repository is public |
| D2 | Tests on real virtual machines (`machine_*`): systemd, SELinux, kernel, reboot | Story 1.9 makes the machines. KVM works on GitHub's x86-64 runners without support, and not on ARM64. Do not use hosts that carry live systems |
| D3 | A test for the order in M5 | Story 4.6 builds the first operation that changes a machine |
| D4 | The test that each API operation declares its permission | Story 1.3 |
| D5 | Accessibility check in both themes | Story 1.2 |
| D6 | The previous Agent with the new Server | Story 6.4 |
| D7 | Comparison with vendor data | Story 8.2 |
| D8 | `SECURITY.md` and private vulnerability reports on GitHub | When the repository becomes public |
| D9 | Licence of Infra. cargo-deny uses the list of Fixes until then | Before the public launch |
| D10 | Renovate for the pinned versions | Daniel installs the app |
| D11 | Coverage measurement | A review finds untested logic two times |

## Coverage of the subjects

| Subject | Choice |
| --- | --- |
| Style and linting | rustfmt, clippy, ESLint, Prettier, svelte-check. No pre-commit hook: jj runs none |
| Testing | cargo-nextest, Vitest, Playwright; `node --test` for the checks |
| Documentation | `README.md`, `AGENTS.md`, this file. No `CONTRIBUTING` or `CODEOWNERS`: there is one maintainer |
| Environment | mise with exact versions and `mise.lock` |
| CI | See [Project gate and CI](#project-gate-and-ci). No deployment before Epic 8 |
| Code health | Compiler and ESLint for unused code; D10 for updates |
| Security | gitleaks, cargo-deny, npm signatures, CodeQL |
| Agent context | See [Agent surface](#agent-surface) |

## Environment and threat model

- **Boundary:** none. An agent has all rights of Daniel's macOS user: files, SSH keys, the GitHub token
  and each Kubernetes context.
- **Rules that limit it, all of them soft:** jj only, no push of `main`, a push of `develop` only at a
  story close, and no production credential on this machine.
- **Network:** not limited.
- **The Agent of Infra:** never install or start it on this Mac or on a host with live systems (P4).
- **Pull requests from outside:** each run needs an approval. Workflows have a read-only token, no
  secrets and only GitHub-hosted runners.
- **Setup from nothing:** `mise install`, then `mise run check`. Not proven yet.

## Agent surface

| Part | Where | Status |
| --- | --- | --- |
| Context | `project-context.md` | active |
| Context for this repository | `AGENTS.md` | planned |
| Refused writes | `.pi/extensions/readiness-enforce.ts` with `.pi/readiness.rules.json` | no rules yet |
| Diagnostics while editing | pi-lens, in `.pi/settings.json` and `.pi-recipe` | installed, not proven here |
| CI results | `gh`. An MCP server for this would add nothing | planned |
| Methods | `.agents/skills/` (BMAD, Test Architect, steward) | active |
| Prompts, themes | None. No need found | not needed |

## Considered tools

| Need | Choice | Rejected |
| --- | --- | --- |
| Same logic on the computer and in CI | mise tasks | Dagger: needs a container engine on the Mac |
| Linux checks | GitHub-hosted runners | Podman machine on the Mac: only 11 GB of disk is free. A separate Linux machine: one more system to operate |
| Module rules | A small script and `modules.json`, from Fixes | One crate for each module: the architecture has one crate for the Server |
| Register of decisions as data | Not now. The tables here are enough | Revisit when a rule here and its check differ |

## Inputs and assumptions

- Read on 2026-12-24: the PRD and its addendum, the architecture, the epics (the overview and Stories 1.1 to
  1.9 and 8.2 to 8.4), the platform decisions, and the readiness file, gate and CI of Fixes. The UX documents were not read.
- Observed: `procfs` 0.18.0 does not build on macOS. The last CI run of Fixes took 15 minutes. gitleaks
  found no secret in the history of this repository with the allowlist of Fixes.
- Inferred: the likely mistakes of an agent come from the risks in the PRD and from Fixes. Infra has no history of its own.

## Score

Command: `pnpm dlx @danielboothcloud/agent-readiness . --format json`. The score shows missing subjects. It does
not prove a loop. Result: **none yet**. It runs after the build of the scaffold.

## Steward decisions

None yet.

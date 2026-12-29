# Agent readiness: Infra

How a coding agent finds its own mistakes here: which check runs, what it catches and how we know that
it works. Owner: Daniel decides, Vera (`bmad-agent-steward`) maintains.

## Status

**building** (2026-12-25). The gate, CI and the story loop are copied from Fixes and adapted. Story 1.1 added
the first code, and every local step is proven with it. CI is green for Story 1.1
([run](https://github.com/veltidehq/infra/actions/runs/51708670726)).

Daniel starts the story loop before `ready` (S1). Still open for `ready`: the loops marked "not proven", the first
run of the job `e2e` on our own runners (L11) and Daniel's acceptance. The score is at the agreed 8/10.

## Decisions

Agreed with Daniel on 2026-12-24. The base is the setup of Fixes.
The repository settings on GitHub are also the same: the ruleset for `main`, secret scanning with push
protection, and an approval for each run of an outside contributor.

| ID | Decision |
| --- | --- |
| A1 | Agents work directly on Daniel's Mac, with mise. This is **not sandboxed**. A devcontainer was offered and declined |
| A2 | The broad GitHub token in agent sessions is an accepted risk until 2027-02-06, as in Fixes. Then replace it with a limited token |
| A3 | GitHub Actions, with mise tasks as the one place for the logic. No Dagger. Changed on 2026-12-25 (S2): only the job `e2e` uses our own runners, `veltide-arc`; every other job uses GitHub-hosted runners |
| A4 | Checks that need Linux or a container run only in CI. The local gate names each one that it did not run |
| A5 | The repository becomes public now. The planning documents stay private in `_bmad-output/`, outside the repository |
| A6 | `main` needs a green `ci-gate`. Only Daniel moves `main` |
| A7 | The principles of Fixes, and Agent safety as a critical one |
| A8 | During a story that changes the Agent or the database, an agent may push `ci/story-<n>` to run CI. An exception to `jj-vcs.md` |

**What A4 gives up:** the Agent and the container tests do not run on macOS, and a story pushes one time, at
its close. Such a failure therefore shows late, unless the agent uses A8. `mise run check:agent` finds
compiler and lint errors of the Agent earlier.

## Project gate and CI

| | Command or job | Contains |
| --- | --- | --- |
| **Project gate** | `mise run check` | The steps `pins`, `workflows`, `structure`, `secrets`, `tasks`, `rust`, `web`. Budget: 5 minutes |
| **CI** | `ci-gate` | Needs every job below. A failed, skipped or cancelled job fails it; only `e2e` may be skipped, and only outside `develop`. Budget: 20 minutes |
| CI job | `check` | The same `mise run check`, on x86-64 Linux. Here the step `rust` also covers the Agent |
| CI jobs | `agent`, `agent-arm64` | `mise run check:agent`: the Agent as a static program, and its tests, on x86-64 and on ARM64 |
| CI job | `containers` | Tests named `container_*`: PostgreSQL, the Compose file, and later `apt` and `dnf` in containers |
| CI job | `e2e` | Only after a push to `develop`, on `veltide-arc`: a deployment of the Server and PostgreSQL on Okteto, and the tests of `web/e2e/` |
| CI job | `codeql` | Rust, TypeScript and Actions. It fails on each result |

- CI runs for each push to `develop` or `ci/**`, and each pull request.
- One command runs one step: `mise run check:<step>`. `gh run view --log-failed` shows a failed CI run.
- On macOS, the step `rust` leaves out each crate whose name ends in `agent`, and says so.
- The last line of the gate names each CI job that did not run. A test compares it with `ci.yml`.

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

R12, R13 and R18 are **not built**: the stories that add the code add the check. The others are in place. The
checks print the rule numbers of Fixes, except R4 and R11 of `structure`; the last column gives them where
they differ. `gate` means `mise run check`. `edit` means that Pi refuses the write; a shell command can still
make it, so each `edit` rule needs the gate too.

| Rule | For | Text | Enforced by |
| --- | --- | --- | --- |
| R1 | P1 | No `utils/`, `helpers/`, `common/`; a file has 500 lines or less, with a warning above 300, and opens with a purpose line; no log file in `docs/` | edit (folders; warning after the write); gate `structure` |
| R2 | P1 | No global state; `anyhow` only in `main.rs` | gate `structure` |
| R3 | P1 | Only the module calls in `mise-tasks/check/modules.json`, a copy of the dependency diagram. The message names both modules | gate `structure` |
| R4 | P1 | SQL and migrations name only the schema of their own module, and no `search_path`. A migration writes the schema before each table. Foreign keys to an ID in another schema are permitted. The message names both modules | gate `structure` |
| R5 | P3 | No manual change in a `generated/` folder | edit (prints R4); gate `web`: `web/src/lib/api/generated.test.ts` compares the client with `api/openapi.yaml` |
| R6 | P3 | No warnings, `unwrap`, `expect` or `unsafe` outside tests; no lint switched off | gate `rust`, `web`, `structure` (prints R5) |
| R7 | P2 | Exact versions and committed lockfiles; builds use `--locked` | gate `pins`, `rust` |
| R8 | P2 | No secret in the repository | gate `secrets`; GitHub push protection |
| R9 | P2 | No known vulnerable, unlicensed or unsigned dependency; `aws-lc-rs` is the only TLS crypto provider | gate `rust` (cargo-deny), `web` (npm signatures) |
| R10 | P2 | Workflows are read-only, hide no failure and give no secret to a fork; `ci-gate` needs every job. Only `e2e` may use `veltide-arc`, and only for a push to `develop` | gate `workflows` (prints R11); the runner group on GitHub |
| R11 | P4 | `protocol` has no network, file, process, environment or database code, and only the crates in `modules.json` | gate `structure` |
| R12 | P4 | Only the Agent's `executor` and `packages`, and the Server's `vulndata`, may start a program. For a `report`, `agent/src/program.rs` starts each program, for `packages` and `facts`: one that only reads, with its full path and no environment. The start of the Agent's own service in `service.rs` is the one other place | gate `structure` |
| R13 | P4 | A test that installs, restarts, reboots or runs a script has a name that starts with `container_` or `machine_`, and stops unless its runner says that the machine is a throwaway. A `machine_` test reaches only the machine that it made itself, because its commands go through `server/tests/virtual_machine/` | gate `structure` (not built); the test itself |
| R14 | P5 | Tests pass; none is skipped, ignored or focused | gate `rust`, `web` (Vitest and Playwright), `structure` (prints R9) |
| R15 | P5 | The CI jobs `agent` and `containers` cannot be empty once there is Rust code | the jobs themselves |
| R16 | P2 | No merge to `main` without a green `ci-gate` | GitHub ruleset "main: require ci-gate", no bypass |
| R17 | P7 | `AGENTS.md` is the only context file for agents | edit (prints R12) |
| R18 | P2 | `.pi/readiness.rules.json` is valid. Without this, a damaged file switches off every `edit` rule | gate `tasks` |

R3, R4, R11 and R12 read text, not Rust or SQL syntax. A macro can hide a call, and SQL that is put together from
several strings can hide a schema, so the review checks them too.

Manual checks in the review of each story, because no reliable check exists yet. The evidence goes in the story's spec:

- **M1:** wiring only in `main.rs`; a trait only for a second implementation.
- **M2:** no token, secret, script text or script output in a log.
- **M3:** each acceptance criterion has a test that can fail.
- **M4:** the CI tests that a story needs really ran in its CI run.
- **M5:** each root operation of the Agent goes through `policy`, `journal` and `executor`, in this order. **Blocks the approval.**
- **M6:** the Agent sends only observations, and the Server decides. **Blocks the approval.**

A review finding that comes back becomes a test or a gate rule.

## Feedback loops

Seen on 2026-12-24 and 2026-12-25, unless the row says otherwise.

| Loop | Mistake | Where the agent sees it | Proof |
| --- | --- | --- | --- |
| L1 | Type or lint error while editing | pi-lens, after each write | **Not proven here.** Rust needs the component `rust-analyzer`, which Fixes does not have either |
| L2 | File in a forbidden folder | The write is refused with the reason | The function of the extension refused `server/src/utils/a.rs`, `web/src/generated/a.ts` and `CLAUDE.md`, and permitted a normal file. Not seen in a live session |
| L3 | Forbidden module call, SQL for another schema, network or file code in `protocol`, skipped test, lint switched off | `check:structure`, file and line | `checks.test.mjs` plants the mistakes with the modules of Infra and accepts the correct form |
| L4 | Floating version, unsafe workflow, secret | `check:pins`, `check:workflows`, `check:secrets` | `checks.test.mjs` plants the mistakes |
| L5 | `unwrap`, or wrong behaviour | `check:rust`, file and line, expected and actual value | Throwaway workspace on macOS: both failed and the correct code passed. The Linux-only Agent crate was left out, with the message |
| L6 | Wrong web code | `check:web` | Planted in a copy of `web/`: a type error (`svelte-check`, file and line), an unused variable (ESLint, file and line) and an image from another address (Vitest, with the address). Each failed, and the correct code passed |
| L7 | Agent code that fails only on Linux | CI jobs `agent` and `agent-arm64`, read with `gh run view --log-failed` | Both jobs built the static program, started it and ran its two tests. **No mistake was planted**, so a failure on Linux was not seen yet |
| L8 | Wrong migration, lock or Compose file | CI job `containers` | The [first run](https://github.com/veltidehq/infra/actions/runs/51707552187) failed on a race in the test after a database restart. It showed the line, the cause and the log of each container. After the repair, the job passed |
| L10 | A change that does not work in the running system | `mise run dev`, and `mise run e2e` | See S2: 6 to 8 s after a Rust change, 13 to 15 s after a change of the interface |
| L11 | A deployment that does not work | CI job `e2e`, only on `develop` | `mise run ci:e2e` from the Mac passed in 13.7 minutes. With the database stopped, the test failed with 503 in place of 200. **On our own runners: not proven yet**, the first push of `develop` proves it |
| L9 | A failed or skipped job that looks green | `ci-gate` | Failed in the first run, because `containers` and `codeql` failed, and passed in the second. A skipped job is proven only in Fixes |

## Open points

| ID | Question | Proposal |
| --- | --- | --- |
| O1 | Answered: the Mac can compile and lint the Agent for Linux, with zig and cargo-zigbuild. `mise run check:agent` does it. Should the gate also run it? | Decide it with the first real Agent code (Story 1.6) |
| O2 | The last criterion of Story 1.1 says that the same checks run on the computer and in CI. A4 does not meet it | Decided in Portfolio (decision 73): the gate runs every check that needs no Linux host and names the others; CI runs all. The text in `epics.md` still needs the change |

## Deferred, with the event that ends it

| ID | Item | Trigger |
| --- | --- | --- |
| D2 | Tests on real virtual machines (`machine_*`) in CI, and on ARM64 | Story 1.9 built them: `mise run check:machines` makes one machine for each distribution, on x86-64. They are not in CI: that needs a decision by Daniel or Vera. KVM works on GitHub's x86-64 runners without support, and not on ARM64. RHEL needs an image from a person with an account |
| D3 | A test for the order in M5 | Story 4.6 builds the first operation that changes a machine |
| D6 | The previous Agent with the new Server | Story 6.4 |
| D7 | Comparison with vendor data | Story 8.2 |
| D8 | `SECURITY.md` and private vulnerability reports on GitHub | When the repository becomes public |
| D10 | Renovate for the pinned versions | Daniel installs the app |
| D11 | Coverage measurement | A review finds untested logic two times |
| D12 | A signature or checksum check for the Chromium that Playwright downloads. Now only its version is pinned | Daniel or Vera decides |

**D4** is complete. Story 1.3 built the test: `server/src/httpapi/tests/contract.rs` fails when an operation in `api/openapi.yaml` has no
complete `x-access`, or when the access list of the Server says something else. `access_check.rs` calls planted operations
without each permission. Both are part of `check:rust`. `limited_to_machines: true` fails until a story adds the scope to the Server.

**Story 1.4 built two checks for the History.** Each fails when a change has no entry, and names the type of the change:

- `server/src/httpapi/tests/contract.rs`, part of `check:rust`: an operation in `api/openapi.yaml` that is not a `GET` has no `x-history`, or `OPERATIONS`
  has another action. The code of the Server cannot declare a change without an action.
- `server/tests/running_infra/guard.rs`, only in the CI job `containers`: the Server or the command changes a row, and the same transaction writes no entry.
  It is part of each `container_` test with `Infra`, also for new tables. `container_the_guard_names_a_change_without_an_entry` proves it with planted changes.
  It does not count: one entry is sufficient for all changes of its transaction, so a review reads if two changes need two entries.
  The same check names an action or a person of an entry that the contract does not have, because the interface refuses such an entry.

**D9** is complete: Infra uses Apache 2.0, as Fixes and Armoury (Daniel, 2026-12-25).

**D5** is complete. Story 1.2 built the accessibility check: `web/src/accessibility.browser.ts` runs axe with the WCAG 2.2 A and AA rules on each page, in both
themes, at 1440, 1279, 1023 and 320 px, and checks the focus ring, the tab order and the target size. It is part of
`check:web`, so CI runs it too. In the story it found a skip link that was less than 24px high. It passed in
[CI](https://github.com/veltidehq/infra/actions/runs/51737432215).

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
- **Our own runners (`veltide-arc`):** GitHub gives them only to `ci.yml` on `develop` of `fixes` and `infra`, so a pull
  request cannot use them, also after an approval. Each job has a new pod. A network policy permits the internet, Okteto and
  the dev cluster, and no other private address. **The Agent never runs there.** **Accepted risk:** the runners have the
  Okteto token that Armoury also uses, so bad code on `develop` can reach the namespaces of all three products.
  Proof of the policy on 2026-12-25, with a probe pod that had the labels of these runners: GitHub, Okteto and the dev
  cluster answered. Two other apps on the gateway of Okteto, the cluster API, a node, a kubelet and another pod did not.
- **Setup from nothing:** `mise install`, then `mise run check`. The gate passed on this Mac; a fresh clone was not tried.

## Agent surface

| Part | Where | Status |
| --- | --- | --- |
| Context | `project-context.md` | active |
| Context for this repository | `AGENTS.md` | active |
| Refused writes | `.pi/extensions/readiness-enforce.ts` with `.pi/readiness.rules.json` | active |
| Diagnostics while editing | pi-lens, in `.pi/settings.json` and `.pi-recipe` | installed, not proven here |
| Story loop | `.pi/extensions/bmad-flow/` with `flow.json`: unattended, as in Fixes | active |
| CI results | `gh`. An MCP server for this would add nothing | active |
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
not prove a loop. Agreed threshold: 8/10. Result on 2026-12-25: level 3, 34 of 42 (80 %). The
scorer does not read mise tasks, so `.agent-profile.yml` names the evidence. Not met: pre-commit hooks (jj runs none),
coverage (D11), `CONTRIBUTING.md`, public architecture text (A5), a deployment, bundle analysis,
`SECURITY.md` (D8) and updates of dependencies (D10).

## Steward decisions

### S1: The story loop starts before the status is `ready` (2026-12-24)

- **Decision (Daniel):** stop the rest of AR, match Fixes, and start `/bmad-loop` now.
- **What this gives up:** the score, the proof of CI, and the checks for R4, R11, R12, R13 and R18.
- **Cover:** Story 1.1 supplies the proof of L6 to L9 and the checks R4 and R11. Its review must check it.
- **Revisit:** at the close of Story 1.1.

### S2: The dev loop, `e2e` and the file rules of Armoury (2026-12-25)

- **Decision (Daniel):** the same dev loop, linting and Locality of Behaviour rules in Armoury, Fixes and Infra. Cluster
  jobs run on our own runners and all others on GitHub-hosted ones.
- **What changed:** `okteto.yaml`, `deploy/dev/`, the tasks `dev`, `e2e` and `ci:e2e`, the job `e2e`, the rules R1 and
  R10, the lints in `Cargo.toml` and the rules of ESLint against text that runs as code. The Agent is not in the dev loop.
- **Measured:** first start of the dev container 20 minutes, with the build of the images; then 6 to 8 s from a saved Rust file to the new answer, and 13 to 15 s from
  a saved Svelte file to the new page.
- **What this gives up:** a pull request and `ci/story-<n>` get no `e2e`, and `ci-gate` accepts that there. `develop`
  always needs it.
- **Revisit:** when a pull request from outside must run `e2e`, or when `e2e` is the slowest job.

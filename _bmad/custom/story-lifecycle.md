# Story lifecycle

The lean lifecycle for every story.

The acceptance criteria (ACs) in `epics.md` are the source of truth. The Build spec
(`spec-<story_key>.md`) copies them and adds a plan. A spec has no Acceptance Contract, no VAL
table, no digest, no approval change and no locked tests.

Portfolio owns the status of each story. `portfolio-tracker.md` "A story, step by step" names the MCP
call for each step below.

## Steps

1. **Plan** (`bmad-build`, steps 1 and 2). Build writes the stock spec: intent, ACs, code map and
   tasks, an `## AC-to-test` table (one row per AC: the planned test, its level, the result) and
   the open deferred items for the story ("Deferred work"). The user approves the plan in Portfolio at
   CHECKPOINT 1.
2. **ATDD, high-risk stories only** (`bmad-testarch-atdd`). A separate session writes failing
   acceptance tests from the ACs before the code, then Build resumes with the spec path.
3. **Build** (`bmad-build`, steps 3 to 5). Write the code and its tests together. Build runs its
   review layers on the diff, including the Acceptance Auditor, which also checks the `AC-to-test`
   table, and fixes the findings. Then run the project gate and exercise the changed behaviour in
   the running system.
4. **Code review, high-risk stories only** (`bmad-code-review`). A fresh session reviews the full
   story range against the ACs. Fix the findings and run the gate again.
5. **TEA test review, high-risk stories only** (`bmad-testarch-test-review`). A fresh session checks
   that each test can fail and that the `AC-to-test` table is true. It records `test_review` in the
   spec; on `changes-requested`, Build fixes the tests and the test review runs again.
6. **Done.** Push `develop` one time (`jj-vcs.md` "Pushing"). Do not push during the earlier steps.
   When CI is green for that commit, record it and close the story in Portfolio.

For a story that is not high risk, the Build review layers are the story's one code review.
The user can ask for `bmad-code-review`, `bmad-testarch-test-review` or `bmad-testarch-trace` on any
story.

| Spec frontmatter field | Written by | Values |
| --- | --- | --- |
| `status` | Build | `draft`, `ready-for-dev`, `in-progress`, `in-review`, `done` |
| `risk` | Build, at the plan | `high`, `normal` |
| `code_review` | Code Review | `passed`, `changes-requested` |
| `test_review` | TEA test review | `passed`, `changes-requested` |

## Deferred work

Deferred work, bugs and retro actions are items in Portfolio. Follow `portfolio-tracker.md` "Items":
list the open items at the plan, search before you add one, and leave no open item on a closed story.

## Epic end

When the last story of an epic is `done`:

1. `bmad-testarch-trace` maps each AC of the epic to its tests and CI result and writes PASS,
   CONCERNS or FAIL to `_bmad-output/test-artifacts/traceability/epic-<n>-trace.md`, with the
   epic's open deferred items.
2. Follow `jj-vcs.md` "Epic end". On FAIL or red CI, show no commands and report the reason.

Only the user moves `main` and pushes the tag, and only at an epic end. The retrospective is
optional and does not block `main`. The user closes the epic in Portfolio.

## High-risk stories

A story is high risk when it implements authentication, authorisation, cryptographic identity or
signing, or tamper evidence. For any other story that the rule can cover, ask the user at
CHECKPOINT 1 and record the answer in the spec frontmatter (`risk: 'high'`).

## Tests

- Follow `project-context.md`: one runnable check for each piece of non-trivial logic, at the
  cheapest level that can fail. Do not write a test for a trivial line.
- Tests are ordinary code. Correct a wrong test, including an ATDD test, and record the reason in
  the spec Change Log. Never delete or weaken a test only to make it pass.
- Do not add VAL IDs, test-name conventions or evidence files for a story.

## Changes after plan approval

- A change inside the story's ACs or plan: edit the spec and add one line to its Change Log.
- A change to scope, to the ACs in `epics.md`, or to the PRD, architecture or UX: run
  `bmad-correct-course` first. The higher-level artifact changes before the story does.

## Gate and CI

- The **project gate** is the one local command that runs every handoff check. **CI** is the
  required pipeline job for a pushed commit. Agent Readiness (Vera, menu AR) agrees both with the
  user and records them in `docs/agent-readiness.md`.
- When the gate or CI is not set up yet, say so and run the checks that do exist. Never report a
  check as passed when it did not run, and do not mark a story `done` without the user's decision.
- **`develop` must pass every CI job, also `e2e`.** Where a product has the job `e2e`, it runs only after a push
  to `develop`, on our own runners. `ci-gate` accepts a skipped `e2e` on a pull request or another branch, so a green
  run there does not prove the story. Before you close a story, read the run of its commit on `develop` and check that
  `e2e` has the result `success`, not `skipped`.
- A red check is a defect to fix. Never skip a step or weaken a check to finish a story.

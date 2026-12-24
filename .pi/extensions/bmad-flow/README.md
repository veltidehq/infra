# veltide-bmad-flow

A Pi extension that runs the stages of the story lifecycle
(`_bmad/custom/story-lifecycle.md`) one after the other. Each stage runs in a new Pi session with
the model for that stage.

Every product gets it from `platform/shared/` in the Veltide root: change it there, then sync. Only
`flow.json` belongs to the product. Without that file the defaults apply: attended, no high-risk
stories and a stop at the end of each epic.

It comes from `armoury-bmad-flow` (2026-12-23), which is a fork of
[`pi-bmad-flow`](https://www.npmjs.com/package/pi-bmad-flow) 0.1.6 (MIT, weblinkdrew). The differences
from Armoury: Portfolio owns the story status and the deferred work, and the loop records the
standing plan approval there.

## Unattended loop

`"unattended": true` in `flow.json` is Daniel's standing approval (2026-12-23): the loop works while he
is asleep. In a stage session of the loop, this section replaces each rule that says "only the user
approves a plan", "ask the user" or "wait for the user". All other rules stay.

- **Decisions:** at every checkpoint, menu, HALT or question, take the recommended option. If no option
  is marked, take the first one. Record it in the spec Change Log as `Unattended: <decision and reason>`. Also call
  `record_decision` when later work depends on it.
- **Plan approval:** send the plan with `ask_daniel` (kind `approval`). The extension approves it at once
  as the actor `bmad-loop`, so the Portfolio history shows that Daniel did not read it. An agent never
  calls the web API of Portfolio itself.
- **Risk:** when the epic says "decide at the plan" and the high-risk rule can cover the story, record `high`.
- **Blockers:** send a real blocker, for example a missing credential, with `ask_daniel` (kind `blocker`).
  Do all work that does not need the answer.
- **Limits:** never skip a check, weaken a test, close a story on a red or missing result, override a
  status, close an epic, move or push `main`, or push a tag.

## Install

The `bmad` recipe in `.pi-recipe` loads `extensions/bmad-orchestrator/index.ts`. Start `pi` in the
repository root. Do not run `pi install` for this extension: the recipe launch reads only
`.pi-recipe`, and a second registration loads the commands twice.

## Commands

| Command | What it does |
| --- | --- |
| `/bmad-loop` | Starts the next stage in a new session. When that stage is complete, it starts the next one. |
| `/bmad-loop after` | Arms a hand-off in a working session. The session finishes its own task first. Then the agent calls the tool `bmad_loop_ready`, and the loop starts the next stage in a new session when that turn ends. `/bmad-stop` disarms it. |
| `/bmad-next` | Shows the next stage, its model and its kickoff message. It starts nothing. |
| `/bmad-status` | Shows or hides the loop panel while the loop is off. One line names the loop state, the next stage and the modules. |
| `/bmad-stop` | Stops the loop. The current session continues. |
| `/bmad-decisions <epic>` | Writes `epic-<n>-unattended-decisions.md`: every `Unattended:` decision in the specs of the epic. |

## What the UI shows

- The footer status is always visible: `◆ BMAD 1.9 close · 2/12` while the loop runs (story,
  stage, launches), `◇ BMAD off · next 1.9 close` when it is off.
- While the loop runs, a panel above the editor shows the loop state, the epic progress, the story
  title and risk, the stages (`✓` done, `●` current, `▷` next, `○` later), the model, the launch and
  continue-message counts, the stage start time, and whether this session runs the stage.
- The terminal title is `π - ▶ BMAD 1.9 close - <project>` while the loop runs, and the stage
  session shows `BMAD 1.9 close: working` while the agent works.

## Stages

The loop reads `sprint-status.yaml` and the frontmatter of `spec-<story_key>.md`. It takes the first
story that is not `done`. Before the first story of a later epic, it runs the epic `trace` stage for
each epic whose stories are all `done`, unless the epic is `done` or its trace report exists without
`epic_end: 'pending'` in the frontmatter.

| Spec status | Normal story | High-risk story |
| --- | --- | --- |
| no spec, or `draft` | `build` (`bmad-build` plans, then implements) | `plan` (`bmad-build`, stops after the plan) |
| `ready-for-dev` | `build` | `atdd` (`bmad-testarch-atdd`), then `build` |
| `in-progress`, `in-review` | `build` | `build` |
| `done` | `close` | `review` (`bmad-code-review`) until `code_review: 'passed'`, then `test-review` (`bmad-testarch-test-review`) until `test_review: 'passed'`, then `close` |

The `close` stage runs the project gate, pushes the story, reads the `ci-gate` result, records both in
Portfolio, calls `close_story` and runs the `export` that writes `sprint-status.yaml`. The push rules are
in `_bmad/custom/jj-vcs.md` ("Pushing"), not in this extension.

The `trace` stage (`bmad-testarch-trace`) writes
`_bmad-output/test-artifacts/traceability/epic-<n>-trace.md`. Before its kickoff, the loop writes
`_bmad-output/implementation-artifacts/epic-<n>-unattended-decisions.md`. The trace stage then does the
epic end steps: one push of `develop`, a green `ci-gate`, and the `main` and tag commands for Daniel in
the trace report. It sets `epic_end: 'complete'` last, and the loop continues with the next epic, also
when the gate decision is FAIL. On a red `ci-gate` the stage stays open, so the loop stops after the
continue messages.

A story is high risk when `flow.json` lists its ID or its spec frontmatter has `risk: 'high'`.
`flow.json` lists the stories with `**Risk:** high` in `epics.md`. Change the list when `epics.md` changes.

## When the loop continues and when it waits

When a run is complete, the extension reads the story state again.

- A different story or stage: the loop starts it in a new session.
- The same story and stage: the stage is not complete, so the loop waits. This happens when the
  agent asks you a question, for example the plan approval at CHECKPOINT 1.
- An aborted run (Escape): the loop stops. Run `/bmad-loop` to continue.

Only the session that runs the stage can continue the loop. Subagents and other sessions cannot.
The one exception is a session that you armed with `/bmad-loop after`: it starts the loop one time,
when its agent called `bmad_loop_ready` and the turn ended without an abort. A new session ends the
old one and its background tasks, so the agent calls the tool only after those tasks ended.

An armed hand-off does not end silently:

- The footer shows `◆ BMAD armed`. Each time the armed session becomes idle, the loop says that it waits.
- After 10 minutes without work, the loop asks the agent again. It repeats this until the loop starts.
- When the loop has nothing to run (for example, a blocked story), you get a warning when you arm it.
  The first `bmad_loop_ready` call is then refused, so that the agent can correct the records. A second
  call removes the hand-off and shows an error.
- A plain `/bmad-loop` that has nothing to run keeps the hand-off. Only `/bmad-stop` disarms it by hand.

The loop stops after `maxLaunchesPerStory` stage sessions for one story.

### Disk space

Before each stage and before each tool call of a stage session, the loop reads the free disk space.
Below `cleanBelowGiB` it runs `mise run clean` and goes on. In a product without a `clean` task, that
step frees no space. During a
stage it cleans at most one time in 30 minutes. If less than `stopBelowGiB` is free after the clean, the
loop also deletes `target/debug`, so the next build is a full one. Only when that is not sufficient, the
loop stops, and it aborts a stage that runs. The work stays in the working copy: free some space, then
run `/bmad-loop`.

## Models

| Stage | Model |
| --- | --- |
| `review`, `test-review`, `atdd`, `trace` | `anthropic/claude-fable-5-2` |
| `plan`, `build`, `close` | `anthropic/claude-opus-5-6` |

The defaults are in `extensions/bmad-orchestrator/policy.ts`. Both models must be in the `models`
list of the `bmad` recipe. A `/skill:bmad-code-review`, `/skill:bmad-review` or
`/skill:bmad-testarch-*` that you start by hand gets the review model too. Inside another skill's
session, `_bmad/custom/bmad-review.toml` and the `bmad-testarch-*` overrides launch their subagents
with the review model. For a personal override, write `.pi/bmad/model-policy.json` (not tracked):

```json
{ "presets": { "review": { "model": "anthropic/claude-fable-5-2", "thinking": "high", "fallback": "anthropic/claude-opus-5-6" } } }
```

### Fallback model

A preset can name a `fallback` model. The review model (`review`, `test-review`, `atdd`, `trace`)
falls back to `anthropic/claude-opus-5-6` by default. The work stages have no fallback.

When a request of a stage session fails after Pi's own retries (for example `429 rate_limit_error`
at a usage limit), and the stage is not complete, the loop switches that session to the fallback
model. Then it sends a message that tells the agent to continue the stage. The switch does not count
as a continue message. It occurs one time for each stage session: if the fallback model fails too,
the usual continue messages follow. The panel shows the fallback model. The next stage starts on its
own model again.

## Configuration (`flow.json`)

| Key | Meaning |
| --- | --- |
| `highRiskStories` | Story IDs that take the high-risk path. |
| `maxLaunchesPerStory` | The maximum number of stage sessions for one story. |
| `unattended` | `true`: the rules of "Unattended loop" above apply. The loop approves plans, blocks questions and sends continue messages to a stage that waits. |
| `maxNudgesPerStage` | The continue messages to one stage before the loop stops. |
| `stopAtEpicEnd` | `true`: the loop stops when the next story is in another epic. `false`: it continues. |
| `cleanBelowGiB` | The free disk space, in GiB, below which the loop cleans and goes on. `0` is off. |
| `stopBelowGiB` | The free disk space, in GiB, below which the loop stops, when the cleanup was not sufficient. |

The loop state is in `.pi/bmad/loop-state.json` (not tracked).

## Removed from `pi-bmad-flow`

- `bmad_worktree` and the `bmad-epic-pipeline-worktree` skill: they run `git`, and this repository
  uses jj only.
- `/bmad-start`, `/bmad-review`, `/bmad-gate`, `/bmad-phase`, the story packets and the TEA gate
  router: they start `bmad-create-story` and `bmad-dev-story`, which this project does not use.
- The compaction hook: it replaced the conversation summary with one BMAD status line.
- The `bmad_orchestrator` tool, the plain-English routing, the fixtures and the publish scripts.

## Test

Run `node --test .pi/extensions/bmad-flow/tests/*.test.mjs` in the repository root.
`tests/bmad-flow-stubs.mjs` holds the shared project folder, stub Pi and stub context.

# Version control: Jujutsu (jj)

This guide selects jj for this project; it does not initialise, convert or rewrite a repo.
Before VCS work, verify jj is available in the agreed environment and the target
workspace is already a jj workspace. If either is missing, stop and ask for setup;
unattended work reports `blocked`. Never silently initialise jj or fall back to Git.
A colocated Git backend is supported, but the agent-facing interface remains jj.

## Hard rules

- Never run `git` commands, including read-only status, diff or log commands. Translate
  upstream Git/HEAD/index/branch instructions using the table below.
- The only mutating jj commands an agent may run are `jj new`, `jj describe`, and
  for any bookmark except `main`: `jj bookmark create`, `jj bookmark set` and
  `jj git push --bookmark <name>` (it also creates and tracks a new remote bookmark).
  Move a bookmark forward only: its current target must be an ancestor of the new
  target, and `conflicts() & ::<target>` must be empty. Never pass `--allow-backwards`,
  never delete, rename, forget or force-push a bookmark, and never push `--all`.
- `main` stays with the user: never create, set, move or push it.
- Push `develop` only at story close and at epic end (see "Pushing"); not during a story.
- Fetches, history edits, squash, split, rebase, abandon, restore, edit, undo,
  operation restore and repository setup stay with the user. Never hide
  prohibited operations inside a script, alias or wrapper.
- `jj describe` only ever targets `@`. Never `jj describe -r` another revision: that
  rewrites history.
- Read-only inspection through `jj st`, `jj log`, `jj diff`, `jj show`, `jj file list`,
  `jj bookmark list` and `jj op log` is allowed. Most jj commands snapshot the working
  copy into `@`: nominally read-only does not mean zero metadata changes.
- There is no staging index. Interpret a staged/uncommitted diff request as the
  current change `@`; never stage files.
- A shipped BMAD evidence helper that internally reads Git may be used only after
  checking that it is read-only and permitted. It is not permission for direct Git
  calls or hidden writes. In a conventional single-parent colocated workspace Git's
  HEAD follows the working-copy parent, not the current working-copy contents.
  Supplement helper output with jj evidence covering `@`; never treat it as the full diff.

These are workflow instructions, not an operating-system permission boundary.

## One repository, several products

Veltide is one jj repository. Each product is a folder with its own BMAD installation, and all of
them share this history. `<product>` below is the name of the product folder that contains `_bmad/`.

- Work from the product folder and change only files inside it. A change to another product, to the
  Veltide root or to shared code is cross-product work: stop and hand it to the portfolio manager
  (`bmad-agent-portfolio`, in the Veltide root).
- Put the product in every story marker: `(<product>/story-1.3)`. Story numbers repeat between products.
- End each story diff with ` .` so that it contains only this product's files.
- One product writes in a working copy at a time. When `@` or an unfinished stage below it belongs to
  another product, stop and ask. For parallel work the user adds a separate jj workspace.

## One change per stage

The agent performs the permitted `jj new` / `jj describe` commands, rather than
handing them to the user. Planning, ATDD (high-risk stories), implementation, and
review/closure are separate stages. Read-only work needs no new change. Resume an existing stage in
its existing change only after verifying its identity and scope; a spec status
alone is not proof. Resuming Build implementation after ATDD is a new stage, not
resuming the earlier planning change.

Do not mutate VCS merely because a persona greeted the user or a workflow activated.
Once the actual target/stage is known and its applicable approval gate has passed,
prepare the stage immediately before its first file write:

1. Classify `@`:

   ```sh
   jj log -r @ --no-graph -T 'if(empty, "empty", "changed") ++ " " ++ if(description, "described", "undescribed") ++ "\n"'
   ```

   | Current change | Action for a genuinely new stage |
   | --- | --- |
   | `empty undescribed` | Reuse `@`; do not create an unnecessary child. |
   | `changed described` or `empty described` | Run `jj new` to start a fresh change. |
   | `changed undescribed` | Stop and ask; do not label or absorb unknown work. Unattended mode blocks with `undescribed changes in jj working copy`. |

2. Give the stage a provisional Conventional Commits subject with `jj describe -m`.
   For tracked stories retain the exact `(<product>/story-<epic>.<story>)` marker in each stage:
   `docs(environments/story-1.3): plan profile editing`, `test(environments/story-1.3): add acceptance tests`,
   `feat(environments/story-1.3): implement profile editing`, or
   `fix(environments/story-1.3): address review findings`. Use the actual stable story identity;
   if a project cannot use this marker, agree and record its equivalent before work.
3. When the stage finishes, replace the provisional description with its final
   Conventional Commits message. Pass subject, blank line and body as one `-m`
   argument. Separate `-m` arguments starting with `- ` can be parsed as flags.

Keep stage/change identities and evidence in existing mutable notes, checklists or
review artifacts. A change ID is stable as
the change evolves; its commit ID is not. Evidence must name the actual observed
commit/build/run, and later edits require fresh verification.

### No commit-message hand-off

The agent records the message itself with `jj describe`. Keep the upstream subject,
body and Spec-footer conventions, but override any instruction to finish with a
fenced commit-message draft or ask the user to copy/commit it. Instead finish with
one line naming the described change and subject. Build Auto may retain its spec's
`### Commit message` subsection as a record. On a halt after writing files, describe
only the work actually done and keep the blocker; never turn a description into
approval or delivery. Do not mutate an unrelated change merely to finalise a report.

## Story stages

Planning artifacts (brief, PRD, UX, architecture, epics/stories, specs) follow the same
rule: one described change per planning step, e.g. `docs(environments/prd): draft product requirements`.

A story follows `story-lifecycle.md`:

**Build planning -> ATDD (high-risk stories only) -> Build implementation -> review.**

ATDD's failing tests and checklist get their own change. Never delete, skip or weaken a
test only to make delivery pass.

Build starts the implementation stage after the user approves the plan. After starting
that stage, record `baseline_commit` as the full commit ID of its single parent `@-`.
Keep an existing baseline when genuinely resuming that implementation stage. If the
parent or stage identity is ambiguous, stop; never guess or rewrite the baseline.

## Git -> jj translations

| BMAD asks for | Use |
| --- | --- |
| Clean working tree | Classify `@`; unknown `changed undescribed` work blocks. |
| Writable VCS metadata | `jj st`; failure blocks with `version-control metadata not writable`. |
| Current branch | `jj log -r '::@' -n 10`; inspect the nearest ancestor bookmark, not an assumed branch name. |
| Current working change / parent | `@` / `@-`; check for a single parent before treating it as one baseline. |
| `baseline_commit` | After the implementation stage starts: `jj log -r @- --no-graph -T commit_id`. |
| Diff since the stored baseline | `jj diff --git --from <baseline_commit> --to @ .` New non-ignored files are included. |
| Staged/uncommitted/current-change diff | `jj diff --git .` |
| Branch diff | Resolve the agreed base; `jj diff --git --from 'fork_point(<base> \| @)' --to @`. Do not assume a bookmark named main exists. |
| Revision range | `jj diff --git --from <from> --to <to>`. |
| One revision | `jj show --git <rev>`. |
| Selected files | `jj diff --git <path> ...`. |
| Summary / numstat | `jj diff --stat` for summary; use the Git-format patch for details, not a fabricated numstat equivalent. |
| History | `jj log -r '<base>..<head>'`; use `--no-graph -T 'description ++ "\n"'` when only messages are needed. |
| Ancestor check | `jj log -r '<ancestor> & ::<descendant>' --no-graph -T commit_id`. Empty output means no match. |
| Commit preparation | Start/reuse the correct stage and describe it; never run another mutating VCS operation. |

## Review the full story, not just the last change

For a story with ATDD, the implementation's `baseline_commit` already includes the
ATDD change. Preserve that field, but do not use it alone to scope a story review:
otherwise the acceptance-test change can be omitted. Resolve the planning, ATDD, implementation and review-stage change IDs
from their recorded identities and the verified story marker on `::@`.

For a conventional marker, inspect:

```sh
jj log -r 'description(substring:"(<product>/story-<epic>.<story>)") & ::@'
```

Call the **verified** set of this story's stages `S` below; `S` is explanatory notation,
not a configured jj alias. Inspect the earliest stage's parent and current top stage,
resolve them to concrete commit IDs, then run:

```sh
jj diff --git --from <full_story_base_commit> --to <reviewed_tip_commit> .
```

The range must include ATDD (when present), implementation, and review fixes/status artifacts. A
matching description alone is not authoritative: confirm project/story identity,
ancestry, scope and that no unrelated work is swept into the range. Multiple roots,
ambiguous names, a missing stage or an unrelated intervening change require user
resolution. Record the review range separately; never silently change the spec's
implementation baseline to make a range fit.

Entering review is a new stage before the first fix, review artifact or status write. Use the same reuse/resume rules. Finalise the review
change description, run checks after the last patch, and review review-time code/test
fixes too. Later edits invalidate affected evidence; do not close from stale results.

## Pushing: `develop` at story close, `main` at epic end

| When | Who | Push |
| --- | --- | --- |
| During a story | nobody | None. Every stage change stays local. |
| Story close | the agent, without a question | `develop`, one time |
| Epic end | the user | `main`, to the green `develop` commit |

A push shares work; it is not closure. Push any other bookmark, or `develop` at another
time, only when the user asks.

### Story close

Close a story (`close_story` in Portfolio) only after these steps, in this order:

1. The story's review is complete (`story-lifecycle.md`): the Build review layers, plus
   a fresh-session Code Review for a high-risk story. Required findings are resolved;
   each deferral is an item in Portfolio (`portfolio-tracker.md` "Items").
2. The project gate (`story-lifecycle.md` "Gate and CI") passed after the final patch.
3. `conflicts() & ::@` is empty and the story stages have final descriptions. The push carries every
   change below it, so it must not contain another product's unfinished story: if it does, stop and ask.
4. Set `develop` to the top story change and push it with `jj git push --bookmark develop`.
   Do not ask first: this rule is the user's standing agreement. If no remote exists, stop and report it. Inspect the bookmark and
   its ancestry before the move; never move it backwards or sideways.
5. The pushed commit has a green CI run on `develop`, with `e2e` passed and not skipped where the product has it
   (`story-lifecycle.md` "Gate and CI"). Never substitute a partial run. If
   CI is red, fix the defect in a new change and push `develop` again.

Then record the closure (sprint status, spec) in a new local change. Do not push
that change by itself: it goes out with the next push.

On any failure, keep the story open and list the blockers. Do not close an epic
because its latest story passed.

### Epic end

An epic ends when its last story is `done`. Do these steps after the trace report exists
(`story-lifecycle.md` "Epic end"):

1. Push `develop` one more time. This push carries the closure record of the last story
   and the trace report.
2. Wait for a green CI run for that commit.
3. Show the user these commands in a fish code block, with `<n>` set to the epic number, then stop:

   ```fish
   jj bookmark set main -r develop
   jj git push --bookmark main
   jj tag set <product>-epic-<n> -r develop
   git push origin <product>-epic-<n>
   ```

Never run them: `main` and tags are the user's. `main` does not move between epic ends. Red CI,
a trace FAIL or a missing report means no commands: report the reason.

## Provenance

CLI semantics were checked against
https://docs.jj-vcs.dev/latest/faq/ and
https://docs.jj-vcs.dev/latest/guides/cli-revision-options/.

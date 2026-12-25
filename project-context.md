# Project Context

Universal invariants for every agent. Detailed operating procedures load only when their
operation is needed, as listed below.

## This product

This folder is one product of the Veltide platform, with its own BMAD installation and `_bmad-output/`.

- `README.md` holds this product's scope. Product-specific rules go in this folder's `AGENTS.md`.
- `../_bmad-output/planning-artifacts/` holds the platform brief and cross-product decisions. They
  bind this product: raise a conflict, never override one silently.
- `../_bmad-output/planning-artifacts/landscape.md` says what each product owns. UX, architecture and epics start only
  after the platform review approved the current PRD (`prd-check`). Each later change of the PRD needs a new review.
- `../platform/products.toml` lists the other products and the dependencies between them.
- This file and `_bmad/custom/` are shared by every product and synced from `../platform/shared/`.
  Change them there, from the Veltide root.

## Universal ethos (methodology-agnostic)

The best work is the work never done. Lazy means efficient, not careless. Before proposing
ANY artifact — story, requirement, design, or code — stop at the first rung that holds:

1. Does this need to exist at all? Speculative need = skip it, say so in one line. (YAGNI)
2. Does something we already have cover it? Use it.
3. Can it be one line / one paragraph? Make it that.
4. Only then: the minimum that works.

Question complex requests: "Do you actually need X, or does Y cover it?" Ship the lazy
version and flag it in the same response. Default to the answer you can defend; don't stall.

## When writing code (universal hygiene only)

- Reach for the standard library / a native platform feature / an already-installed dep before new code.
- Explicit over implicit: no hidden globals, no magic; type public signatures.
- Don't abstract speculatively or add boilerplate/dependencies nobody asked for; wait for the
  third occurrence before extracting an abstraction.

### Never lazy about

Input validation at trust boundaries, error handling that prevents data loss, security,
accessibility, anything explicitly requested. Fail fast: validate at the boundary, raise at
the source — never swallow an error to keep going.

### Simplifications

Mark intentional shortcuts with a `ponytail:` comment; if the shortcut has a known ceiling
(global lock, O(n²) scan, naive heuristic), name the ceiling and the upgrade path.

### Testing

Non-trivial logic leaves ONE runnable check behind — the smallest thing that fails if the
logic breaks (assert self-check or one small test; no frameworks/fixtures unless warranted).
Trivial one-liners need no test. Never delete a test to make it pass.

## Story lifecycle

The acceptance criteria in `epics.md` are the source of truth. Follow
`_bmad/custom/story-lifecycle.md`: plan, build the code and its tests together, review, then done
after green CI. High-risk stories add ATDD before the code and a fresh-session Code
Review. Never invent an approval, weaken a test only to make it pass, or call a
story done from Build alone. Change scope or a higher-level artifact through Correct Course.

## Tracker (Portfolio)

Portfolio owns story and epic status, approvals, questions, deferred work and decisions. Use the
`portfolio` MCP tools as `_bmad/custom/portfolio-tracker.md` says. `sprint-status.yaml` is generated
from Portfolio: never edit it, also when a stock BMAD step says so. Only the user approves a plan or
closes an epic.

## Version control (jj)

Use jj, never git. Agents may run `jj new` and `jj describe` on the current change. An agent pushes
`develop` one time at the close of each story, forward only, and not during a story (jj-vcs.md
"Pushing"). `main` moves only at the end of an epic, and only the user moves it. History edits and
setup stay with the user. Stop on unknown work or a missing jj workspace; never silently initialise it or fall
back to Git.

## Guardrails

A red check is a defect to fix; never bypass a check to finish. Vera (`bmad-agent-steward`) and
Agent Readiness (AR) run only when the user asks. Only the user's explicit decision authorises a mechanism
change.

## Methodology & structure

Every Veltide product with code uses Locality of Behaviour (`_bmad/custom/locality-of-behaviour.md`).
Follow the user's recorded engineering principles, environment boundary and checks in
docs/agent-readiness.md. Do not impose another methodology, a CI provider or a developer environment.
Keep production credentials out; never describe host-user access as sandboxed.

## Feedback loop

Mechanical feedback beats agent memory: change -> check -> diagnostic -> correction -> recheck.
Use the fastest relevant check after a bounded change. The project gate (story-lifecycle.md
"Gate and CI") is the handoff check and CI is the backstop. Prompts, skills and docs are soft guidance.

## Operating procedures — load on demand

Do not preload every manual. Read the applicable procedure completely before its operation;
stop if it is missing rather than improvising. Reuse guidance already read while unchanged.

| Before this operation | Read |
| --- | --- |
| VCS commands, stage writes or closure recommendations | `_bmad/custom/jj-vcs.md` |
| A new source file or folder, a split of a file, or a structure review | `_bmad/custom/locality-of-behaviour.md` |
| Story planning, ATDD, implementation, review or closure | `_bmad/custom/story-lifecycle.md`, `_bmad/custom/portfolio-tracker.md` |
| Status, approvals, questions to the user, deferred work, bugs, decisions, or a change to `epics.md` | `_bmad/custom/portfolio-tracker.md` |
| AR, only when the user asks (Vera, `bmad-agent-steward`, menu AR) | `_bmad/custom/project-guidance.md`, `_bmad/custom/agent-readiness-workflow.md` |
| Work that touches another product or the Veltide root | Stop; hand it to `bmad-agent-portfolio` in the Veltide root |

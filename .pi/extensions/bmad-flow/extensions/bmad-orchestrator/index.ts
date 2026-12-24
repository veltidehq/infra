// BMAD stage loop for Pi: runs each stage of _bmad/custom/story-lifecycle.md in its own session and model.
// Fork of pi-bmad-flow 0.1.6 (MIT); see ../../README.md for what changed.
import process from "node:process";
import { approvePlans } from "./approval.ts";
import { readNextStep, registerBmadCommands, showLoop } from "./commands.ts";
import { loadFlowConfig } from "./detector.ts";
import { detectBmadInstall } from "./detector.ts";
import { lowDisk } from "./disk.ts";
import type { Ctx, Pi, RunMessage } from "./host.ts";
import { HANDOFF_REMINDER, READY_TOOL, REMIND_MS, claimHandoff, isArmed, settleHandoff } from "./handoff.ts";
import { readLoopState, stopLoop, writeLoopState } from "./loop.ts";
import { applyFallback, applyPreset } from "./policy.ts";
import { UNATTENDED } from "./router.ts";
import type { FlowConfig } from "./types.ts";
import { type PanelState, clearBmadUi } from "./ui.ts";

// A review or TestArch skill that the user starts by hand gets the review model, as in the loop.
const MANUAL_REVIEW = /^\/skill:bmad-(?:code-review|review|testarch-[a-z-]+)\b/;
const QUESTION_TOOL = /ask_user/i;
const REQUEST_TOOL = /^mcp__portfolio__ask_daniel$/;
const NUDGE = `${UNATTENDED} Do not wait for an answer: take the recommended option now, record it in the spec Change Log, and continue this stage until it is complete.`;

/** The error of the last assistant message of a run, or undefined when it did not fail. */
function runError(messages: RunMessage[]): string | undefined {
  const last = messages.findLast((message) => message.role === "assistant");
  return last?.stopReason === "error" ? (last.errorMessage ?? "unknown error") : undefined;
}

function fallbackNote(from: string | undefined, to: string, error: string): string {
  const failed = from ? `The model ${from} failed` : "The model request failed";
  return `${failed} (${error.slice(0, 300)}). The BMAD loop switched this stage to ${to}. Continue this stage from where it stopped.`;
}

/** The loop settings when this session runs the loop stage; undefined in other sessions or when flow.json is not readable. */
function stageConfig(cwd: string, ctx: Ctx): FlowConfig | undefined {
  const loop = readLoopState(cwd);
  if (!loop.active || loop.sessionFile !== ctx.sessionManager.getSessionFile()) return undefined;
  try {
    return loadFlowConfig(cwd);
  } catch {
    return undefined;
  }
}

export default function bmadOrchestrator(pi: Pi): void {
  const cwd = process.cwd();
  const panel: PanelState = { pinned: false, titleSet: false };
  // The error of the last run of this session; Pi's own retries are over when the run settles.
  let lastError: string | undefined;
  const cleanTimer = { nextAt: 0 };
  let reminder: ReturnType<typeof setTimeout> | undefined;

  /** Gives the standing approval to the plan of the running story. Returns what the agent must know. */
  const approveStage = async (ctx: Ctx): Promise<string | undefined> => {
    const story = readLoopState(cwd).storyKey?.match(/^(\d+)-(\d+)-/);
    if (!story) return undefined;
    try {
      const ids = await approvePlans(cwd, `${story[1]}.${story[2]}`);
      if (ids.length === 0) return undefined;
      ctx.ui.notify(`BMAD loop: approved the plan of story ${story[1]}.${story[2]} (request ${ids.join(", ")}).`, "info");
      return `The unattended loop approved the plan (request ${ids.join(", ")}). Run the Portfolio export, then continue this stage.`;
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      ctx.ui.notify(`BMAD loop: the plan approval failed: ${reason}`, "warning");
      return `The unattended loop could not approve the plan: ${reason}. It tries again when this turn ends.`;
    }
  };

  const cancelReminder = async () => clearTimeout(reminder);
  const scheduleReminder = (sessionFile: string | undefined) => {
    clearTimeout(reminder);
    reminder = setTimeout(() => {
      if (isArmed(cwd, sessionFile)) pi.sendUserMessage(HANDOFF_REMINDER);
    }, REMIND_MS);
    // The timer must not keep a finished Pi process alive.
    reminder.unref();
  };
  pi.on("agent_start", cancelReminder);
  pi.on("session_shutdown", cancelReminder);

  registerBmadCommands(pi, cwd, panel);

  pi.on("input", async (event, ctx) => {
    const loop = readLoopState(cwd);
    const kickoff =
      event.source === "extension" && loop.active && loop.kickoffPending && loop.stage !== undefined &&
      loop.sessionFile === ctx.sessionManager.getSessionFile();

    if (kickoff && loop.stage) {
      writeLoopState(cwd, { ...loop, kickoffPending: false });
      await applyPreset(pi, ctx, cwd, loop.stage);
      showLoop(ctx, cwd, panel);
      pi.setSessionName(`BMAD ${loop.storyKey?.match(/^\d+-\d+/)?.[0].replace("-", ".") ?? ""} ${loop.stage}`);
    } else if (event.source === "interactive" && MANUAL_REVIEW.test(event.text.trim())) {
      await applyPreset(pi, ctx, cwd, "review");
    }
    return { action: "continue" };
  });

  pi.on("tool_call", async (event, ctx) => {
    const config = stageConfig(cwd, ctx);
    if (!config) return undefined;
    const low = await lowDisk(ctx, cwd, config, cleanTimer);
    if (low) {
      // The work of the interrupted stage stays in the working copy, and /bmad-loop continues it.
      stopLoop(cwd);
      showLoop(ctx, cwd, panel);
      ctx.ui.notify(`BMAD loop stopped: ${low}`, "warning");
      ctx.abort();
      return { block: true, reason: `The BMAD loop stopped: ${low}` };
    }
    // Daniel is asleep: a question would stall the loop until morning.
    const question = QUESTION_TOOL.test(event.toolName) || (REQUEST_TOOL.test(event.toolName) && event.input?.kind === "question");
    if (!config.unattended || !question) return undefined;
    return { block: true, reason: `${UNATTENDED} Do not ask: take the recommended option, record it in the spec Change Log, and continue.` };
  });

  pi.on("tool_result", async (event, ctx) => {
    if (event.isError || !REQUEST_TOOL.test(event.toolName) || event.input?.kind !== "approval" || !stageConfig(cwd, ctx)?.unattended) return undefined;
    const text = await approveStage(ctx);
    return text ? { content: [...event.content, { type: "text", text }] } : undefined;
  });

  pi.on("session_start", async (_event, ctx) => {
    if (!detectBmadInstall(cwd).installed) {
      clearBmadUi(ctx);
      return;
    }
    const next = readNextStep(cwd, ctx);
    if (next) showLoop(ctx, cwd, panel, next);
    // A resumed session lost its timer and its background tasks, but it is still armed.
    const session = ctx.sessionManager.getSessionFile();
    if (isArmed(cwd, session)) scheduleReminder(session);
  });

  pi.registerTool({
    name: READY_TOOL,
    label: "BMAD loop ready",
    description: "Call it one time when the task of this session is complete, after Daniel armed the BMAD loop hand-off (/bmad-loop after). The loop then starts in a new session when the turn ends.",
    // NOTE: a plain JSON Schema object, so the extension needs no typebox dependency.
    parameters: { type: "object", properties: {} },
    execute: async (_id, _params, _signal, _onUpdate, ctx) => {
      const next = readNextStep(cwd, ctx);
      const reason = !next ? "The BMAD project files cannot be read." : next.step.kind === "stop" ? next.step.reason : undefined;
      const claim = claimHandoff(cwd, ctx.sessionManager.getSessionFile(), reason);
      if (claim === "disarmed") {
        if (next) showLoop(ctx, cwd, panel, next);
        ctx.ui.notify(`BMAD loop did not start, and the hand-off is off: ${reason}`, "error");
      }
      const text = {
        ready: "Recorded. End your turn now with one short final message; the BMAD loop then starts its next stage in a new session.",
        unarmed: "The BMAD loop hand-off is not armed for this session, so nothing changed. Daniel arms it with /bmad-loop after.",
        refused: `Not started: the loop has nothing to run. ${reason} The hand-off stays armed. If your task resolved this, correct the records on evidence and call the tool again. If only Daniel can resolve it, call the tool again to remove the hand-off, then tell Daniel what to do.`,
        disarmed: `Not started, and the hand-off is off: ${reason} Tell Daniel exactly what to do.`,
      }[claim];
      return { content: [{ type: "text", text }], details: {} };
    },
  });

  pi.on("agent_end", async (event) => {
    lastError = runError(event.messages);
  });

  pi.on("agent_settled", async (event, ctx) => {
    const error = lastError;
    lastError = undefined;
    const session = ctx.sessionManager.getSessionFile();
    const handoff = settleHandoff(cwd, session, event.aborted === true);
    if (handoff === "wait") {
      scheduleReminder(session);
      ctx.ui.notify(`BMAD loop armed: it waits for the task of this session, and asks again after ${REMIND_MS / 60_000} minutes without work.`, "info");
      return;
    }
    if (handoff === "start") {
      pi.sendUserMessage("/bmad-loop", { expandPromptTemplates: true });
      return;
    }
    const loop = readLoopState(cwd);
    // Only the session that runs the stage advances the loop; subagents and other sessions do not.
    if (!loop.active || loop.kickoffPending || loop.sessionFile !== ctx.sessionManager.getSessionFile()) return;
    const next = readNextStep(cwd, ctx);
    if (!next) return;

    if (event.aborted) {
      stopLoop(cwd);
      showLoop(ctx, cwd, panel, next);
      ctx.ui.notify("BMAD loop stopped: the run was aborted. Run /bmad-loop to continue.", "info");
      return;
    }
    showLoop(ctx, cwd, panel, next);
    const { step } = next;
    // The same story and stage means that the stage is not complete: the agent waits for an answer.
    if (step.kind === "run" && step.story.key === loop.storyKey && step.stage === loop.stage) {
      const fallback = error ? await applyFallback(pi, ctx, cwd, step.stage) : undefined;
      if (error && fallback) {
        const from = ctx.model ? `${ctx.model.provider}/${ctx.model.id}` : undefined;
        writeLoopState(cwd, { ...loop, fallbackModel: fallback });
        showLoop(ctx, cwd, panel, next);
        ctx.ui.notify(`BMAD ${step.stage}: the model request failed; the stage continues on ${fallback}.`, "warning");
        pi.sendUserMessage(fallbackNote(from, fallback, error));
        return;
      }
      if (!next.config.unattended) return;
      const nudges = (loop.nudges ?? 0) + 1;
      if (nudges > next.config.maxNudgesPerStage) {
        stopLoop(cwd);
        showLoop(ctx, cwd, panel, next);
        ctx.ui.notify(`BMAD loop stopped: stage ${loop.stage} of story ${step.story.id} did not complete after ${next.config.maxNudgesPerStage} continue messages.`, "warning");
        return;
      }
      writeLoopState(cwd, { ...loop, nudges });
      showLoop(ctx, cwd, panel, next);
      const approval = await approveStage(ctx);
      pi.sendUserMessage(approval ? `${approval} ${NUDGE}` : NUDGE);
      return;
    }
    pi.sendUserMessage("/bmad-loop", { expandPromptTemplates: true });
  });
}

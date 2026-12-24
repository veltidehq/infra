// The loop state file and the launch of one stage in a new Pi session.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { getBmadPaths } from "./detector.ts";
import type { CommandCtx } from "./host.ts";
import type { LoopState, NextStep } from "./types.ts";

const IDLE: LoopState = { active: false, launches: 0, updatedAt: "" };

export function readLoopState(cwd: string): LoopState {
  const { loopStatePath } = getBmadPaths(cwd);
  if (!existsSync(loopStatePath)) return IDLE;
  try {
    return { ...IDLE, ...(JSON.parse(readFileSync(loopStatePath, "utf8")) as Partial<LoopState>) };
  } catch {
    return IDLE;
  }
}

export function writeLoopState(cwd: string, state: Omit<LoopState, "updatedAt">): LoopState {
  const { loopStatePath } = getBmadPaths(cwd);
  const saved = { ...state, updatedAt: new Date().toISOString() };
  mkdirSync(dirname(loopStatePath), { recursive: true });
  writeFileSync(loopStatePath, `${JSON.stringify(saved, null, 2)}\n`, "utf8");
  return saved;
}

/** Stops the loop. An armed hand-off stays armed: only /bmad-stop, a refusal or a started stage removes it. */
export function stopLoop(cwd: string): LoopState {
  return writeLoopState(cwd, { ...readLoopState(cwd), active: false, kickoffPending: false });
}

/**
 * Opens a new session and starts the stage there. The new session's extension instance applies the
 * stage model when the kickoff message arrives (index.ts, `input`).
 */
export async function launchStage(ctx: CommandCtx, cwd: string, step: Extract<NextStep, { kind: "run" }>, launches: number): Promise<void> {
  await ctx.waitForIdle();
  const pending = {
    active: true,
    storyKey: step.story.key,
    stage: step.stage,
    kickoffPending: true,
    launches,
    nudges: 0,
    startedAt: new Date().toISOString(),
  };
  writeLoopState(cwd, pending);

  const result = await ctx.newSession({
    parentSession: ctx.sessionManager.getSessionFile(),
    // NOTE: after the replacement the old `pi` and `ctx` are stale and throw; use only `next` here.
    withSession: async (next) => {
      writeLoopState(cwd, { ...pending, sessionFile: next.sessionManager.getSessionFile() });
      next.ui.notify(`BMAD loop: story ${step.story.id}, stage ${step.stage}. ${step.reason}`, "info");
      await next.sendUserMessage(step.prompt, { expandPromptTemplates: true });
    },
  });

  if (result.cancelled) {
    stopLoop(cwd);
    ctx.ui.notify("BMAD loop stopped: the new session was not created.", "warning");
  }
}

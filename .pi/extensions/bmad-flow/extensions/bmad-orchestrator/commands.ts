// The slash commands: /bmad-status, /bmad-next, /bmad-loop, /bmad-stop and /bmad-decisions.
import { detectBmadInstall, detectEpicStates, detectStoryStates, loadFlowConfig, tracePath } from "./detector.ts";
import { lowDisk } from "./disk.ts";
import type { CommandCtx, Ctx, Pi } from "./host.ts";
import { HANDOFF_NOTE, armHandoff, blockedNote, disarmHandoff } from "./handoff.ts";
import { launchStage, readLoopState, stopLoop } from "./loop.ts";
import { resolvePreset } from "./policy.ts";
import { decisionReportPath, writeDecisionReport } from "./report.ts";
import { decideNextStep } from "./router.ts";
import type { FlowConfig, LoopState, NextStep, Stage } from "./types.ts";
import { type LoopView, type PanelState, applyLoopUi, describeStep, projectName, shownStage } from "./ui.ts";

/** The next step from the project files, or undefined (with a message) when the project cannot be read. */
export function readNextStep(cwd: string, ctx: Ctx): { step: NextStep; config: FlowConfig } | undefined {
  if (!detectBmadInstall(cwd).installed) {
    ctx.ui.notify("No BMAD installation found at _bmad/_config/manifest.yaml.", "warning");
    return undefined;
  }
  try {
    const config = loadFlowConfig(cwd);
    const stories = detectStoryStates(cwd, config);
    return { step: decideNextStep(stories, config, detectEpicStates(cwd, stories)), config };
  } catch (error) {
    ctx.ui.notify(`BMAD loop: ${error instanceof Error ? error.message : String(error)}`, "error");
    return undefined;
  }
}

/** The model of the shown stage: the fallback when the running stage switched to it. */
function shownModel(cwd: string, loop: LoopState, stage: Stage | undefined): string {
  if (!stage) return "none";
  if (loop.active && loop.fallbackModel && stage === loop.stage) return loop.fallbackModel;
  return resolvePreset(cwd, stage).model;
}

/** Reads the loop state and the next step, then shows them in the Pi UI. */
export function showLoop(ctx: Ctx, cwd: string, panel: PanelState, next = readNextStep(cwd, ctx)): void {
  if (!next) return;
  const loop = readLoopState(cwd);
  const stage = shownStage(loop, next.step);
  const view: LoopView = {
    loop,
    step: next.step,
    stories: detectStoryStates(cwd, next.config),
    config: next.config,
    model: shownModel(cwd, loop, stage),
    thisSession: loop.active && loop.sessionFile === ctx.sessionManager.getSessionFile(),
    project: projectName(cwd),
  };
  applyLoopUi(ctx, view, panel);
}

function describePlan(cwd: string, step: NextStep): string[] {
  if (step.kind === "stop") return [`Next: none. ${step.reason}`];
  const preset = resolvePreset(cwd, step.stage);
  return [
    `Next: story ${step.story.id} (${step.story.key}), stage ${step.stage}.`,
    `Why: ${step.reason}`,
    `Model: ${preset.model}, thinking ${preset.thinking}.`,
    `Kickoff: ${step.prompt.split("\n")[0]}`,
  ];
}

export function registerBmadCommands(pi: Pi, cwd: string, panel: PanelState): void {
  pi.registerCommand("bmad-status", {
    description: "Show or hide the BMAD loop panel: the loop state, the story, its stages and the next stage",
    handler: async (_args, ctx) => {
      const next = readNextStep(cwd, ctx);
      if (!next) return;
      const loop = readLoopState(cwd);
      // While the loop runs, the panel always shows; the command pins it for the time the loop is off.
      panel.pinned = loop.active || !panel.pinned;
      showLoop(ctx, cwd, panel, next);
      const modules = detectBmadInstall(cwd).modules.join(", ") || "none";
      const state = loop.active ? `on (story ${loop.storyKey}, stage ${loop.stage})` : "off";
      ctx.ui.notify(`BMAD loop ${state}. Next: ${describeStep(next.step)}. Modules: ${modules}.`, "info");
    },
  });

  pi.registerCommand("bmad-next", {
    description: "Show the next stage, its model and its kickoff message; start nothing",
    handler: async (_args, ctx) => {
      const next = readNextStep(cwd, ctx);
      if (!next) return;
      for (const line of describePlan(cwd, next.step)) ctx.ui.notify(line, "info");
      showLoop(ctx, cwd, panel, next);
    },
  });

  pi.registerCommand("bmad-loop", {
    description: "Run the next story stage in a new session, then continue with each following stage; `after`: start when this session's task is complete",
    handler: async (args, ctx: CommandCtx) => {
      const next = readNextStep(cwd, ctx);
      if (!next) return;
      if (args.trim() === "after") {
        const session = ctx.sessionManager.getSessionFile();
        if (readLoopState(cwd).active || !session) {
          ctx.ui.notify(session ? "BMAD loop is on: run /bmad-stop first, then /bmad-loop after." : "BMAD loop: this session has no file, so it cannot hand off.", "warning");
          return;
        }
        armHandoff(cwd, session);
        showLoop(ctx, cwd, panel, next);
        const blocked = next.step.kind === "stop" ? next.step.reason : undefined;
        ctx.ui.notify(`BMAD loop armed: it starts when this session's task is complete. Next: ${describeStep(next.step)}. /bmad-stop disarms it.`, "info");
        if (blocked) ctx.ui.notify(`BMAD loop: the task of this session must resolve this first, or the loop cannot start: ${blocked}`, "warning");
        // A new session would end a turn in progress, so the note waits for the turn.
        await ctx.waitForIdle();
        pi.sendUserMessage(blocked ? HANDOFF_NOTE + blockedNote(blocked) : HANDOFF_NOTE);
        return;
      }
      const { step, config } = next;
      if (step.kind === "stop") {
        stopLoop(cwd);
        showLoop(ctx, cwd, panel, next);
        const armed = readLoopState(cwd).handoffSessionFile ? " The hand-off stays armed: the loop starts when the task of the armed session is complete." : "";
        ctx.ui.notify(`BMAD loop has nothing to run now. ${step.reason}${armed}`, "warning");
        return;
      }

      const prior = readLoopState(cwd);
      const priorEpic = prior.storyKey?.match(/^(\d+)-/)?.[1];
      if (config.stopAtEpicEnd && prior.active && priorEpic && priorEpic !== step.story.epic) {
        stopLoop(cwd);
        showLoop(ctx, cwd, panel, next);
        ctx.ui.notify(
          `BMAD loop stopped: epic ${priorEpic} is complete. Read ${tracePath(priorEpic)} and ${decisionReportPath(priorEpic)}, move main (jj-vcs.md "Epic end"), then run /bmad-loop for epic ${step.story.epic}.`,
          "info",
        );
        return;
      }
      const launches = prior.storyKey === step.story.key ? prior.launches + 1 : 1;
      if (launches > config.maxLaunchesPerStory) {
        stopLoop(cwd);
        showLoop(ctx, cwd, panel, next);
        ctx.ui.notify(
          `BMAD loop stopped: story ${step.story.id} had ${config.maxLaunchesPerStory} stage sessions. Examine ${step.story.specPath}, then run /bmad-loop.`,
          "warning",
        );
        return;
      }
      if (step.stage === "trace") {
        // The trace session reads this report, so it exists before the kickoff.
        const report = writeDecisionReport(cwd, step.story.epic, detectStoryStates(cwd, config));
        ctx.ui.notify(`BMAD loop: wrote ${report} for the epic end.`, "info");
      }
      const low = await lowDisk(ctx, cwd, config);
      if (low) {
        stopLoop(cwd);
        showLoop(ctx, cwd, panel, next);
        ctx.ui.notify(`BMAD loop stopped: ${low}`, "warning");
        return;
      }
      await launchStage(ctx, cwd, step, launches);
    },
  });

  pi.registerCommand("bmad-decisions", {
    description: "Write the unattended decisions of an epic to one report: /bmad-decisions <epic>",
    handler: async (args, ctx) => {
      const next = readNextStep(cwd, ctx);
      if (!next) return;
      const stories = detectStoryStates(cwd, next.config);
      const fallback = next.step.kind === "run" ? next.step.story.epic : undefined;
      const epic = args.trim() || fallback;
      if (!epic || !stories.some((story) => story.epic === epic)) {
        ctx.ui.notify(`BMAD decisions: name an epic with stories, for example /bmad-decisions 1.`, "warning");
        return;
      }
      ctx.ui.notify(`BMAD decisions: wrote ${writeDecisionReport(cwd, epic, stories)}.`, "info");
    },
  });

  pi.registerCommand("bmad-stop", {
    description: "Stop the BMAD loop after the current stage; the current session continues",
    handler: async (_args, ctx) => {
      stopLoop(cwd);
      disarmHandoff(cwd);
      const next = readNextStep(cwd, ctx);
      if (next) showLoop(ctx, cwd, panel, next);
      ctx.ui.notify(`BMAD loop stopped. Next would be: ${next ? describeStep(next.step) : "unknown"}.`, "info");
    },
  });
}

// Shows the loop state in the Pi UI: a footer status, a panel above the editor, the terminal title and the working message.
import { basename } from "node:path";
import type { Colour, Ctx, Theme } from "./host.ts";
import type { FlowConfig, LoopState, NextStep, Stage, StoryState } from "./types.ts";

const KEY = "bmad";
const PLAIN: Theme = { fg: (_colour, text) => text, bold: (text) => text };

/** What the UI shows: the loop state, the next step and the stories of the sprint. */
export interface LoopView {
  loop: LoopState;
  step: NextStep;
  stories: StoryState[];
  config: FlowConfig;
  /** The model of the current stage, or of the next stage when the loop is off. */
  model: string;
  /** True when this Pi session runs the current stage. */
  thisSession: boolean;
  /** The project folder name, for the terminal title. */
  project: string;
}

/** The panel state of one extension instance: `/bmad-status` pins the panel while the loop is off. */
export interface PanelState {
  pinned: boolean;
  titleSet: boolean;
}

export interface Rendered {
  status: string;
  /** The panel above the editor; undefined hides it. */
  panel?: string[];
  /** The terminal title; undefined leaves it unchanged. */
  title?: string;
  /** The working message; undefined restores the default. */
  working?: string;
}

export function describeStep(step: NextStep): string {
  return step.kind === "run" ? `story ${step.story.id} ${step.stage}` : "none";
}

/** The stages of a story, in lifecycle order: a normal story plans inside Build. */
export function stagesOf(story: StoryState): Stage[] {
  return story.highRisk ? ["plan", "atdd", "build", "review", "test-review", "close"] : ["build", "close"];
}

function storyTitle(story: StoryState): string {
  const title = story.title?.replace(/^Story\s+\d+\.\d+:\s*/, "");
  return title || story.key.replace(/^\d+-\d+-/, "").replaceAll("-", " ");
}

function progressBar(done: number, total: number, theme: Theme): string {
  const width = 10;
  const filled = total === 0 ? 0 : Math.round((done / total) * width);
  return theme.fg("success", "█".repeat(filled)) + theme.fg("dim", "░".repeat(width - filled));
}

function clock(iso: string | undefined): string | undefined {
  if (!iso) return undefined;
  const time = new Date(iso);
  if (Number.isNaN(time.getTime())) return undefined;
  return `${String(time.getHours()).padStart(2, "0")}:${String(time.getMinutes()).padStart(2, "0")}`;
}

/** The stages with a mark: done ✓, current ●, next ▷, later ○. */
function stageLine(stages: Stage[], current: Stage | undefined, running: boolean, theme: Theme): string {
  const at = current ? stages.indexOf(current) : -1;
  const parts = stages.map((stage, index) => {
    if (at === -1 || index > at) return theme.fg("dim", `○ ${stage}`);
    if (index < at) return theme.fg("success", `✓ ${stage}`);
    return running ? theme.fg("accent", theme.bold(`● ${stage}`)) : theme.fg("warning", `▷ ${stage}`);
  });
  return parts.join(theme.fg("dim", " › "));
}

/** The stage that the UI describes: the running stage, else the next stage. */
export function shownStage(loop: LoopState, step: NextStep): Stage | undefined {
  if (loop.active) return loop.stage;
  return step.kind === "run" ? step.stage : undefined;
}

/** The story that the UI describes: the running story, else the next story. */
function focusStory(view: LoopView): StoryState | undefined {
  const key = view.loop.active ? view.loop.storyKey : view.step.kind === "run" ? view.step.story.key : undefined;
  return view.stories.find((story) => story.key === key);
}

/** The footer status: always shown, so the loop state is visible at a glance. */
function statusText(view: LoopView, target: string | undefined, theme: Theme): string {
  const { loop, config } = view;
  if (!loop.active && loop.handoffSessionFile) return `${theme.fg("warning", "◆ BMAD armed")} ${theme.fg("dim", `· next ${target ?? "none"}`)}`;
  if (!loop.active) return theme.fg("dim", `◇ BMAD off · next ${target ?? "none"}`);
  return `${theme.fg("accent", "◆ BMAD")} ${target ?? "?"} ${theme.fg("dim", `· ${loop.launches}/${config.maxLaunchesPerStory}`)}`;
}

/** The first panel line: the loop state and the progress of the story's epic. */
function headerLine(view: LoopView, story: StoryState | undefined, theme: Theme): string {
  const running = view.loop.active;
  const state = running ? theme.fg("success", view.loop.kickoffPending ? "starting" : "running") : theme.fg("muted", "off");
  const mode = view.config.unattended ? ` ${theme.fg("warning", "unattended")}` : "";
  const mark = theme.fg(running ? "accent" : "dim", running ? "●" : "○");
  const header = `${mark} ${theme.bold("BMAD loop")} ${state}${mode}`;
  if (!story) return header;
  const epic = view.stories.filter((candidate) => candidate.epic === story.epic);
  const done = epic.filter((candidate) => candidate.sprintStatus === "done").length;
  return `${header}${theme.fg("dim", "  │  ")}epic ${story.epic} ${progressBar(done, epic.length, theme)} ${done}/${epic.length} done`;
}

/** The model, the launch and continue-message counts and the start time of the stage. */
function factsLine(view: LoopView, theme: Theme): string {
  const { loop, config } = view;
  const facts = [`model ${view.model.replace(/^[^/]+\//, "")}`];
  if (loop.active) {
    facts.push(`launch ${loop.launches}/${config.maxLaunchesPerStory}`);
    const nudges = loop.nudges ?? 0;
    facts.push(theme.fg(nudges > 0 ? "warning" : "dim", `continue messages ${nudges}/${config.maxNudgesPerStage}`));
    const since = clock(loop.startedAt);
    if (since) facts.push(`since ${since}`);
  }
  return facts.join(theme.fg("dim", " · "));
}

/** The last panel line: who runs the stage, or what starts next. */
function hintLine(view: LoopView, theme: Theme): string | undefined {
  if (view.loop.active) {
    return view.thisSession
      ? theme.fg("muted", "This session runs the stage. /bmad-stop stops the loop after it.")
      : theme.fg("warning", "Another session runs the stage. /bmad-stop stops the loop after it.");
  }
  if (view.step.kind !== "run") return undefined;
  return theme.fg("muted", `Next: ${view.step.reason} /bmad-loop starts it. /bmad-status hides this panel.`);
}

function panelLines(view: LoopView, story: StoryState | undefined, stage: Stage | undefined, theme: Theme): string[] {
  const lines = [headerLine(view, story, theme)];
  if (!story || !stage) {
    const { step } = view;
    lines.push(theme.fg("muted", step.kind === "stop" ? `Nothing to run: ${step.reason}` : "No story is selected."));
    return lines;
  }
  const risk: Colour = story.highRisk ? "warning" : "dim";
  lines.push(`Story ${story.id}  ${theme.bold(storyTitle(story))}  ${theme.fg(risk, story.highRisk ? "high risk" : "normal risk")}`);
  // The epic trace runs after the close of the epic's last story.
  const stages = stage === "trace" ? [...stagesOf(story), "trace" as const] : stagesOf(story);
  lines.push(`Stages  ${stageLine(stages, stage, view.loop.active, theme)}`);
  lines.push(factsLine(view, theme));
  const hint = hintLine(view, theme);
  if (hint) lines.push(hint);
  return lines;
}

/** The UI text for a loop view; pure, so a test can check it without Pi. */
export function renderLoop(view: LoopView, panel: PanelState, theme: Theme = PLAIN): Rendered {
  const { loop, step } = view;
  const story = focusStory(view);
  const stage = shownStage(loop, step);
  const target = story && stage ? `${story.id} ${stage}` : undefined;

  const rendered: Rendered = { status: statusText(view, target, theme) };
  if (loop.active && target) rendered.title = `π - ▶ BMAD ${target} - ${view.project}`;
  else if (panel.titleSet) rendered.title = `π - ${view.project}`;
  if (loop.active && view.thisSession && target) rendered.working = `BMAD ${target}: working`;
  if (loop.active || panel.pinned) rendered.panel = panelLines(view, story, stage, theme);
  return rendered;
}

/** Applies a rendered view to the Pi UI. Does nothing without a UI (print and JSON modes). */
export function applyLoopUi(ctx: Ctx, view: LoopView, panel: PanelState): void {
  if (!ctx.hasUI) return;
  const rendered = renderLoop(view, panel, ctx.ui.theme ?? PLAIN);
  ctx.ui.setStatus(KEY, rendered.status);
  ctx.ui.setWidget(KEY, rendered.panel);
  if (rendered.title !== undefined) ctx.ui.setTitle(rendered.title);
  panel.titleSet = view.loop.active && rendered.title !== undefined;
  ctx.ui.setWorkingMessage(rendered.working);
}

export function clearBmadUi(ctx: Ctx): void {
  if (!ctx.hasUI) return;
  ctx.ui.setStatus(KEY, undefined);
  ctx.ui.setWidget(KEY, undefined);
}

export function projectName(cwd: string): string {
  return basename(cwd);
}

// Reads the BMAD install, the flow configuration and the state of each story from the project files.
import { existsSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { loadSprintStatus, resolveSprintStatusPath, resolveStoryLocation } from "./sprint.ts";
import type { BmadInstallState, BmadPaths, EpicState, FlowConfig, StoryState } from "./types.ts";

const DEFAULT_CONFIG: FlowConfig = {
  highRiskStories: [],
  maxLaunchesPerStory: 12,
  unattended: false,
  maxNudgesPerStage: 3,
  stopAtEpicEnd: true,
  cleanBelowGiB: 15,
  stopBelowGiB: 5,
};

export function getBmadPaths(cwd: string): BmadPaths {
  const bmadDir = join(cwd, "_bmad");
  const implementationArtifactsDir = join(cwd, "_bmad-output", "implementation-artifacts");

  return {
    root: cwd,
    bmadDir,
    manifestPath: join(bmadDir, "_config", "manifest.yaml"),
    implementationArtifactsDir,
    teaArtifactsDir: join(cwd, "_bmad-output", "test-artifacts"),
    sprintStatusPath: join(implementationArtifactsDir, "sprint-status.yaml"),
    flowConfigPath: join(cwd, ".pi", "extensions", "bmad-flow", "flow.json"),
    // NOTE: .pi/bmad is not tracked (.gitignore), so the loop state stays on this workstation.
    loopStatePath: join(cwd, ".pi", "bmad", "loop-state.json"),
  };
}

export function detectBmadInstall(cwd: string): BmadInstallState {
  const paths = getBmadPaths(cwd);
  const installed = existsSync(paths.manifestPath);
  const knownModules = ["core", "bmm", "cis", "wds", "tea", "bmb"];
  const modules = knownModules.filter((moduleId) => existsSync(join(paths.bmadDir, moduleId)));
  return { installed, modules, paths };
}

/** Throws on an unreadable flow.json: a wrong risk list must not be ignored silently. */
export function loadFlowConfig(cwd: string): FlowConfig {
  const { flowConfigPath } = getBmadPaths(cwd);
  if (!existsSync(flowConfigPath)) return DEFAULT_CONFIG;
  let loaded: Partial<FlowConfig>;
  try {
    loaded = JSON.parse(readFileSync(flowConfigPath, "utf8")) as Partial<FlowConfig>;
  } catch (error) {
    throw new Error(`${flowConfigPath} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  return { ...DEFAULT_CONFIG, ...loaded };
}

function frontmatter(path: string): Record<string, string> {
  const fields: Record<string, string> = {};
  if (!existsSync(path)) return fields;
  const lines = readFileSync(path, "utf8").split(/\r?\n/);
  if (lines[0]?.trim() !== "---") return fields;
  for (const line of lines.slice(1)) {
    if (line.trim() === "---") break;
    const match = line.match(/^([a-z_]+):\s*["']?(.*?)["']?\s*$/);
    if (match) fields[match[1]] = match[2];
  }
  return fields;
}

function storyId(key: string): string {
  const match = key.match(/^(\d+)-(\d+)-/);
  return match ? `${match[1]}.${match[2]}` : key;
}

/** Every story of sprint-status.yaml, in sprint order. Empty when there is no sprint status. */
export function detectStoryStates(cwd: string, config: FlowConfig): StoryState[] {
  const paths = getBmadPaths(cwd);
  const statusPath = resolveSprintStatusPath(paths.sprintStatusPath);
  const sprint = loadSprintStatus(statusPath);
  if (!sprint) return [];
  const storyDir = resolveStoryLocation(statusPath, sprint);

  return sprint.storyOrder.map((key) => {
    const id = storyId(key);
    const specFile = join(storyDir, `spec-${key}.md`);
    const fields = frontmatter(specFile);
    return {
      key,
      id,
      epic: id.split(".")[0],
      sprintStatus: sprint.developmentStatus[key],
      specPath: relative(cwd, specFile),
      specStatus: existsSync(specFile) ? (fields.status ?? "draft") : undefined,
      title: fields.title,
      highRisk: config.highRiskStories.includes(id) || fields.risk === "high",
      atddDone: existsSync(join(paths.teaArtifactsDir, `atdd-checklist-${key}.md`)),
      codeReview: fields.code_review,
      testReview: fields.test_review,
    };
  });
}

/** The project-relative path of an epic's trace report (bmad-testarch-trace at the epic end). */
export function tracePath(epic: string): string {
  return join("_bmad-output", "test-artifacts", "traceability", `epic-${epic}-trace.md`);
}

/** Every epic that has stories in sprint-status.yaml, with its status and whether its trace stage is complete. */
export function detectEpicStates(cwd: string, stories: StoryState[]): EpicState[] {
  const paths = getBmadPaths(cwd);
  const sprint = loadSprintStatus(resolveSprintStatusPath(paths.sprintStatusPath));
  const epics = [...new Set(stories.map((story) => story.epic))];
  return epics.map((epic) => ({
    epic,
    status: sprint?.developmentStatus[`epic-${epic}`],
    tracePath: tracePath(epic),
    traced: existsSync(join(cwd, tracePath(epic))) && frontmatter(join(cwd, tracePath(epic))).epic_end !== "pending",
  }));
}

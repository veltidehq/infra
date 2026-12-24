// The epic-end decision report: every unattended decision in the specs of an epic, for Daniel.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { StoryState } from "./types.ts";

export function decisionReportPath(epic: string): string {
  return join("_bmad-output", "implementation-artifacts", `epic-${epic}-unattended-decisions.md`);
}

function unattendedLines(cwd: string, story: StoryState): string[] {
  const path = join(cwd, story.specPath);
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split(/\r?\n/)
    .filter((line) => line.includes("Unattended"))
    .map((line) => line.replace(/^\s*[-|]\s*/, "").replace(/\s*\|\s*$/, "").replaceAll(" | ", " · "));
}

/** The report text. `now` is a parameter so that a test gets a stable result. */
export function buildDecisionReport(cwd: string, epic: string, stories: StoryState[], now: Date): string {
  const own = stories.filter((story) => story.epic === epic);
  const lines = [
    `# Epic ${epic}: unattended decisions`,
    "",
    `The BMAD loop wrote this report on ${now.toISOString().slice(0, 10)} (\`/bmad-decisions ${epic}\` writes it again).`,
    "Daniel reviews it at the epic end. Portfolio holds the other decisions and the open deferred work of the epic.",
    "",
    "## Unattended decisions",
    "",
  ];

  let decisions = 0;
  for (const story of own) {
    const found = unattendedLines(cwd, story);
    if (found.length === 0) continue;
    decisions += found.length;
    lines.push(`### Story ${story.id}: ${story.title?.replace(/^Story\s+\d+\.\d+:\s*/, "") ?? story.key}`, "");
    lines.push(`Spec: \`${story.specPath}\`${story.highRisk ? " (high risk)" : ""}`, "");
    lines.push(...found.map((line) => `- ${line}`), "");
  }
  if (decisions === 0) lines.push("None.", "");

  lines.push(`Totals: ${decisions} unattended decisions; ${own.length} stories in the epic.`, "");
  return lines.join("\n");
}

/** Writes the report and returns its project-relative path. */
export function writeDecisionReport(cwd: string, epic: string, stories: StoryState[], now = new Date()): string {
  const relative = decisionReportPath(epic);
  const path = join(cwd, relative);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, buildDecisionReport(cwd, epic, stories, now), "utf8");
  return relative;
}

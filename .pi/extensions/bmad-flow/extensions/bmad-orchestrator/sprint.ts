// Parses sprint-status.yaml: the story order, each story's status and the story location.
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import type { SprintStatus } from "./types.ts";

const STATUS_FILE_CANDIDATES = ["sprint-status.yaml", "story-status.yaml"];
const STORY_KEY_PATTERN = /^(?:\d+-\d+-|rb\d+-\d+-)/;

function parseStatusLine(line: string): { key: string; value: string } | undefined {
  const match = line.match(/^\s{2}([a-zA-Z0-9._-]+):\s*([a-zA-Z0-9._-]+)\s*$/);
  if (!match) return undefined;
  return { key: match[1], value: match[2] };
}

export function resolveSprintStatusPath(statusPath: string): string {
  if (existsSync(statusPath)) return statusPath;

  const directory = dirname(statusPath);
  for (const candidate of STATUS_FILE_CANDIDATES) {
    const candidatePath = resolve(directory, candidate);
    if (existsSync(candidatePath)) return candidatePath;
  }

  return statusPath;
}

export function loadSprintStatus(statusPath: string): SprintStatus | undefined {
  const resolvedStatusPath = resolveSprintStatusPath(statusPath);
  if (!existsSync(resolvedStatusPath)) return undefined;
  const content = readFileSync(resolvedStatusPath, "utf8");
  const lines = content.split(/\r?\n/);

  const developmentStatus: Record<string, string> = {};
  const storyOrder: string[] = [];
  let storyLocation: string | undefined;
  let inDevelopmentStatus = false;

  for (const rawLine of lines) {
    const line = rawLine.trimEnd();
    if (!inDevelopmentStatus && !storyLocation) {
      const storyLocationMatch = line.match(/^story_location:\s*["']?(.+?)["']?\s*$/);
      if (storyLocationMatch) {
        storyLocation = storyLocationMatch[1];
      }
    }

    if (!inDevelopmentStatus) {
      if (line === "development_status:") inDevelopmentStatus = true;
      continue;
    }

    if (!line.startsWith("  ") && line.length > 0 && !line.startsWith("#")) break;
    const parsed = parseStatusLine(line);
    if (!parsed) continue;

    developmentStatus[parsed.key] = parsed.value;
    if (STORY_KEY_PATTERN.test(parsed.key)) storyOrder.push(parsed.key);
  }

  return { developmentStatus, storyOrder, storyLocation };
}

export function resolveStoryLocation(statusPath: string, sprint?: SprintStatus): string {
  const fallbackDir = dirname(statusPath);
  const location = sprint?.storyLocation?.trim();
  if (!location) return fallbackDir;
  if (location.startsWith("{")) return fallbackDir;
  if (location.startsWith("/")) return location;

  const relativeToStatusDir = resolve(dirname(statusPath), location);
  if (existsSync(relativeToStatusDir)) return relativeToStatusDir;

  const projectRoot = resolve(dirname(statusPath), "..", "..");
  const relativeToProjectRoot = resolve(projectRoot, location);
  if (existsSync(relativeToProjectRoot)) return relativeToProjectRoot;

  return relativeToStatusDir;
}

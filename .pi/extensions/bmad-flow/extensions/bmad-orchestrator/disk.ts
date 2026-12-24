// Recovers disk space from this repository's build output, so that a low disk does not stop the loop.
import { execFile } from "node:child_process";
import { statfsSync } from "node:fs";
import { rm } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import type { Ctx } from "./host.ts";
import type { FlowConfig } from "./types.ts";

const GIB = 1024 ** 3;
const CLEAN_TIMEOUT_MS = 15 * 60_000;
// A clean compiles the code, so a disk that stays low is not cleaned before every tool call.
const CLEAN_INTERVAL_MS = 30 * 60_000;
const MAX_OUTPUT_BYTES = 64 * 1024 ** 2;

function freeGiB(cwd: string): number {
  const disk = statfsSync(cwd);
  return (disk.bavail * disk.bsize) / GIB;
}

/**
 * Below `cleanBelowGiB` the loop runs `mise run clean` and goes on. Below `stopBelowGiB` it also deletes the debug
 * build, and it returns the reason to stop only when that was not sufficient. `timer.nextAt` is when it may clean again.
 */
export async function lowDisk(ctx: Ctx, cwd: string, config: FlowConfig, timer = { nextAt: 0 }): Promise<string | undefined> {
  const before = freeGiB(cwd);
  if (before >= config.cleanBelowGiB) return undefined;
  if (before >= config.stopBelowGiB && Date.now() < timer.nextAt) return undefined;
  // Set before the clean, so that parallel tool calls do not start a second one.
  timer.nextAt = Date.now() + CLEAN_INTERVAL_MS;
  ctx.ui.notify(`BMAD loop: ${before.toFixed(1)} GiB free, below ${config.cleanBelowGiB} GiB; running \`mise run clean\`.`, "warning");
  let cleaned = "after `mise run clean`";
  try {
    await promisify(execFile)("mise", ["run", "clean"], { cwd, timeout: CLEAN_TIMEOUT_MS, maxBuffer: MAX_OUTPUT_BYTES });
  } catch {
    // NOTE: clean compiles the code first, so it fails in the middle of a change; the free space decides.
    cleaned = "and `mise run clean` failed";
  }
  if (freeGiB(cwd) < config.stopBelowGiB) {
    // The next build is a full one, but the loop goes on.
    await rm(join(cwd, "target", "debug"), { recursive: true, force: true });
    cleaned += ", without the debug build";
  }
  const free = freeGiB(cwd);
  if (free < config.stopBelowGiB) {
    return `the disk has only ${free.toFixed(1)} GiB free ${cleaned}, and the loop needs ${config.stopBelowGiB} GiB. Free some space, then run /bmad-loop.`;
  }
  ctx.ui.notify(`BMAD loop: ${free.toFixed(1)} GiB free ${cleaned}; the loop goes on.`, "info");
  return undefined;
}

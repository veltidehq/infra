// The hand-off: a working session finishes its own task, then the loop starts its next stage in a new session.
import { readLoopState, writeLoopState } from "./loop.ts";

export const READY_TOOL = "bmad_loop_ready";

/** The message that tells the agent of the armed session what to do and when to call the tool. */
export const HANDOFF_NOTE =
  `Daniel armed the BMAD loop hand-off for this session. Finish your current task first, with its checks and records. Start no new task. ` +
  `When the task is complete and no background task of this session still runs, call the tool \`${READY_TOOL}\` and end your turn. ` +
  `The loop then starts its next stage in a new session, and this session ends. Do not call the tool earlier.`;

/** The time between two reminders to an armed session that is idle. */
export const REMIND_MS = 10 * 60_000;

/** Asks an idle armed session again, so that a forgotten tool call cannot stop the hand-off. */
export const HANDOFF_REMINDER =
  `The BMAD loop hand-off is still armed, and this session is idle. If your task is complete, call the tool \`${READY_TOOL}\` now and end your turn. ` +
  `If a background task still runs, check that it makes progress, then end your turn. If work remains, do it now.`;

/** The part of the note that tells the agent why the loop could not start at this time. */
export function blockedNote(reason: string): string {
  return ` NOTE: the loop has nothing to run now: ${reason} If the result of your task resolves this, update the records before you call the tool. Change a status only on evidence.`;
}

export function isArmed(cwd: string, sessionFile: string | undefined): boolean {
  return sessionFile !== undefined && readLoopState(cwd).handoffSessionFile === sessionFile;
}

/** Arms the hand-off for `sessionFile`; the loop itself stays off until the session is ready. */
export function armHandoff(cwd: string, sessionFile: string): void {
  writeLoopState(cwd, { ...readLoopState(cwd), handoffSessionFile: sessionFile, handoffReady: false, handoffRefused: false });
}

export function disarmHandoff(cwd: string): void {
  writeLoopState(cwd, { ...readLoopState(cwd), handoffSessionFile: undefined, handoffReady: false, handoffRefused: false });
}

/**
 * Records that the armed session completed its task. When the loop has nothing to run (`stopReason`), the first
 * call is refused so that the agent can correct the records; the second call removes the hand-off.
 */
export function claimHandoff(cwd: string, sessionFile: string | undefined, stopReason?: string): "unarmed" | "refused" | "disarmed" | "ready" {
  if (!isArmed(cwd, sessionFile)) return "unarmed";
  const loop = readLoopState(cwd);
  if (stopReason === undefined) {
    writeLoopState(cwd, { ...loop, handoffReady: true });
    return "ready";
  }
  if (loop.handoffRefused) {
    disarmHandoff(cwd);
    return "disarmed";
  }
  writeLoopState(cwd, { ...loop, handoffRefused: true });
  return "refused";
}

/** "wait" while the armed session still works, "start" one time when it is ready, else "none". */
export function settleHandoff(cwd: string, sessionFile: string | undefined, aborted: boolean): "none" | "wait" | "start" {
  const loop = readLoopState(cwd);
  if (!sessionFile || loop.handoffSessionFile !== sessionFile) return "none";
  if (aborted || !loop.handoffReady) return "wait";
  writeLoopState(cwd, { ...loop, handoffSessionFile: undefined, handoffReady: false, handoffRefused: false });
  return "start";
}

// Records the standing plan approval of an unattended run in Portfolio, so that no story waits for Daniel.
import { readFileSync } from "node:fs";
import { basename, join } from "node:path";

// NOTE: never answer as Daniel. This name shows in the history which plans he did not read.
const ACTOR = "bmad-loop";
const NOTE = "Standing approval of the unattended BMAD loop (flow.json). Daniel did not read this plan.";
const TIMEOUT_MS = 30_000;

interface OpenRequest {
  id: number;
  project: string;
  story: string | null;
  kind: string;
}

function serverUrl(cwd: string): string {
  const config = JSON.parse(readFileSync(join(cwd, ".pi", "mcp.json"), "utf8"));
  return config.mcpServers.portfolio.url.replace(/\/mcp$/, "");
}

async function call<T>(url: string, body?: Record<string, unknown>): Promise<T> {
  const response = await fetch(url, {
    method: body ? "POST" : "GET",
    headers: { "content-type": "application/json", "x-actor": ACTOR },
    body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!response.ok) throw new Error(`Portfolio answered ${response.status}: ${await response.text()}`);
  return (await response.json()) as T;
}

/** Approves the open plan requests of one story and returns their numbers. Questions and blockers stay open. */
export async function approvePlans(cwd: string, storyId: string): Promise<number[]> {
  const url = serverUrl(cwd);
  const project = basename(cwd);
  const open = await call<OpenRequest[]>(`${url}/api/requests`);
  const plans = open.filter((request) => request.kind === "approval" && request.project === project && request.story === storyId);
  for (const { id } of plans) await call(`${url}/api/requests/${id}/answer`, { answer: "approve", note: NOTE });
  return plans.map(({ id }) => id);
}

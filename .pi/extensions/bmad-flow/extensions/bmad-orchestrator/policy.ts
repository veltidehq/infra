// Model and thinking presets for each loop stage: Code Review and TestArch use a different model from the work stages.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Ctx, ModelRef, Pi, ThinkingLevel } from "./host.ts";
import type { Stage } from "./types.ts";

export interface PresetConfig {
  model: string;
  thinking: ThinkingLevel;
  /** The model that continues the stage when a request on `model` fails, for example at a usage limit. */
  fallback?: string;
}

interface ModelPolicyConfig {
  presets?: Partial<Record<Stage, Partial<PresetConfig>>>;
}

// NOTE: both models must be in the `models` scope of the `bmad` recipe (.pi-recipe).
const WORK: PresetConfig = { model: "anthropic/claude-opus-5-6", thinking: "high" };
const REVIEW: PresetConfig = { model: "anthropic/claude-fable-5-2", thinking: "high", fallback: WORK.model };

export const DEFAULT_PRESETS: Record<Stage, PresetConfig> = {
  plan: WORK,
  atdd: REVIEW,
  build: WORK,
  review: REVIEW,
  "test-review": REVIEW,
  close: WORK,
  trace: REVIEW,
};

function loadPolicyConfig(cwd: string): ModelPolicyConfig | undefined {
  const configPath = join(cwd, ".pi", "bmad", "model-policy.json");
  if (!existsSync(configPath)) return undefined;

  try {
    return JSON.parse(readFileSync(configPath, "utf8")) as ModelPolicyConfig;
  } catch {
    return undefined;
  }
}

/** The preset of a stage, with the optional personal override from .pi/bmad/model-policy.json. */
export function resolvePreset(cwd: string, stage: Stage): PresetConfig {
  const override = loadPolicyConfig(cwd)?.presets?.[stage];
  const base = DEFAULT_PRESETS[stage];
  const fallback = override?.fallback ?? base.fallback;
  return { model: override?.model ?? base.model, thinking: override?.thinking ?? base.thinking, ...(fallback ? { fallback } : {}) };
}

function modelKey(model: ModelRef): string {
  return `${model.provider}/${model.id}`.toLowerCase();
}

/** Sets the stage's model and thinking level. A model that is not available stays a visible warning. */
export async function applyPreset(pi: Pi, ctx: Ctx, cwd: string, stage: Stage): Promise<void> {
  const preset = resolvePreset(cwd, stage);
  const available = await ctx.modelRegistry.getAvailable();
  const wanted = available.find((candidate) => modelKey(candidate) === preset.model.toLowerCase());

  if (!wanted) {
    ctx.ui.notify(`BMAD ${stage}: model ${preset.model} is not available; the stage keeps the current model.`, "warning");
  } else if (!ctx.model || modelKey(ctx.model) !== modelKey(wanted)) {
    const changed = await pi.setModel(wanted);
    ctx.ui.notify(
      changed ? `BMAD ${stage}: model ${preset.model}` : `BMAD ${stage}: no credentials for ${preset.model}; the stage keeps the current model.`,
      changed ? "info" : "warning",
    );
  }

  if (pi.getThinkingLevel() !== preset.thinking) pi.setThinkingLevel(preset.thinking);
}

/** Switches the stage to its fallback model. Returns the model, or undefined when no switch is possible. */
export async function applyFallback(pi: Pi, ctx: Ctx, cwd: string, stage: Stage): Promise<string | undefined> {
  const { fallback } = resolvePreset(cwd, stage);
  if (!fallback || (ctx.model && modelKey(ctx.model) === fallback.toLowerCase())) return undefined;
  const available = await ctx.modelRegistry.getAvailable();
  const wanted = available.find((candidate) => modelKey(candidate) === fallback.toLowerCase());
  if (!wanted || !(await pi.setModel(wanted))) {
    ctx.ui.notify(`BMAD ${stage}: fallback model ${fallback} is not available.`, "warning");
    return undefined;
  }
  return fallback;
}

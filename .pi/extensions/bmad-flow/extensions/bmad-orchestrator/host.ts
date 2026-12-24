// The part of the Pi extension API that this extension uses (Pi 1.7.0, docs/extensions.md).

export type ThinkingLevel = "off" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max";

export interface ModelRef {
  provider: string;
  id: string;
}

/** The theme colours that this extension uses (docs/extensions.md, "Theme Colors"). */
export type Colour = "accent" | "success" | "error" | "warning" | "muted" | "dim";

export interface Theme {
  fg(colour: Colour, text: string): string;
  bold(text: string): string;
}

export interface Ctx {
  hasUI: boolean;
  abort(): void;
  ui: {
    notify(message: string, level?: "info" | "warning" | "error"): void;
    setStatus(key: string, text: string | undefined): void;
    setWidget(key: string, lines: string[] | undefined): void;
    setTitle(title: string): void;
    setWorkingMessage(message?: string): void;
    theme?: Theme;
  };
  model?: ModelRef;
  modelRegistry: { getAvailable(): ModelRef[] | Promise<ModelRef[]> };
  sessionManager: { getSessionFile(): string | undefined };
}

export interface CommandCtx extends Ctx {
  waitForIdle(): Promise<void>;
  newSession(options: {
    parentSession?: string;
    withSession?: (next: ReplacedCtx) => Promise<void>;
  }): Promise<{ cancelled: boolean }>;
}

/** The context of the replacement session; the only valid context inside `withSession`. */
export interface ReplacedCtx extends CommandCtx {
  sendUserMessage(text: string, options?: { expandPromptTemplates?: boolean }): Promise<void>;
}

export interface InputEvent {
  text: string;
  source: "interactive" | "rpc" | "extension";
}

/** The fields of a message that the fallback reads; an assistant message has `stopReason` (docs/message-types.md). */
export interface RunMessage {
  role: string;
  stopReason?: string;
  errorMessage?: string;
}

export interface ToolEvent {
  toolName: string;
  input?: Record<string, unknown>;
}

export interface TextContent {
  type: string;
  text?: string;
}

export interface Pi {
  on(event: "input", handler: (event: InputEvent, ctx: Ctx) => Promise<{ action: "continue" }>): void;
  on(event: "session_start" | "session_shutdown" | "agent_start", handler: (event: unknown, ctx: Ctx) => Promise<void>): void;
  on(event: "agent_end", handler: (event: { messages: RunMessage[] }, ctx: Ctx) => Promise<void>): void;
  on(event: "agent_settled", handler: (event: { aborted?: boolean }, ctx: Ctx) => Promise<void>): void;
  on(
    event: "tool_call",
    handler: (event: ToolEvent, ctx: Ctx) => Promise<{ block: true; reason: string } | undefined>,
  ): void;
  on(
    event: "tool_result",
    handler: (event: ToolEvent & { content: TextContent[]; isError: boolean }, ctx: Ctx) => Promise<{ content: TextContent[] } | undefined>,
  ): void;
  registerCommand(
    name: string,
    options: { description: string; handler: (args: string, ctx: CommandCtx) => Promise<void> },
  ): void;
  sendUserMessage(text: string, options?: { expandPromptTemplates?: boolean }): void;
  registerTool(tool: {
    name: string;
    label: string;
    description: string;
    parameters: object;
    execute(id: string, params: unknown, signal: unknown, onUpdate: unknown, ctx: Ctx): Promise<{ content: { type: "text"; text: string }[]; details: object }>;
  }): void;
  setModel(model: ModelRef): Promise<boolean>;
  getThinkingLevel(): ThinkingLevel;
  setThinkingLevel(level: ThinkingLevel): void;
  setSessionName(name: string): void;
}

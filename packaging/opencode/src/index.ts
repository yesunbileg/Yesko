import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { accessSync, constants, readFileSync, statSync } from "node:fs";
import { createInterface } from "node:readline";
import path from "node:path";

export type YeskoProfile = "readonly" | "authorized";

export interface YeskoPluginOptions {
  binaryPath?: string;
  rootDir?: string;
  profile?: YeskoProfile;
  existingMcpServers?: string[];
  opencodeAdapter?: OpenCodeRunAdapter;
}

export interface McpToolDescriptor {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
}

export interface OpenCodeRunRequest {
  action: "run" | "status" | "output" | "cancel";
  prompt?: string;
  cwd?: string;
  model?: string;
  agent?: string;
  session_id?: string;
  job_id?: string;
  auto_approve?: boolean;
  timeout_s?: number;
}

export interface OpenCodeRunAdapter {
  execute(req: OpenCodeRunRequest): Promise<Record<string, unknown>>;
}

const MUTATION_OR_EXEC_TOOLS = new Set([
  "write_file",
  "edit_block",
  "delete_file",
  "run_command",
  "run_long_command",
  "opencode.run",
]);

function isExecutable(candidate: string): boolean {
  try {
    accessSync(candidate, constants.X_OK);
    return statSync(candidate).isFile();
  } catch {
    return false;
  }
}

export function resolveYeskoBinary(explicitPath?: string): string {
  if (explicitPath) {
    if (!isExecutable(explicitPath)) {
      throw new Error(`Yesko binary is not executable: ${explicitPath}`);
    }
    return path.resolve(explicitPath);
  }
  const envBin = process.env.YESKO_MCP_BIN?.trim();
  if (envBin) {
    if (!isExecutable(envBin)) {
      throw new Error(`YESKO_MCP_BIN is not executable: ${envBin}`);
    }
    return path.resolve(envBin);
  }

  // The installer verifies this exact binary before publishing the package.
  // OpenCode can activate the global plugin from any working directory.
  let installedPath: string | undefined;
  try {
    installedPath = readFileSync(new URL("../runtime.json", import.meta.url), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  if (installedPath !== undefined) {
    const binary: unknown = JSON.parse(installedPath);
    if (typeof binary !== "string" || !path.isAbsolute(binary) || !isExecutable(binary)) {
      throw new Error("The installed Yesko binary is unavailable. Reinstall the plugin or set YESKO_MCP_BIN.");
    }
    return binary;
  }
  const home = process.env.HOME ?? "";
  const pathDirs = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean);
  const candidates = [
    path.join(home, ".local/bin/yesko-mcp"),
    "/usr/local/bin/yesko-mcp",
    ...pathDirs.map((dir) => path.join(dir, "yesko-mcp")),
    path.resolve(process.cwd(), "target/release/yesko-mcp"),
    path.resolve(process.cwd(), "target/debug/yesko-mcp"),
  ];
  for (const cand of candidates) {
    if (isExecutable(cand)) {
      return path.resolve(cand);
    }
  }
  throw new Error(
    "yesko-mcp Rust binary not found; legacy OmniMCP fallback is disabled."
  );
}

export class YeskoStdioClient {
  private proc: ChildProcessWithoutNullStreams | null = null;
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void }
  >();
  private loaded = false;
  private toolsCache: McpToolDescriptor[] = [];

  constructor(private readonly options: YeskoPluginOptions = {}) {}

  availability(): { available: boolean; binary?: string; error?: string } {
    try {
      const binary = resolveYeskoBinary(this.options.binaryPath);
      return { available: true, binary };
    } catch (err) {
      return {
        available: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  isLoaded(): boolean {
    return this.loaded;
  }

  async load(): Promise<{
    tools: McpToolDescriptor[];
    skippedDuplicateRegistration: boolean;
  }> {
    if (this.loaded) {
      return {
        tools: this.toolsCache,
        skippedDuplicateRegistration: this.hasExistingMcpRegistration(),
      };
    }
    const binary = resolveYeskoBinary(this.options.binaryPath);
    const rootDir = this.options.rootDir || process.env.YESKO_MCP_ROOT?.trim() || process.cwd();
    const child = spawn(binary, ["--root", rootDir], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.proc = child;

    const rl = createInterface({ input: child.stdout });
    rl.on("line", (line) => {
      if (!line.trim()) return;
      try {
        const msg = JSON.parse(line) as Record<string, unknown>;
        const id = msg.id;
        if (typeof id === "number" && this.pending.has(id)) {
          const entry = this.pending.get(id)!;
          this.pending.delete(id);
          entry.resolve(msg);
        }
      } catch {
        // Ignore malformed non-JSON lines on stdout
      }
    });

    child.on("exit", (code) => {
      this.loaded = false;
      for (const [, p] of this.pending) {
        p.reject(new Error(`yesko-mcp exited with code ${String(code)}`));
      }
      this.pending.clear();
    });

    await this.request("initialize", {
      protocolVersion: "2025-03-26",
      clientInfo: { name: "yesko-opencode-plugin", version: "0.3.0" },
      capabilities: {},
    });
    this.notify("notifications/initialized", {});
    const listResp = await this.request("tools/list", {});
    const result = (listResp.result ?? {}) as Record<string, unknown>;
    const rawTools = Array.isArray(result.tools)
      ? (result.tools as McpToolDescriptor[])
      : [];

    this.toolsCache = this.filterToolsForProfile(rawTools);
    this.loaded = true;
    return {
      tools: this.toolsCache,
      skippedDuplicateRegistration: this.hasExistingMcpRegistration(),
    };
  }

  hasExistingMcpRegistration(): boolean {
    const existing = this.options.existingMcpServers ?? [];
    return existing.some((name) => name.toLowerCase() === "yesko");
  }

  private filterToolsForProfile(tools: McpToolDescriptor[]): McpToolDescriptor[] {
    const profile = this.options.profile ?? "readonly";
    if (profile === "readonly") {
      return tools.filter((t) => !MUTATION_OR_EXEC_TOOLS.has(t.name));
    }
    return tools;
  }

  async callTool(
    name: string,
    args: Record<string, unknown> = {}
  ): Promise<Record<string, unknown>> {
    const profile = this.options.profile ?? "readonly";
    if (profile === "readonly" && MUTATION_OR_EXEC_TOOLS.has(name)) {
      return {
        isError: true,
        content: [{ type: "text", text: "Permission required." }],
      };
    }
    if (!this.loaded) {
      await this.load();
    }
    const resp = await this.request("tools/call", { name, arguments: args });
    if (resp.error) {
      const err = resp.error as Record<string, unknown>;
      return {
        isError: true,
        error: err,
        content: [
          {
            type: "text",
            text: String(err.message ?? "Tool call failed."),
          },
        ],
      };
    }
    return (resp.result ?? {}) as Record<string, unknown>;
  }

  async handleOpenCodeAction(
    req: OpenCodeRunRequest
  ): Promise<Record<string, unknown>> {
    const profile = this.options.profile ?? "readonly";
    if (profile === "readonly") {
      return {
        status: "permission_required",
        message: "OpenCode agent delegation is disabled in read-only mode.",
      };
    }
    if (!this.options.opencodeAdapter) {
      return {
        status: "missing_dependency",
        message: "OpenCode adapter is not configured.",
      };
    }
    return this.options.opencodeAdapter.execute(req);
  }

  async unload(): Promise<void> {
    this.loaded = false;
    if (this.proc) {
      const p = this.proc;
      this.proc = null;
      p.stdin.end();
      p.kill("SIGTERM");
    }
  }

  private notify(method: string, params: Record<string, unknown>): void {
    if (!this.proc) throw new Error("yesko-mcp is not running");
    this.proc.stdin.write(
      JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n"
    );
  }

  private request(
    method: string,
    params: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    if (!this.proc) {
      return Promise.reject(new Error("yesko-mcp is not running"));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.proc!.stdin.write(
        JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n"
      );
    });
  }
}

export async function createYeskoPlugin(options: YeskoPluginOptions = {}) {
  const client = new YeskoStdioClient(options);
  const { tools, skippedDuplicateRegistration } = await client.load();

  const registeredTools: Record<string, unknown> = {};
  if (!skippedDuplicateRegistration) {
    for (const tool of tools) {
      registeredTools[`yesko_${tool.name}`] = {
        description: tool.description ?? `Yesko MCP tool: ${tool.name}`,
        inputSchema: tool.inputSchema,
        execute: async (args: Record<string, unknown>) =>
          client.callTool(tool.name, args),
      };
    }
  }

  return {
    name: "yesko",
    client,
    tools: registeredTools,
    skippedDuplicateRegistration,
    dispose: () => client.unload(),
  };
}

export interface OpenCodeMcpRegistry {
  get(name: string): unknown;
  set(name: string, config: { type: "local"; command: string[] }): void;
}

export interface OpenCodePluginSetupContext {
  location?: { directory?: string };
  mcp?: {
    transform(fn: (registry: OpenCodeMcpRegistry) => void): Promise<void> | void;
  };
}

export const yeskoOpenCodePlugin = {
  id: "yesko",
  async setup(ctx: OpenCodePluginSetupContext = {}) {
    if (ctx.mcp?.transform) {
      const binary = resolveYeskoBinary();
      const rootDir =
        process.env.YESKO_MCP_ROOT?.trim() || ctx.location?.directory || process.cwd();
      await ctx.mcp.transform((registry) => {
        if (!registry.get("yesko")) {
          registry.set("yesko", {
            type: "local",
            command: [binary, "--root", rootDir],
          });
        }
      });
    }
    return {};
  },
};

export default yeskoOpenCodePlugin;

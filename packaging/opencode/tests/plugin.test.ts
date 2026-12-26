import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  createYeskoPlugin,
  resolveYeskoBinary,
  yeskoOpenCodePlugin,
  YeskoStdioClient,
  type OpenCodeRunRequest,
} from "../src/index.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "../../..");
const YESKO_BIN = path.resolve(process.env.YESKO_MCP_BIN || path.join(REPO_ROOT, "target/debug/Yesko"));

describe("Yesko OpenCode native plugin", () => {
  test("does not select a repo-local executable from the current directory", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "yesko-repo-binary-"));
    const previous = { cwd: process.cwd(), path: process.env.PATH, home: process.env.HOME, bin: process.env.YESKO_MCP_BIN };
    const fakeBin = path.join(root, "target/debug/Yesko");
    fs.mkdirSync(path.dirname(fakeBin), { recursive: true });
    fs.writeFileSync(fakeBin, "#!/bin/sh\\nexit 0\\n", { mode: 0o755 });
    try {
      process.chdir(root);
      process.env.PATH = "/nonexistent";
      process.env.HOME = root;
      delete process.env.YESKO_MCP_BIN;
      expect(() => resolveYeskoBinary()).toThrow("Yesko Rust binary not found");
    } finally {
      process.chdir(previous.cwd);
      if (previous.path === undefined) delete process.env.PATH; else process.env.PATH = previous.path;
      if (previous.home === undefined) delete process.env.HOME; else process.env.HOME = previous.home;
      if (previous.bin === undefined) delete process.env.YESKO_MCP_BIN; else process.env.YESKO_MCP_BIN = previous.bin;
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test("availability reports a missing binary", () => {
    const client = new YeskoStdioClient({
      binaryPath: "/nonexistent/yesko-mcp-missing",
    });
    const avail = client.availability();
    expect(avail.available).toBe(false);
    expect(avail.error).toContain("not executable");
  });

  test("loads via local stdio and forwards the server's tool catalog", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "yesko-opencode-test-"));

    const plugin = await createYeskoPlugin({
      binaryPath: YESKO_BIN,
      rootDir: tmp,
    });

    try {
      expect(plugin.client.isLoaded()).toBe(true);
      expect(plugin.skippedDuplicateRegistration).toBe(false);
      const grouped = process.env.YESKO_MCP_GROUPED === "1";
      expect(Object.keys(plugin.tools).sort()).toEqual(grouped ? [
        "yesko_Blender", "yesko_Messenger", "yesko_desktop_act", "yesko_desktop_look",
      ] : [
        "yesko_Blender", "yesko_Messenger",
        "yesko_app_launch", "yesko_app_list", "yesko_capture_screenshot",
        "yesko_desktop_click", "yesko_desktop_drag", "yesko_desktop_keyboard", "yesko_desktop_snapshot",
        "yesko_desktop_ui", "yesko_desktop_ui_action", "yesko_desktop_wait", "yesko_desktop_zoom", "yesko_window_action",
      ]);
      const look = (name: string, op: string, args: Record<string, unknown>) =>
        grouped ? plugin.client.callTool("desktop_look", {call: {op, ...args}})
                : plugin.client.callTool(name, args);
      const invalidCapture = await look("capture_screenshot", "screenshot", {
        target: { kind: "region", x: 0, y: 0, width: 0, height: 1 },
      });
      expect(invalidCapture.isError).toBe(true);
      expect(invalidCapture.content).toEqual([{ type: "text", text: "Invalid tool arguments." }]);

      const invalidZoom = await look("desktop_zoom", "zoom", {
        x: 0, y: 0, width: 0,
      });
      expect(invalidZoom.isError).toBe(true);
      expect(invalidZoom.content).toEqual([{ type: "text", text: "Invalid tool arguments." }]);

      const writeRes = await plugin.client.callTool("write_file", {
        path: "hello.txt",
        content: "hacked",
      });
      expect(writeRes.isError).toBe(true);
      expect(writeRes.error).toMatchObject({ code: -32602, message: "Unknown tool" });

      const delegation = await plugin.client.handleOpenCodeAction({
        action: "run",
        prompt: "echo hi",
        cwd: tmp,
      });
      expect(delegation.status).toBe("permission_required");
    } finally {
      await plugin.dispose();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("prevents duplicate tool registration when yesko MCP server is already configured", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "yesko-opencode-dup-"));
    const plugin = await createYeskoPlugin({
      binaryPath: YESKO_BIN,
      rootDir: tmp,
      existingMcpServers: ["yesko"],
    });
    try {
      expect(plugin.skippedDuplicateRegistration).toBe(true);
      expect(Object.keys(plugin.tools).length).toBe(0);
    } finally {
      await plugin.dispose();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("reuses opencode.run adapter contract for run, status, output, cancel, session continuation, and artifacts", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "yesko-opencode-run-"));
    const seen: OpenCodeRunRequest[] = [];
    const client = new YeskoStdioClient({
      binaryPath: YESKO_BIN,
      rootDir: tmp,
      profile: "authorized",
      opencodeAdapter: {
        async execute(req) {
          seen.push(req);
          if (req.action === "run") {
            return {
              status: "running",
              job_id: "job-1",
              session_id: req.session_id || "sess-1",
            };
          }
          if (req.action === "status") {
            return { status: "ok", job_id: req.job_id, session_id: "sess-1" };
          }
          if (req.action === "output") {
            return {
              status: "ok",
              job_id: req.job_id,
              artifacts: ["report.txt"],
              text: "done",
            };
          }
          return { status: "cancelled", job_id: req.job_id };
        },
      },
    });

    try {
      const r1 = await client.handleOpenCodeAction({
        action: "run",
        prompt: "check repo",
        cwd: tmp,
        session_id: "sess-42",
      });
      expect(r1.session_id).toBe("sess-42");

      const r2 = await client.handleOpenCodeAction({
        action: "status",
        job_id: "job-1",
      });
      expect(r2.status).toBe("ok");

      const r3 = await client.handleOpenCodeAction({
        action: "output",
        job_id: "job-1",
      });
      expect(r3.artifacts).toEqual(["report.txt"]);

      const r4 = await client.handleOpenCodeAction({
        action: "cancel",
        job_id: "job-1",
      });
      expect(r4.status).toBe("cancelled");
      expect(seen.map((s) => s.action)).toEqual([
        "run",
        "status",
        "output",
        "cancel",
      ]);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("default OpenCode plugin export exposes id/setup and registers MCP without duplicating existing entry", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "yesko-opencode-setup-"));
    const prevBin = process.env.YESKO_MCP_BIN;
    process.env.YESKO_MCP_BIN = YESKO_BIN;
    try {
      expect(yeskoOpenCodePlugin.id).toBe("yesko");
      expect(typeof yeskoOpenCodePlugin.setup).toBe("function");

      const store = new Map<string, { type: "local"; command: string[] }>();
      await yeskoOpenCodePlugin.setup({
        location: { directory: tmp },
        mcp: {
          transform(fn) {
            fn({
              get: (name) => store.get(name),
              set: (name, config) => {
                store.set(name, config);
              },
            });
          },
        },
      });
      expect(store.get("yesko")).toEqual({
        type: "local",
        command: [YESKO_BIN, ...(path.basename(YESKO_BIN) === "Yesko" ? ["mcp"] : []), "--root", tmp],
      });

      const custom = { type: "local" as const, command: ["/custom/yesko-mcp"] };
      store.set("yesko", custom);
      await yeskoOpenCodePlugin.setup({
        location: { directory: tmp },
        mcp: {
          transform(fn) {
            fn({
              get: (name) => store.get(name),
              set: (name, config) => {
                store.set(name, config);
              },
            });
          },
        },
      });
      expect(store.get("yesko")).toEqual(custom);
    } finally {
      if (prevBin === undefined) {
        delete process.env.YESKO_MCP_BIN;
      } else {
        process.env.YESKO_MCP_BIN = prevBin;
      }
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

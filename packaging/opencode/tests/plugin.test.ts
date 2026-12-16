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
const YESKO_BIN = path.resolve(process.env.YESKO_MCP_BIN || path.join(REPO_ROOT, "target/debug/yesko-mcp"));

describe("Yesko OpenCode native plugin", () => {
  test("does not select a repo-local executable from the current directory", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "yesko-repo-binary-"));
    const previous = { cwd: process.cwd(), path: process.env.PATH, home: process.env.HOME, bin: process.env.YESKO_MCP_BIN };
    const fakeBin = path.join(root, "target/debug/yesko-mcp");
    fs.mkdirSync(path.dirname(fakeBin), { recursive: true });
    fs.writeFileSync(fakeBin, "#!/bin/sh\\nexit 0\\n", { mode: 0o755 });
    try {
      process.chdir(root);
      process.env.PATH = "/nonexistent";
      process.env.HOME = root;
      delete process.env.YESKO_MCP_BIN;
      expect(() => resolveYeskoBinary()).toThrow("yesko-mcp Rust binary not found");
    } finally {
      process.chdir(previous.cwd);
      if (previous.path === undefined) delete process.env.PATH; else process.env.PATH = previous.path;
      if (previous.home === undefined) delete process.env.HOME; else process.env.HOME = previous.home;
      if (previous.bin === undefined) delete process.env.YESKO_MCP_BIN; else process.env.YESKO_MCP_BIN = previous.bin;
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test("availability fails closed without legacy OmniMCP fallback when binary is missing", () => {
    const client = new YeskoStdioClient({
      binaryPath: "/nonexistent/yesko-mcp-missing",
    });
    const avail = client.availability();
    expect(avail.available).toBe(false);
    expect(avail.error).toContain("not executable");
  });

  test("loads via local stdio and forwards the server's tool catalog", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "yesko-opencode-test-"));
    fs.writeFileSync(path.join(tmp, "hello.txt"), "hello opencode\n");

    const plugin = await createYeskoPlugin({
      binaryPath: YESKO_BIN,
      rootDir: tmp,
    });

    try {
      expect(plugin.client.isLoaded()).toBe(true);
      expect(plugin.skippedDuplicateRegistration).toBe(false);
      expect(Object.keys(plugin.tools)).toContain("yesko_read_file");
      expect(Object.keys(plugin.tools)).toContain("yesko_list_files");
      expect(Object.keys(plugin.tools)).toContain("yesko_search_start");
      expect(Object.keys(plugin.tools)).toContain("yesko_search_stop");
      expect(Object.keys(plugin.tools)).not.toContain("yesko_machine_status");
      expect(Object.keys(plugin.tools)).not.toContain("yesko_codex_usage");
      expect(Object.keys(plugin.tools)).not.toContain("yesko_write_file");

      const readRes = await plugin.client.callTool("read_file", {
        path: "hello.txt",
      });
      expect(readRes.isError).toBeUndefined();
      const text = (readRes.content as Array<{ text: string }>)[0].text;
      expect(JSON.parse(text).content).toBe("hello opencode\n");

      const travRes = await plugin.client.callTool("read_file", {
        path: "../etc/passwd",
      });
      expect(travRes.isError).toBe(true);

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
        command: [YESKO_BIN, "--root", tmp],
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

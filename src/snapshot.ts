import { readFile } from "node:fs/promises";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { getDefaultEnvironment, StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { killTree, wrapStdio, type DockerSandbox } from "./sandbox.js";
import type { ServerSnapshot, ToolDefinition } from "./types.js";

export type Target =
  | { kind: "file"; path: string }
  | { kind: "http"; url: string; headers?: Record<string, string> }
  | { kind: "stdio"; command: string; args: string[]; env?: Record<string, string>; cwd?: string; sandbox?: DockerSandbox };

const VERSION = "0.3.1";

/** Replace ${VAR} with environment values so secrets stay out of config files and shell history. */
export function expandEnv(value: string, env: NodeJS.ProcessEnv = process.env): string {
  return value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_m, name: string) => {
    const v = env[name];
    if (v === undefined) throw new Error(`Environment variable ${name} is not set`);
    return v;
  });
}

/**
 * Accepts the formats people actually have lying around:
 *  - an mcpcheck snapshot      { server, instructions, tools: [...] }
 *  - a tools/list result       { tools: [...] }  (optionally wrapped in a JSON-RPC { result: ... })
 *  - a bare array of tools     [ {...}, {...} ]
 */
export function parseSnapshot(data: unknown): ServerSnapshot {
  let d = data as Record<string, unknown>;
  if (d && typeof d === "object" && !Array.isArray(d) && d.result && typeof d.result === "object") d = d.result as Record<string, unknown>;
  const tools = Array.isArray(d) ? d : Array.isArray(d?.tools) ? d.tools : null;
  if (!tools) throw new Error('Expected a JSON array of tools or an object with a "tools" array');
  for (const [i, t] of tools.entries()) {
    if (!t || typeof t !== "object") throw new Error(`tools[${i}] is not an object`);
  }
  const obj = Array.isArray(d) ? {} : d;
  return {
    server: (obj.server ?? obj.serverInfo) as ServerSnapshot["server"],
    instructions: typeof obj.instructions === "string" ? obj.instructions : undefined,
    tools: tools as ToolDefinition[],
  };
}

async function fromClient(client: Client): Promise<ServerSnapshot> {
  const tools: ToolDefinition[] = [];
  let cursor: string | undefined;
  let pages = 0;
  do {
    const page = await client.listTools(cursor ? { cursor } : undefined);
    tools.push(...(page.tools as ToolDefinition[]));
    cursor = page.nextCursor;
  } while (cursor && ++pages < 100);
  const info = client.getServerVersion();
  return {
    server: info ? { name: info.name, version: info.version } : undefined,
    instructions: client.getInstructions(),
    tools,
  };
}

export interface Session {
  client: Client;
  snapshot: ServerSnapshot;
  close(): Promise<void>;
}

/** Connect to a live server and keep the session open (used by `probe`). */
export async function openSession(target: Exclude<Target, { kind: "file" }>, opts: { timeoutMs?: number } = {}): Promise<Session> {
  const client = new Client({ name: "mcpcheck", version: VERSION });
  let stdio: StdioClientTransport | undefined;
  let transport: StreamableHTTPClientTransport | StdioClientTransport;
  if (target.kind === "http") {
    transport = new StreamableHTTPClientTransport(new URL(target.url), { requestInit: { headers: target.headers ?? {} } });
  } else {
    const explicit = target.env ?? {};
    const wrapped = wrapStdio(target.command, target.args, explicit, { sandbox: target.sandbox });
    transport = stdio = new StdioClientTransport({
      command: wrapped.command,
      args: wrapped.args,
      cwd: target.cwd,
      // SECURITY: never hand the server our whole environment (CI tokens, cloud keys...).
      // Only the SDK's minimal safe set (PATH, HOME, ...) plus variables the user passes explicitly.
      env: { ...getDefaultEnvironment(), ...explicit },
      stderr: "pipe",
    });
  }

  const timeoutMs = opts.timeoutMs ?? 30_000;
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`Timed out after ${timeoutMs / 1000}s connecting to the MCP server`)), timeoutMs);
  });
  const close = async () => {
    const pid = stdio?.pid;
    await client.close().catch(() => {});
    await killTree(pid); // Windows: make sure nothing the server spawned survives
  };
  try {
    await Promise.race([client.connect(transport), timeout]);
    const snapshot = await Promise.race([fromClient(client), timeout]);
    return { client, snapshot, close };
  } catch (e) {
    await close();
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

export async function loadSnapshot(target: Target, opts: { timeoutMs?: number } = {}): Promise<ServerSnapshot> {
  if (target.kind === "file") {
    const raw = await readFile(target.path, "utf8");
    let json: unknown;
    try {
      json = JSON.parse(raw);
    } catch (e) {
      throw new Error(`${target.path} is not valid JSON: ${(e as Error).message}`);
    }
    return parseSnapshot(json);
  }
  const session = await openSession(target, opts);
  await session.close();
  return session.snapshot;
}

/** Turn CLI-ish input into a Target. `stdioCommand` is everything after `--`. */
/**
 * Parse --env values: "NAME" passes the current value through, "NAME=value" sets it.
 * Stdio servers get no other variables from mcpcheck's environment except the SDK's safe defaults.
 */
export function parseEnvArgs(items: string[] = [], env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const item of items) {
    const i = item.indexOf("=");
    const name = i === -1 ? item : item.slice(0, i);
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) throw new Error(`Invalid --env "${item}". Use NAME or NAME=value.`);
    if (i === -1) {
      if (env[name] === undefined) throw new Error(`--env ${name}: variable is not set`);
      out[name] = env[name]!;
    } else out[name] = item.slice(i + 1);
  }
  return out;
}

export function resolveTarget(input: string | undefined, opts: { headers?: string[]; stdioCommand?: string[]; env?: string[] } = {}): Target {
  if (opts.stdioCommand?.length) {
    const [command, ...args] = opts.stdioCommand;
    return { kind: "stdio", command, args, env: parseEnvArgs(opts.env) };
  }
  if (!input) throw new Error("No target given. Pass a URL, a JSON file, or `-- <command>` to start a stdio server.");
  if (/^https?:\/\//i.test(input)) {
    const headers: Record<string, string> = {};
    for (const h of opts.headers ?? []) {
      const i = h.indexOf(":");
      if (i <= 0) throw new Error(`Invalid --header "${h}". Use "Name: value".`);
      headers[h.slice(0, i).trim()] = expandEnv(h.slice(i + 1).trim());
    }
    return { kind: "http", url: input, headers };
  }
  return { kind: "file", path: input };
}

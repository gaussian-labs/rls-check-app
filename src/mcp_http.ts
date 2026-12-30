import type http from "node:http";
import { SNAPSHOT_EXPORT_SQL, snapshotToMigrationSql, type SnapshotSchema } from "rls-check/snapshot";
import type { WorkerPool } from "./pool.js";

const MAX_MCP_BODY_BYTES = 512 * 1024;
const MAX_SQL_BYTES = 256 * 1024;
const RATE_WINDOW_MS = 60_000;
const MAX_TOOL_CALLS_PER_MIN = 15;
const MAX_BUCKETS = 2000;

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const MCP_TOOLS = [
  {
    name: "check_rls_sql",
    title: "Check Postgres/Supabase RLS SQL",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    description:
      "Check Postgres or Supabase Row-Level Security (RLS) SQL migrations in memory (no Docker, no database password, zero SQL stored). Tests whether logged-out or cross-tenant users can read, edit, or delete other users' data/files, detects slow initPlan policies, and returns SQL fixes tested inside a throwaway Postgres SAVEPOINT.",
    inputSchema: {
      type: "object",
      properties: {
        sql: {
          type: "string",
          description: "Raw Postgres/Supabase migration SQL to test.",
        },
        files: {
          type: "array",
          description: "Optional ordered list of migration files [{ rel, content }].",
          items: {
            type: "object",
            properties: {
              rel: { type: "string" },
              content: { type: "string" },
            },
            required: ["rel", "content"],
          },
        },
      },
    },
  },
  {
    name: "check_rls_snapshot",
    title: "Audit Metadata-Only RLS Snapshot",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    description:
      "Audit a metadata-only, zero-row-data schema snapshot JSON (exported via get_snapshot_sql) for live Supabase/Postgres RLS leaks and dashboard drift without sharing database credentials.",
    inputSchema: {
      type: "object",
      properties: {
        snapshot: {
          type: "object",
          description: "JSON snapshot object produced by running the SQL from get_snapshot_sql.",
        },
      },
      required: ["snapshot"],
    },
  },
  {
    name: "get_snapshot_sql",
    title: "Get Metadata Snapshot SQL Query",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    description:
      "Return the audited metadata-only, zero-row-data SQL query you can run in your own database environment to export a schema snapshot for check_rls_snapshot.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
];

function readBody(req: http.IncomingMessage, maxBytes: number): Promise<Buffer> {
  const rawLen = req.headers["content-length"];
  const declaredLen = typeof rawLen === "string" ? Number(rawLen) : NaN;
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    // Do not destroy the socket before writing HTTP 413 (Cloud Run proxy can hang/reset).
    req.resume();
    return Promise.reject(new Error("Payload too large"));
  }
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let tooLarge = false;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        if (!tooLarge) {
          tooLarge = true;
          chunks.length = 0;
          reject(new Error("Payload too large"));
        }
        // Keep draining boundedly so the 413 response flushes cleanly behind reverse proxies.
        if (total > 16 * 1024 * 1024) {
          req.destroy();
        }
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!tooLarge) resolve(Buffer.concat(chunks));
    });
    req.on("error", (err) => {
      if (!tooLarge) reject(err);
    });
  });
}

function clientIp(req: http.IncomingMessage): string {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    const parts = fwd.split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length > 0) return parts[parts.length - 1];
  }
  return req.socket.remoteAddress || "unknown";
}

function setCors(res: http.ServerResponse) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS, DELETE");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Accept, Mcp-Session-Id");
}

export function createMcpHttpHandler(pool: WorkerPool) {
  const buckets = new Map<string, number[]>();

  const allowToolCall = (ip: string): boolean => {
    const now = Date.now();
    while (buckets.size >= MAX_BUCKETS && !buckets.has(ip)) {
      const oldestKey = buckets.keys().next().value;
      if (oldestKey === undefined) break;
      buckets.delete(oldestKey);
    }
    const recent = (buckets.get(ip) || []).filter((ts) => now - ts < RATE_WINDOW_MS);
    if (recent.length >= MAX_TOOL_CALLS_PER_MIN) {
      buckets.set(ip, recent);
      return false;
    }
    recent.push(now);
    buckets.set(ip, recent);
    return true;
  };

  return async function handleMcpRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    setCors(res);

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === "DELETE") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Method not allowed. Use POST with JSON-RPC 2.0." }));
      return;
    }

    let raw: Buffer;
    try {
      raw = await readBody(req, MAX_MCP_BODY_BYTES);
    } catch {
      res.writeHead(413, { "Content-Type": "application/json", Connection: "close" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32000, message: "Payload too large" } }));
      return;
    }

    let rpc: JsonRpcRequest;
    try {
      rpc = JSON.parse(raw.toString("utf8")) as JsonRpcRequest;
    } catch {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }));
      return;
    }

    const id = rpc.id ?? null;
    const method = rpc.method || "";

    if (method.startsWith("notifications/")) {
      res.writeHead(202);
      res.end();
      return;
    }

    const replyJson = (status: number, body: Record<string, unknown>) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };

    try {
      if (method === "initialize") {
        replyJson(200, {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: { name: "rls-check", version: "0.5.2" },
          },
        });
        return;
      }

      if (method === "tools/list") {
        replyJson(200, { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
        return;
      }

      if (method === "tools/call") {
        const params = rpc.params || {};
        const name = String(params.name || "");
        const args = (params.arguments && typeof params.arguments === "object"
          ? params.arguments
          : {}) as Record<string, unknown>;

        if (name === "get_snapshot_sql") {
          replyJson(200, {
            jsonrpc: "2.0",
            id,
            result: { content: [{ type: "text", text: SNAPSHOT_EXPORT_SQL }] },
          });
          return;
        }

        if (!allowToolCall(clientIp(req))) {
          replyJson(429, {
            jsonrpc: "2.0",
            id,
            error: { code: -32005, message: "Rate limit exceeded (15 checks/minute per IP). Try again shortly." },
          });
          return;
        }

        if (name === "check_rls_sql") {
          let files: Array<{ rel: string; content: string }> = [];
          if (Array.isArray(args.files) && args.files.length > 0) {
            files = args.files.map((f, idx) => ({
              rel: String((f as { rel?: unknown }).rel || `migrations/${String(idx + 1).padStart(4, "0")}.sql`),
              content: String((f as { content?: unknown }).content || ""),
            }));
          } else if (typeof args.sql === "string" && args.sql.trim()) {
            files = [{ rel: "migrations/0001_input.sql", content: args.sql }];
          } else {
            throw new Error("Provide either `sql` (string) or `files` ([{ rel, content }]).");
          }

          const totalBytes = files.reduce((sum, f) => sum + Buffer.byteLength(f.content, "utf8"), 0);
          if (totalBytes > MAX_SQL_BYTES) {
            throw new Error(`SQL input exceeds ${MAX_SQL_BYTES} byte limit.`);
          }

          const out = await pool.run({ migrationDir: "migrations", files });
          replyJson(200, {
            jsonrpc: "2.0",
            id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(
                    {
                      replayStatus: out.report.replayStatus,
                      failedMigrations: out.report.failedMigrations,
                      tablesChecked: out.report.tablesChecked,
                      probesRun: out.report.probesRun,
                      elapsedMs: out.report.elapsedMs,
                      findings: out.report.findings,
                    },
                    null,
                    2
                  ),
                },
              ],
            },
          });
          return;
        }

        if (name === "check_rls_snapshot") {
          const snapshot = args.snapshot as SnapshotSchema | undefined;
          if (!snapshot || typeof snapshot !== "object") {
            throw new Error("Missing `snapshot` JSON object.");
          }
          const sql = snapshotToMigrationSql(snapshot);
          if (Buffer.byteLength(sql, "utf8") > MAX_SQL_BYTES) {
            throw new Error(`Generated snapshot SQL exceeds ${MAX_SQL_BYTES} byte limit.`);
          }
          const out = await pool.run({
            migrationDir: "snapshot",
            files: [{ rel: "snapshot/schema.sql", content: sql }],
          });
          replyJson(200, {
            jsonrpc: "2.0",
            id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(
                    {
                      replayStatus: out.report.replayStatus,
                      tablesChecked: out.report.tablesChecked,
                      probesRun: out.report.probesRun,
                      elapsedMs: out.report.elapsedMs,
                      findings: out.report.findings,
                    },
                    null,
                    2
                  ),
                },
              ],
            },
          });
          return;
        }

        replyJson(200, {
          jsonrpc: "2.0",
          id,
          result: { isError: true, content: [{ type: "text", text: `Unknown tool: ${name}` }] },
        });
        return;
      }

      replyJson(200, {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      });
    } catch (err) {
      replyJson(200, {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }],
        },
      });
    }
  };
}

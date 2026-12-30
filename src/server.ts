import http from "node:http";
import { pathToFileURL } from "node:url";
import { buildProofPayload, canonicalJson, sha256Hex, signProof, type ProofKeypair } from "rls-check/proof";
import { verifyWebhookSignature } from "./crypto.js";
import { discoverMigrationRoots, GitHubClient, isRelevantFilePath } from "./github.js";
import { createMcpHttpHandler } from "./mcp_http.js";
import { WorkerPool } from "./pool.js";
import { renderLandingPage, renderPrivacyPage, renderPrComment } from "./templates.js";
import type { WorkerOutput } from "./worker.js";

const MAX_WEBHOOK_BYTES = 2 * 1024 * 1024;
const MAX_SQL_FILES = 500;
const MAX_TOTAL_SQL_BYTES = 5 * 1024 * 1024;
const MAX_SINGLE_SQL_BYTES = 1 * 1024 * 1024;
const MAX_SEEN_DELIVERIES = 500;

export function sanitizeControlChars(raw: string): string {
  return raw.replace(/[\u0000-\u001f\u007f]+/g, " ").trim();
}

export function rootTouchedByFiles(dir: string, changedFiles: string[]): boolean {
  const migPrefix = dir + "/";
  const appPrefix = dir.endsWith("/supabase/migrations")
    ? dir.slice(0, -"/supabase/migrations".length)
    : dir === "supabase/migrations"
      ? ""
      : dir.endsWith("/migrations")
        ? dir.slice(0, -"/migrations".length)
        : "";
  const cfgFiles = new Set(
    appPrefix === ""
      ? ["rls.toml", "rls.contract.json"]
      : [`${appPrefix}/rls.toml`, `${appPrefix}/rls.contract.json`]
  );
  return changedFiles.some((raw) => {
    const f = raw.replace(/\\/g, "/");
    return f.startsWith(migPrefix) || cfgFiles.has(f);
  });
}

export function checkPreFetchLimits(entries: Array<{ path: string; size?: number }>): void {
  if (entries.length > MAX_SQL_FILES) {
    throw new Error(`Too many SQL migration files (${entries.length} > ${MAX_SQL_FILES})`);
  }
  let total = 0;
  for (const e of entries) {
    const sz = e.size || 0;
    if (sz > MAX_SINGLE_SQL_BYTES) {
      throw new Error(`Migration ${e.path} exceeds single-file cap (${sz} > ${MAX_SINGLE_SQL_BYTES} bytes)`);
    }
    total += sz;
    if (total > MAX_TOTAL_SQL_BYTES) {
      throw new Error(`Total migration SQL exceeds cap (${total} > ${MAX_TOTAL_SQL_BYTES} bytes)`);
    }
  }
}

export interface AppConfig {
  appId: string;
  privateKeyPem: string;
  webhookSecret: string;
  installUrl: string;
  port: number;
}

interface PullRequestPayload {
  action?: string;
  installation?: { id: number };
  repository?: {
    owner?: { login: string };
    name?: string;
  };
  pull_request?: {
    number: number;
    head: { sha: string };
    base: { sha: string };
  };
}

function readBody(req: http.IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error("Payload too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

async function fetchBlobsBatched<T, R>(items: T[], concurrency: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = [];
  for (let i = 0; i < items.length; i += concurrency) {
    const batch = items.slice(i, i + concurrency);
    results.push(...(await Promise.all(batch.map(fn))));
  }
  return results;
}

async function processPullRequest(
  cfg: AppConfig,
  pool: WorkerPool,
  payload: PullRequestPayload,
  proofKeypair: ProofKeypair | null = null
): Promise<void> {
  const action = payload.action;
  if (!action || !["opened", "synchronize", "reopened"].includes(action)) return;

  const installationId = payload.installation?.id;
  const owner = payload.repository?.owner?.login;
  const repo = payload.repository?.name;
  const prNumber = payload.pull_request?.number;
  const headSha = payload.pull_request?.head?.sha;
  const baseSha = payload.pull_request?.base?.sha;

  if (!installationId || !owner || !repo || !prNumber || !headSha || !baseSha) return;

  const gh = await GitHubClient.forInstallation(cfg.appId, cfg.privateKeyPem, installationId);

  try {
    // Fast-path filter: skip PRs that don't touch migrations, rls.toml, or rls.contract.json.
    // If listPrFiles hit the 300-file cap, conservatively continue instead of silently skipping.
    const changedFiles = await gh.listPrFiles(owner, repo, prNumber);
    const hitFileCap = changedFiles.length >= 300;
    if (!hitFileCap && !changedFiles.some(isRelevantFilePath)) {
      return;
    }

    const headTree = await gh.getTree(owner, repo, headSha);
    if (headTree.truncated) {
      await gh.createCheckRun(
        owner,
        repo,
        headSha,
        "neutral",
        "rls-check skipped (repository tree truncated)",
        "GitHub truncated the recursive Git tree for this repository. Run `rls-check` via GitHub Actions (`action.yml`) instead."
      );
      return;
    }
    const allRoots = discoverMigrationRoots(headTree.tree);
    if (allRoots.length === 0) {
      return;
    }

    // In monorepos, only replay roots actually touched by the PR (unless file cap was hit)
    const roots = hitFileCap ? allRoots : allRoots.filter((r) => rootTouchedByFiles(r.dir, changedFiles));
    if (roots.length === 0) return;

    // Fetch base tree WITHOUT swallowing errors — never fall back to PR head's contractJson!
    const baseTree = await gh.getTree(owner, repo, baseSha);
    if (baseTree.truncated) {
      await gh.createCheckRun(
        owner,
        repo,
        headSha,
        "neutral",
        "rls-check skipped (base tree truncated)",
        "GitHub truncated the base branch Git tree. Run `rls-check` via GitHub Actions (`action.yml`) instead."
      );
      return;
    }
    const baseRoots = discoverMigrationRoots(baseTree.tree);

    const results: WorkerOutput[] = [];
    for (const root of roots) {
      checkPreFetchLimits(root.sqlEntries);
      const files = await fetchBlobsBatched(root.sqlEntries, 8, async (entry) => ({
        rel: entry.path,
        content: await gh.getBlobText(owner, repo, entry.sha, MAX_SINGLE_SQL_BYTES),
      }));
      const baseMatch = baseRoots.find((b) => b.dir === root.dir);
      // Security: always read rls.toml and rls.contract.json from BASE branch so PR head cannot suppress checks
      const rlsTomlContent = baseMatch?.rlsToml ? await gh.getBlobText(owner, repo, baseMatch.rlsToml.sha) : undefined;
      const baseContractJson = baseMatch?.contractJson
        ? await gh.getBlobText(owner, repo, baseMatch.contractJson.sha)
        : undefined;

      const out = await pool.run({
        migrationDir: root.dir,
        files,
        rlsTomlContent,
        baseContractJson,
      });
      results.push(out);
    }

    const rendered = renderPrComment(
      results,
      proofKeypair
        ? results.map((out) => {
            const now = new Date().toISOString();
            const receipt = signProof(
              buildProofPayload(out.report, {
                adapterVersion: "0.5.2",
                trustTier: "ci-attested",
                subject: { repo: `${owner}/${repo}`, base_sha: baseSha, head_sha: headSha },
                diffHash: sha256Hex(canonicalJson({ contract: out.report.contract, failed: out.report.failedMigrations })),
                policyVersion: sha256Hex(canonicalJson({ hasBaseContract: out.hasBaseContract })),
                failOn: "high",
                drifts: out.drifts,
                blockingSeverities: new Set(["CRITICAL", "HIGH"]),
                issuedAt: now,
                completedAt: now,
              }),
              proofKeypair
            );
            return { root: out.migrationDir, json: JSON.stringify(receipt, null, 2) };
          })
        : []
    );
    await Promise.all([
      gh.upsertPrComment(owner, repo, prNumber, rendered.body),
      gh.createCheckRun(owner, repo, headSha, rendered.conclusion, rendered.title, rendered.body),
    ]);
  } catch (err) {
    const msg = sanitizeControlChars(err instanceof Error ? err.message : String(err));
    console.error("[rls-check-app] PR processing failed:", msg);
    await Promise.allSettled([
      gh.createCheckRun(
        owner,
        repo,
        headSha,
        "neutral",
        "rls-check could not complete",
        `rls-check encountered an error while replaying migrations: ${msg.slice(0, 500)}`
      ),
    ]);
  }
}

export interface ProofKeyEntry {
  key_id: string;
  alg: "Ed25519";
  status: "active";
  public_key_spki_b64: string;
}

function loadProofKeypair(): { keyId: string; publicKeySpkiB64: string; privateKeyPkcs8Pem: string } | null {
  const raw = process.env.GL_PROOF_KEY_JSON;
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as { keyId?: string; publicKeySpkiB64?: string; privateKeyPkcs8Pem?: string };
    if (parsed.keyId && parsed.publicKeySpkiB64 && parsed.privateKeyPkcs8Pem) {
      return {
        keyId: parsed.keyId,
        publicKeySpkiB64: parsed.publicKeySpkiB64,
        privateKeyPkcs8Pem: parsed.privateKeyPkcs8Pem,
      };
    }
  } catch {
    console.warn("[rls-check-app] Invalid GL_PROOF_KEY_JSON env var; proof signing disabled.");
  }
  return null;
}

export function createServer(cfg: AppConfig, pool = new WorkerPool(2, 24, 15_000)): http.Server {
  const proofKeypair = loadProofKeypair();
  const seenDeliveries = new Set<string>();
  const deliveryOrder: string[] = [];
  const markSeen = (id: string): boolean => {
    if (seenDeliveries.has(id)) return false;
    seenDeliveries.add(id);
    deliveryOrder.push(id);
    if (deliveryOrder.length > MAX_SEEN_DELIVERIES) {
      const oldest = deliveryOrder.shift();
      if (oldest) seenDeliveries.delete(oldest);
    }
    return true;
  };
  const handleMcp = createMcpHttpHandler(pool);
  return http.createServer(async (req, res) => {
    const url = (req.url || "/").split("?")[0];
    const isHead = req.method === "HEAD";
    const isRead = req.method === "GET" || isHead;

    // Baseline HTTP security headers on every response
    res.setHeader("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");

    if (url === "/mcp") {
      await handleMcp(req, res);
      return;
    }

    if (isRead && url === "/") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' https: data:; frame-ancestors 'none'; base-uri 'none'",
      });
      res.end(isHead ? undefined : renderLandingPage(cfg.installUrl));
      return;
    }

    if (isRead && url === "/privacy") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' https: data:; frame-ancestors 'none'; base-uri 'none'",
      });
      res.end(isHead ? undefined : renderPrivacyPage());
      return;
    }

    if (isRead && (url === "/mcp/.well-known/glama.json" || url === "/.well-known/glama.json")) {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(
        isHead
          ? undefined
          : JSON.stringify({
              $schema: "https://glama.ai/mcp/schemas/connector.json",
              claim: "glama_claim_JIuGOAGjHXZgaLmQ9nJCcDAvE60tcog7",
            })
      );
      return;
    }

    if (isRead && (url === "/healthz" || url === "/health")) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(isHead ? undefined : JSON.stringify({ ok: true }));
      return;
    }

    if (isRead && url === "/.well-known/gl-proof-keys.json") {
      const keys: ProofKeyEntry[] = proofKeypair
        ? [
            {
              key_id: proofKeypair.keyId,
              alg: "Ed25519",
              status: "active",
              public_key_spki_b64: proofKeypair.publicKeySpkiB64,
            },
          ]
        : [];
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "public, max-age=300" });
      res.end(isHead ? undefined : JSON.stringify({ spec: "gl-proof/v1", keys }));
      return;
    }

    if (req.method === "POST" && url === "/webhooks/github") {
      let rawBody: Buffer;
      try {
        rawBody = await readBody(req, MAX_WEBHOOK_BYTES);
      } catch {
        res.writeHead(413, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Payload too large" }));
        return;
      }

      const sig = req.headers["x-hub-signature-256"] as string | undefined;
      if (!verifyWebhookSignature(rawBody, sig, cfg.webhookSecret)) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid signature" }));
        return;
      }

      const event = req.headers["x-github-event"];
      const deliveryId = req.headers["x-github-delivery"];
      if (typeof deliveryId === "string" && deliveryId && !markSeen(deliveryId)) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ accepted: true, duplicate: true }));
        return;
      }
      const waitForWebhook = process.env.WAIT_FOR_WEBHOOK !== "false";

      if (event === "pull_request" && waitForWebhook) {
        try {
          const payload = JSON.parse(rawBody.toString("utf8")) as PullRequestPayload;
          await processPullRequest(cfg, pool, payload, proofKeypair);
        } catch (err) {
          console.error("[rls-check-app] PR processing failed:", err instanceof Error ? err.message : String(err));
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ accepted: true }));
        return;
      }

      res.writeHead(202, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ accepted: true }));

      if (event === "pull_request") {
        try {
          const payload = JSON.parse(rawBody.toString("utf8")) as PullRequestPayload;
          await processPullRequest(cfg, pool, payload, proofKeypair);
        } catch (err) {
          console.error("[rls-check-app] PR processing failed:", err instanceof Error ? err.message : String(err));
        }
      }
      return;
    }

    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not found");
  });
}

function loadConfigFromEnv(): AppConfig {
  return {
    appId: process.env.GITHUB_APP_ID || "",
    privateKeyPem: (process.env.GITHUB_PRIVATE_KEY || "").replace(/\\n/g, "\n"),
    webhookSecret: process.env.GITHUB_WEBHOOK_SECRET || "",
    installUrl: process.env.GITHUB_INSTALL_URL || "https://github.com/apps/rls-check",
    port: Number(process.env.PORT || 3000),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const cfg = loadConfigFromEnv();
  const missing = [
    !cfg.appId ? "GITHUB_APP_ID" : "",
    !cfg.privateKeyPem ? "GITHUB_PRIVATE_KEY" : "",
    !cfg.webhookSecret ? "GITHUB_WEBHOOK_SECRET" : "",
  ].filter(Boolean);
  if (missing.length > 0) {
    console.error(`Missing required env var(s): ${missing.join(", ")}`);
    process.exit(1);
  }
  const server = createServer(cfg);
  server.listen(cfg.port, () => {
    console.log(`rls-check-app listening on :${cfg.port}`);
  });
}

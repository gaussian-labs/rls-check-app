import http from "node:http";
import { pathToFileURL } from "node:url";
import { verifyWebhookSignature } from "./crypto.js";
import { discoverMigrationRoots, GitHubClient, isRelevantFilePath } from "./github.js";
import { WorkerPool } from "./pool.js";
import { renderLandingPage, renderPrivacyPage, renderPrComment } from "./templates.js";
import type { WorkerOutput } from "./worker.js";

const MAX_WEBHOOK_BYTES = 2 * 1024 * 1024;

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

async function processPullRequest(cfg: AppConfig, pool: WorkerPool, payload: PullRequestPayload): Promise<void> {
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
    const allRoots = discoverMigrationRoots(headTree.tree);
    if (allRoots.length === 0) {
      return;
    }

    // In monorepos, only replay roots actually touched by the PR (unless file cap was hit)
    const roots = hitFileCap
      ? allRoots
      : allRoots.filter((r) => {
          const prefix = r.dir.endsWith("/supabase/migrations")
            ? r.dir.slice(0, -"/supabase/migrations".length) + "/"
            : r.dir === "supabase/migrations"
              ? ""
              : r.dir + "/";
          return changedFiles.some((f) =>
            prefix === "" ? isRelevantFilePath(f) : f.startsWith(prefix) && isRelevantFilePath(f)
          );
        });
    if (roots.length === 0) return;

    // Fetch base tree WITHOUT swallowing errors — never fall back to PR head's contractJson!
    const baseTree = await gh.getTree(owner, repo, baseSha);
    const baseRoots = discoverMigrationRoots(baseTree.tree);

    const results: WorkerOutput[] = [];
    for (const root of roots) {
      const files = await fetchBlobsBatched(root.sqlEntries, 8, async (entry) => ({
        rel: entry.path,
        content: await gh.getBlobText(owner, repo, entry.sha),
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

    const rendered = renderPrComment(results);
    await Promise.all([
      gh.upsertPrComment(owner, repo, prNumber, rendered.body),
      gh.createCheckRun(owner, repo, headSha, rendered.conclusion, rendered.title, rendered.body),
    ]);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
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

export function createServer(cfg: AppConfig, pool = new WorkerPool(2, 16, 10_000)): http.Server {
  return http.createServer(async (req, res) => {
    const url = (req.url || "/").split("?")[0];

    if (req.method === "GET" && url === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderLandingPage(cfg.installUrl));
      return;
    }

    if (req.method === "GET" && url === "/privacy") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(renderPrivacyPage());
      return;
    }

    if (req.method === "GET" && url === "/healthz") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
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
      const waitForWebhook = process.env.WAIT_FOR_WEBHOOK !== "false";

      if (event === "pull_request" && waitForWebhook) {
        try {
          const payload = JSON.parse(rawBody.toString("utf8")) as PullRequestPayload;
          await processPullRequest(cfg, pool, payload);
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
          await processPullRequest(cfg, pool, payload);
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
  const server = createServer(cfg);
  server.listen(cfg.port, () => {
    console.log(`rls-check-app listening on :${cfg.port}`);
  });
}

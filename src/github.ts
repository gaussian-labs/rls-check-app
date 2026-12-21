import { createAppJwt } from "./crypto.js";

export interface GitTreeEntry {
  path: string;
  type: "blob" | "tree" | string;
  sha: string;
  size?: number;
}

export interface DiscoveredMigrationRoot {
  dir: string;
  sqlEntries: GitTreeEntry[];
  rlsToml?: GitTreeEntry;
  contractJson?: GitTreeEntry;
}

export const PR_COMMENT_MARKER = "<!-- rls-check-report -->";

/**
 * Fast-path filter: only run PGlite when a PR touches SQL migrations, rls.toml, or rls.contract.json.
 */
export function isRelevantFilePath(filePath: string): boolean {
  const norm = filePath.replace(/\\/g, "/").toLowerCase();
  if (norm.endsWith(".sql") && (norm.includes("supabase/migrations/") || norm.startsWith("migrations/") || norm.includes("/migrations/"))) {
    return true;
  }
  return norm.endsWith("rls.toml") || norm.endsWith("rls.contract.json");
}

/**
 * Pure discovery over a Git Tree API response — supports single-app repos and monorepos
 * (e.g. `supabase/migrations`, `migrations`, `apps/web/supabase/migrations`, `packages/db/migrations`).
 */
export function discoverMigrationRoots(tree: GitTreeEntry[]): DiscoveredMigrationRoot[] {
  const byDir = new Map<string, GitTreeEntry[]>();
  const configByPrefix = new Map<string, { rlsToml?: GitTreeEntry; contractJson?: GitTreeEntry }>();

  for (const entry of tree) {
    if (entry.type !== "blob") continue;
    const norm = entry.path.replace(/\\/g, "/");
    if (norm.startsWith("/") || norm.includes("..")) continue;

    if (norm.endsWith("/rls.toml") || norm === "rls.toml") {
      const prefix = norm === "rls.toml" ? "" : norm.slice(0, -"/rls.toml".length);
      const cur = configByPrefix.get(prefix) || {};
      cur.rlsToml = entry;
      configByPrefix.set(prefix, cur);
      continue;
    }
    if (norm.endsWith("/rls.contract.json") || norm === "rls.contract.json") {
      const prefix = norm === "rls.contract.json" ? "" : norm.slice(0, -"/rls.contract.json".length);
      const cur = configByPrefix.get(prefix) || {};
      cur.contractJson = entry;
      configByPrefix.set(prefix, cur);
      continue;
    }

    if (!norm.toLowerCase().endsWith(".sql")) continue;
    const lastSlash = norm.lastIndexOf("/");
    if (lastSlash < 0) continue;
    const dir = norm.slice(0, lastSlash);
    if (dir === "supabase/migrations" || dir.endsWith("/supabase/migrations") || dir === "migrations" || dir.endsWith("/migrations")) {
      // Ignore vendored / node_modules / test fixtures
      if (/(^|\/)(node_modules|vendor|dist|build|__tests__)\//.test(dir)) continue;
      const list = byDir.get(dir) || [];
      list.push(entry);
      byDir.set(dir, list);
    }
  }

  const roots: DiscoveredMigrationRoot[] = [];
  for (const dir of Array.from(byDir.keys()).sort()) {
    const sqlEntries = (byDir.get(dir) || []).sort((a, b) => a.path.localeCompare(b.path));
    // Walk up candidate prefixes (e.g. apps/web/supabase/migrations -> apps/web -> "")
    const appPrefix = dir.endsWith("/supabase/migrations")
      ? dir.slice(0, -"/supabase/migrations".length)
      : dir === "supabase/migrations"
        ? ""
        : dir.endsWith("/migrations")
          ? dir.slice(0, -"/migrations".length)
          : "";
    const cfg = configByPrefix.get(appPrefix) || configByPrefix.get("") || {};
    roots.push({
      dir,
      sqlEntries,
      rlsToml: cfg.rlsToml,
      contractJson: cfg.contractJson,
    });
  }

  return roots;
}

function enc(seg: string): string {
  return encodeURIComponent(seg);
}

export class GitHubClient {
  private readonly baseUrl = "https://api.github.com";

  constructor(
    private readonly token: string,
    private readonly fetchImpl: typeof fetch = fetch,
    private readonly timeoutMs = 4_000
  ) {}

  static async forInstallation(appId: string, privateKeyPem: string, installationId: number): Promise<GitHubClient> {
    const jwt = createAppJwt(appId, privateKeyPem);
    const res = await fetch(`https://api.github.com/app/installations/${installationId}/access_tokens`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      signal: AbortSignal.timeout(4_000),
    });
    if (!res.ok) {
      throw new Error(`Failed to mint installation token: HTTP ${res.status}`);
    }
    const data = (await res.json()) as { token: string };
    return new GitHubClient(data.token);
  }

  private async request<T>(method: string, apiPath: string, body?: unknown): Promise<T> {
    const res = await this.fetchImpl(`${this.baseUrl}${apiPath}`, {
      method,
      headers: {
        Authorization: `Bearer ${this.token}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => "");
      throw new Error(`GitHub API ${method} ${apiPath} failed: HTTP ${res.status} ${txt.slice(0, 200)}`);
    }
    return (await res.json()) as T;
  }

  async listPrFiles(owner: string, repo: string, prNumber: number): Promise<string[]> {
    const files: string[] = [];
    for (let page = 1; page <= 3; page++) {
      const batch = await this.request<Array<{ filename: string }>>(
        "GET",
        `/repos/${enc(owner)}/${enc(repo)}/pulls/${prNumber}/files?per_page=100&page=${page}`
      );
      for (const f of batch) files.push(f.filename);
      if (batch.length < 100) break;
    }
    return files;
  }

  async getTree(owner: string, repo: string, ref: string): Promise<{ tree: GitTreeEntry[]; truncated: boolean }> {
    return this.request("GET", `/repos/${enc(owner)}/${enc(repo)}/git/trees/${enc(ref)}?recursive=1`);
  }

  async getBlobText(owner: string, repo: string, sha: string, maxBytes = 2 * 1024 * 1024): Promise<string> {
    const data = await this.request<{ content: string; encoding: string }>(
      "GET",
      `/repos/${enc(owner)}/${enc(repo)}/git/blobs/${enc(sha)}`
    );
    const buf =
      data.encoding === "base64"
        ? Buffer.from(data.content.replace(/\n/g, ""), "base64")
        : Buffer.from(data.content, "utf8");
    if (buf.byteLength > maxBytes) {
      throw new Error(`Blob ${sha} exceeds max allowed size (${buf.byteLength} > ${maxBytes} bytes)`);
    }
    return buf.toString("utf8");
  }

  async upsertPrComment(owner: string, repo: string, prNumber: number, markdownBody: string): Promise<void> {
    const body = `${PR_COMMENT_MARKER}\n${markdownBody}`;
    let existingId: number | undefined;
    for (let page = 1; page <= 20; page++) {
      const comments = await this.request<Array<{ id: number; body?: string }>>(
        "GET",
        `/repos/${enc(owner)}/${enc(repo)}/issues/${prNumber}/comments?per_page=100&page=${page}`
      );
      const hit = comments.find((c) => typeof c.body === "string" && c.body.includes(PR_COMMENT_MARKER));
      if (hit) {
        existingId = hit.id;
        break;
      }
      if (comments.length < 100) break;
    }
    if (existingId !== undefined) {
      await this.request("PATCH", `/repos/${enc(owner)}/${enc(repo)}/issues/comments/${existingId}`, { body });
    } else {
      await this.request("POST", `/repos/${enc(owner)}/${enc(repo)}/issues/${prNumber}/comments`, { body });
    }
  }

  async createCheckRun(
    owner: string,
    repo: string,
    headSha: string,
    conclusion: "success" | "failure" | "neutral",
    title: string,
    summary: string
  ): Promise<void> {
    const safeSummary =
      summary.length > 64_000
        ? summary.slice(0, 63_900) + "\n\n*(truncated; see PR comment for full report)*"
        : summary;
    await this.request("POST", `/repos/${enc(owner)}/${enc(repo)}/check-runs`, {
      name: "rls-check",
      head_sha: headSha,
      status: "completed",
      conclusion,
      output: { title: title.slice(0, 250), summary: safeSummary },
    });
  }
}

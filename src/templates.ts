import type { WorkerOutput } from "./worker.js";

function escapeMd(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/`/g, "\\`")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ");
}

/**
 * Renders untrusted finding prose safely for GitHub Markdown while preserving
 * balanced inline `code` spans and turning `->` into a crisp arrow `→`.
 */
function renderSafeProse(raw: string): string {
  const normalized = raw.replace(/\r?\n/g, " ").replace(/->/g, "→");
  // Split on balanced inline code spans so literal backticks inside help/counterexample stay readable
  const parts = normalized.split(/(`[^`\r\n]+`)/g);
  return parts
    .map((part) => {
      if (part.startsWith("`") && part.endsWith("`") && part.length >= 2) {
        const inner = part.slice(1, -1).replace(/\|/g, "\\|");
        return `\`${inner}\``;
      }
      return part
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/`/g, "\\`")
        .replace(/\|/g, "\\|");
    })
    .join("");
}

function extractSqlSnippet(help: string): string | null {
  const m = help.match(/`((?:ALTER|REVOKE|GRANT|CREATE|DROP)\s+[^`]+)`/i);
  if (!m) return null;
  // Strip CR/LF and stray backticks so untrusted identifiers cannot break out of the ```sql fence
  return m[1].replace(/[\r\n]+/g, " ").replace(/`/g, "").trim();
}

function escapeHtmlAttr(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeHttpsUrl(raw: string): string {
  try {
    const u = new URL(raw);
    if (u.protocol === "https:") return u.toString();
  } catch {
    // fall through
  }
  return "https://github.com/apps/rls-check";
}

const SEV_RANK: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
};

function shortIssueLabel(ruleId: string, title: string): string {
  switch (ruleId) {
    case "RLS-001":
      return "RLS disabled";
    case "RLS-002":
      return "Missing search_path";
    case "RLS-003":
      return "Anon SELECT leak";
    case "RLS-004":
      return "Cross-tenant SELECT";
    case "RLS-005":
      return /column-smuggling/i.test(title) ? "UPDATE smuggling" : "Cross-tenant UPDATE";
    case "RLS-006":
      if (/INSERT/i.test(title)) return "INSERT spoofing";
      if (/DELETE/i.test(title)) return "Cross-tenant DELETE";
      return "Permissive write policy";
    case "RLS-007":
      return /Materialized/i.test(title) ? "Exposed matview" : "View bypasses RLS";
    case "RLS-008":
      return "Unguarded RPC";
    case "RLS-009":
      if (/public = true/i.test(title)) return "Public bucket";
      if (/anon/i.test(title)) return "Anon storage read";
      if (/INSERT/i.test(title)) return "Storage INSERT spoof";
      if (/DELETE/i.test(title)) return "Storage DELETE";
      return "Cross-tenant storage";
    case "RLS-010":
      return "user_metadata trust";
    case "RLS-011":
      return "Self-row escalation";
    case "RLS-012":
      return "Slow per-row auth()";
    case "RLS-013":
      return "Vertical RBAC self-promotion";
    default:
      return ruleId;
  }
}

function formatSqlForPr(sql: string): string {
  return sql
    .trim()
    .replace(/\s+(AS RESTRICTIVE|AS PERMISSIVE|FOR (?:SELECT|INSERT|UPDATE|DELETE|ALL)|TO |USING \(|WITH CHECK \()/gi, "\n  $1");
}

function plainEnglishWhy(ruleId: string): string {
  switch (ruleId) {
    case "RLS-001":
      return "Anyone with your public Supabase anon key can read, edit, or delete every row in this table.";
    case "RLS-002":
      return "A SECURITY DEFINER function without a fixed search_path can resolve objects against an attacker's mutable schema path.";
    case "RLS-003":
      return "Logged-out visitors using the public anon key can read rows from this table.";
    case "RLS-004":
      return "One logged-in customer can read another customer's rows.";
    case "RLS-005":
      return "One logged-in customer can modify another customer's rows or reassign ownership of their own row.";
    case "RLS-006":
      return "One logged-in customer can insert rows owned by someone else or delete another customer's rows.";
    case "RLS-007":
      return "Views without security_invoker = true (and all materialized views) bypass table RLS and run with owner privileges.";
    case "RLS-008":
      return "Anyone who can call this RPC executes it with creator privileges without a verified caller identity check.";
    case "RLS-009":
      return "Private files in Supabase Storage can be listed, read, spoofed, or deleted across users (or served publicly bypassing SQL RLS).";
    case "RLS-010":
      return "Users can edit their own user_metadata via auth.updateUser() to spoof roles or tenant IDs.";
    case "RLS-011":
      return "Users can update a policy-referenced column (like role or org_id) on their own row to escalate privileges.";
    case "RLS-012":
      return "Unwrapped auth.uid() / auth.jwt() calls re-evaluate per row and hurt query performance at scale.";
    case "RLS-013":
      return "Users can promote themselves by mutating a privilege column (like is_admin, role, or org_role) on their own row.";
    default:
      return "An access-control check detected a potential data exposure.";
  }
}

export function renderPrComment(
  results: WorkerOutput[],
  proofReceipts: Array<{ root: string; json: string }> = []
): {
  conclusion: "success" | "failure" | "neutral";
  title: string;
  body: string;
} {
  const totalIssues = results.reduce(
    (sum, r) => sum + r.unacceptedFindings.filter((f) => f.ruleId !== "RLS-012" && f.severity !== "LOW").length,
    0
  );
  const totalWidenings = results.reduce((sum, r) => sum + r.drifts.filter((d) => d.kind === "widening").length, 0);
  const totalTables = results.reduce((sum, r) => sum + r.report.tablesChecked, 0);
  const totalProbes = results.reduce((sum, r) => sum + r.report.probesRun, 0);
  const totalMs = results.reduce((sum, r) => sum + r.report.elapsedMs, 0);
  const anyNoContract = results.some((r) => !r.hasBaseContract);
  const failed = totalIssues > 0 || totalWidenings > 0;

  const lines: string[] = [];

  if (!failed) {
    lines.push(`### ✅ rls-check passed`);
    lines.push(
      `Replayed **${results.length}** migration root(s) in real Postgres (**${totalTables}** table(s), **${totalProbes}** probes, **${totalMs}ms**). No new Row-Level Security leaks or privilege widenings found.`
    );
  } else {
    const wideningText = totalWidenings > 0 ? `, ${totalWidenings} privilege widening(s)` : "";
    lines.push(`### 🚨 rls-check blocked: ${totalIssues} issue(s)${wideningText}`);
    lines.push(
      `Replayed in memory with real Postgres (**${totalTables}** table(s), **${totalProbes}** probes, **${totalMs}ms**). Fix the items below before merging:`
    );
  }

  for (const res of results) {
    const widenings = res.drifts.filter((d) => d.kind === "widening");
    const tightenings = res.drifts.filter((d) => d.kind === "tightening");

    if (results.length > 1) {
      lines.push("");
      lines.push(`#### \`${escapeMd(res.migrationDir)}\``);
    }

    if (res.report.replayStatus === "partial") {
      lines.push("");
      lines.push(
        `> ⚠️ **Partial replay:** ${res.report.failedMigrations?.length || 0} migration(s) failed to apply cleanly in PGlite. Treat coverage below as incomplete.`
      );
    }

    if (widenings.length > 0) {
      lines.push("");
      lines.push("**Access contract widenings** (compared to committed `rls.contract.json`):");
      for (const d of widenings) {
        lines.push(`- **WIDENING** — ${escapeMd(d.message)}`);
      }
    }

    if (res.unacceptedFindings.length > 0) {
      const sorted = [...res.unacceptedFindings].sort(
        (a, b) =>
          (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) ||
          a.ruleId.localeCompare(b.ruleId) ||
          a.table.localeCompare(b.table)
      );
      const top = sorted[0];
      lines.push("");
      lines.push(
        `> **Plain English:** ${renderSafeProse(plainEnglishWhy(top.ruleId))} (starting with \`${escapeMd(top.table)}\`).`
      );
      lines.push("");
      lines.push("| Severity | Rule | Issue | Target | Location |");
      lines.push("| :--- | :--- | :--- | :--- | :--- |");
      for (const f of sorted) {
        lines.push(
          `| **${escapeMd(f.severity)}** | \`${escapeMd(f.ruleId)}\` | ${escapeMd(shortIssueLabel(f.ruleId, f.title))} | \`${escapeMd(f.table)}\` | \`${escapeMd(f.file)}:${f.line}\` |`
        );
      }

      lines.push("");
      lines.push("<details>");
      lines.push("<summary><strong>Why these matter, verified SQL fixes &amp; 1-click agent prompt</strong></summary>");
      lines.push("");
      for (const f of sorted) {
        lines.push(
          `**\`${escapeMd(f.ruleId)}\` — ${escapeMd(shortIssueLabel(f.ruleId, f.title))} on \`${escapeMd(f.table)}\`** (\`${escapeMd(f.file)}:${f.line}\`)`
        );
        lines.push(`- *Why it matters:* ${renderSafeProse(plainEnglishWhy(f.ruleId))}`);
        lines.push(`- *Proof:* ${renderSafeProse(f.counterexample)}`);
        if (f.verifiedPatch) {
          lines.push(`- *Verified SQL fix (tested against your schema):*`);
          lines.push("```sql");
          lines.push(formatSqlForPr(f.verifiedPatch));
          lines.push("```");
        } else {
          lines.push(`- *Fix:* ${renderSafeProse(f.help)}`);
          const sql = extractSqlSnippet(f.help);
          if (sql) {
            lines.push("```sql");
            lines.push(formatSqlForPr(sql));
            lines.push("```");
          }
        }
        lines.push("");
      }
      const patchTargets = sorted
        .slice(0, 3)
        .map((f) => `${f.ruleId} on ${f.table} (${f.file}:${f.line})`)
        .join(", ");
      lines.push("**Using Cursor / Claude Code / Lovable? Paste this prompt:**");
      lines.push("```text");
      lines.push(
        `Fix these Supabase RLS issues in a new migration and re-check with rls-check: ${patchTargets}. Use the verified SQL fixes above and preserve legitimate own-row access.`
      );
      lines.push("```");
      lines.push("</details>");
    }

    if (tightenings.length > 0) {
      lines.push("");
      lines.push("<details>");
      lines.push(`<summary><strong>✨ ${tightenings.length} permission tightening(s) detected</strong></summary>`);
      lines.push("");
      for (const d of tightenings) {
        lines.push(`- ${escapeMd(d.message)}`);
      }
      lines.push("");
      lines.push("Run `npx rls-check-cli contract --write` to update your baseline.");
      lines.push("</details>");
    }
  }

  if (anyNoContract) {
    lines.push("");
    lines.push("<details>");
    lines.push("<summary><strong>Tip: Lock down your baseline in 10 seconds (zero false positives)</strong></summary>");
    lines.push("");
    lines.push("No `rls.contract.json` was found. Commit one so future PRs only fail on *new* regressions:");
    lines.push("```bash");
    lines.push("npx rls-check-cli contract --write");
    lines.push("# or, if you have legacy tables to fix later:");
    lines.push("npx rls-check-cli contract --write --accept-existing");
    lines.push("```");
    lines.push("</details>");
  }

  if (proofReceipts.length > 0) {
    lines.push("");
    lines.push("<details>");
    lines.push("<summary><strong>Signed verification receipt (<code>gl-proof/v1</code> · Ed25519 · <code>ci-attested</code>)</strong></summary>");
    lines.push("");
    for (const pr of proofReceipts) {
      lines.push(`**Root:** \`${escapeMd(pr.root)}\``);
      lines.push("```json");
      lines.push(pr.json);
      lines.push("```");
    }
    lines.push("Verify offline with `npx rls-check-cli verify <receipt.json> --require-tier ci-attested` against [`/.well-known/gl-proof-keys.json`](https://mcp.gaussianlabs.dev/.well-known/gl-proof-keys.json).");
    lines.push("</details>");
  }

  lines.push("");
  lines.push(
    `<sub>Checked ephemerally in memory by <a href="https://mcp.gaussianlabs.dev">rls-check v0.5.2</a> (MIT) · Zero SQL stored · Zero DB creds needed · <a href="https://mcp.gaussianlabs.dev/.well-known/gl-proof-keys.json">gl-proof/v1 keys</a></sub>`
  );

  // Don't hard-fail PRs on legacy tables before a repo has committed an rls.contract.json baseline.
  const isAdvisoryOnly = failed && anyNoContract && totalWidenings === 0;
  const conclusion: "success" | "failure" | "neutral" = !failed
    ? "success"
    : isAdvisoryOnly
      ? "neutral"
      : "failure";

  const title = failed
    ? totalWidenings > 0
      ? `${totalIssues} RLS issue(s), ${totalWidenings} widening(s) found`
      : isAdvisoryOnly
        ? `${totalIssues} existing RLS issue(s) found (advisory — no baseline yet)`
        : `${totalIssues} RLS issue(s) found`
    : `No new RLS leaks (${totalTables} tables verified)`;

  return {
    conclusion,
    title,
    body: lines.join("\n"),
  };
}

const SHARED_CSS = `
  :root {
    --paper: #faf7f2;
    --card: #ffffff;
    --ink: #173462;
    --muted: #5a6b82;
    --rule: #e4ddd2;
    --accent: #c84b31;
    --sage: #2e6f4f;
    --sage-bg: #e9f4ee;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--paper);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.55;
  }
  .top-rule { height: 4px; background: var(--accent); }
  main { max-width: 820px; margin: 0 auto; padding: 48px 24px 64px; }
  .eyebrow {
    font-size: 12px; font-weight: 700; letter-spacing: 0.08em;
    text-transform: uppercase; color: var(--accent); margin-bottom: 12px;
  }
  h1 { font-size: clamp(30px, 4.4vw, 44px); line-height: 1.12; margin: 0 0 16px; letter-spacing: -0.02em; }
  .lede { font-size: 18px; color: var(--muted); max-width: 640px; margin: 0 0 28px; }
  .cta-row { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 36px; }
  .btn {
    display: inline-block; padding: 12px 20px; border-radius: 8px;
    font-weight: 600; font-size: 15px; text-decoration: none;
  }
  .btn-primary { background: var(--ink); color: #fff; }
  .btn-secondary { background: var(--card); color: var(--ink); border: 1px solid var(--rule); }
  .card {
    background: var(--card); border: 1px solid var(--rule); border-radius: 12px;
    padding: 24px; margin-bottom: 24px;
  }
  .badge {
    display: inline-block; padding: 4px 10px; border-radius: 999px;
    background: var(--sage-bg); color: var(--sage); font-size: 12px; font-weight: 700;
  }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; }
  h2 { font-size: 20px; margin: 0 0 10px; }
  p { margin: 0 0 12px; }
  ul { margin: 0; padding-left: 20px; color: var(--muted); }
  li { margin-bottom: 6px; }
  code {
    background: #f1ece3; padding: 2px 6px; border-radius: 4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.9em;
  }
  .pr-mock {
    border: 1px solid #d0d7de; border-radius: 10px; padding: 18px 20px; background: #fff;
    font-size: 14px;
  }
  .pr-mock-head { font-weight: 700; color: var(--accent); margin-bottom: 8px; }
  .copy-row {
    display: flex; align-items: center; gap: 10px;
    background: #f1ece3; border: 1px solid var(--rule); border-radius: 8px;
    padding: 8px 10px; overflow-x: auto;
  }
  .copy-row code {
    background: transparent; padding: 0; white-space: nowrap; flex: 1; font-size: 13px;
  }
  .copy-btn {
    background: var(--card); color: var(--ink); border: 1px solid var(--rule);
    border-radius: 6px; padding: 5px 10px; font-size: 12px; font-weight: 600;
    cursor: pointer; white-space: nowrap;
  }
  .copy-btn:hover { border-color: var(--ink); }
  footer { font-size: 13px; color: var(--muted); margin-top: 40px; border-top: 1px solid var(--rule); padding-top: 20px; }
  footer a { color: var(--ink); }
`;

const COPY_SCRIPT = `<script>
document.addEventListener('click', (e) => {
  const btn = e.target.closest('.copy-btn');
  if (!btn) return;
  const text = btn.getAttribute('data-copy');
  if (!text) return;
  navigator.clipboard?.writeText(text).then(() => {
    const old = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = old; }, 1400);
  });
});
</script>`;

export function renderLandingPage(installUrl = "https://github.com/apps/rls-check"): string {
  const mcpUrl = "https://rls-check-app-135010851380.us-central1.run.app/mcp";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>rls-check — 1-click Supabase RLS checks on every PR</title>
  <style>${SHARED_CSS}</style>
</head>
<body>
  <div class="top-rule"></div>
  <main>
    <div class="eyebrow">Gaussian Labs · v0.4.3 · MIT Open Source</div>
    <h1>Catch Supabase RLS leaks before they merge.</h1>
    <p class="lede">
      1-click GitHub App that runs real Postgres in memory (zero Docker, zero database password). It tests whether a logged-out visitor or another customer can read, edit, or delete data they shouldn’t — and tests its own SQL fix before suggesting it.
    </p>
    <div class="cta-row">
      <a class="btn btn-primary" href="${escapeHtmlAttr(safeHttpsUrl(installUrl))}">Install GitHub App (Free)</a>
      <a class="btn btn-secondary" href="https://github.com/gaussian-labs/rls-check">View MIT Source</a>
      <a class="btn btn-secondary" href="/privacy">Privacy &amp; Security</a>
    </div>

    <div class="card">
      <div class="pr-mock">
        <div class="pr-mock-head">🚨 rls-check blocked: 2 issues found</div>
        <p style="color:#5a6b82;margin-bottom:10px">Replayed in memory with real Postgres (<strong>14</strong> tables, <strong>48</strong> probes, <strong>812ms</strong>).</p>
        <ul style="color:#173462">
          <li><strong>CRITICAL</strong> <code>RLS-007</code> · View bypasses RLS on <code>public.admin_summary</code> — tested fix: <code>ALTER VIEW public.admin_summary SET (security_invoker = true);</code></li>
          <li><strong>CRITICAL</strong> <code>RLS-010</code> · <code>user_metadata</code> trust on <code>public.profiles</code> — switch to server-controlled <code>app_metadata</code>.</li>
        </ul>
      </div>
    </div>

    <div class="grid">
      <div class="card">
        <span class="badge">Zero Config</span>
        <h2 style="margin-top:10px">Works on monorepos</h2>
        <p style="color:var(--muted)">Auto-detects <code>supabase/migrations</code>, <code>migrations</code>, and <code>apps/*/supabase/migrations</code>. Skips PRs that don’t touch SQL.</p>
      </div>
      <div class="card">
        <span class="badge">Baseline Contracts</span>
        <h2 style="margin-top:10px">Zero alert fatigue</h2>
        <p style="color:var(--muted)">Commit <code>rls.contract.json</code> once so PRs only fail on <em>new</em> permission leaks — never spam legacy tables.</p>
      </div>
      <div class="card">
        <span class="badge">Least Privilege</span>
        <h2 style="margin-top:10px">Minimal permissions</h2>
        <ul>
          <li><code>Contents: Read</code></li>
          <li><code>Pull requests: Read &amp; Write</code></li>
          <li><code>Checks: Write</code></li>
        </ul>
      </div>
    </div>

    <div class="card">
      <h2>Connect via MCP (ChatGPT, Claude, Cursor)</h2>
      <p style="color:var(--muted)">Stateless remote connector — paste migrations or metadata-only snapshots right inside chat (no DB password, nothing stored):</p>
      <div class="copy-row">
        <code>${escapeHtmlAttr(mcpUrl)}</code>
        <button class="copy-btn" type="button" data-copy="${escapeHtmlAttr(mcpUrl)}">Copy</button>
      </div>
    </div>

    <div class="card">
      <h2>Prefer running locally?</h2>
      <p style="color:var(--muted)">Run the exact same 12 checks (<code>RLS-001</code>–<code>RLS-012</code>) offline in your terminal or CI with zero network access:</p>
      <div class="copy-row">
        <code>npx rls-check-cli</code>
        <button class="copy-btn" type="button" data-copy="npx rls-check-cli">Copy</button>
      </div>
    </div>

    <footer>
      Built by <a href="https://www.gaussianlabs.dev">Gaussian Labs</a> · <a href="/privacy">Privacy &amp; Security</a> · <a href="https://github.com/gaussian-labs/rls-check">GitHub</a>
    </footer>
  </main>
  ${COPY_SCRIPT}
</body>
</html>`;
}

export function renderPrivacyPage(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Privacy &amp; Security — rls-check</title>
  <style>${SHARED_CSS}</style>
</head>
<body>
  <div class="top-rule"></div>
  <main>
    <div class="eyebrow">rls-check · Last updated Dec 22, 2026</div>
    <h1>Privacy &amp; Security Model</h1>
    <p class="lede">Designed so small teams and security-conscious engineers can use the GitHub App or MCP connector without hesitation.</p>

    <div class="card">
      <h2>GitHub App — what we read (and never store)</h2>
      <ul>
        <li>When a PR touches <code>.sql</code> migrations, <code>rls.toml</code>, or <code>rls.contract.json</code>, we fetch only those files (never your app source code).</li>
        <li>Migrations run ephemerally in memory inside an isolated Postgres WASM worker thread with a hard 3s SQL timeout and 15s worker kill timer.</li>
        <li><strong>We never persist your SQL, schema, or PR diffs</strong> to disk or any database, and we never send your code to LLMs or third-party APIs.</li>
        <li><strong>We never ask for database credentials</strong> or <code>Contents: Write</code> permissions.</li>
      </ul>
    </div>

    <div class="card">
      <h2>Hosted MCP endpoint (<code>/mcp</code>)</h2>
      <ul>
        <li>Stateless Streamable HTTP endpoint for ChatGPT, Claude, Cursor, and Windsurf connectors.</li>
        <li>Accepts inline SQL migrations or metadata-only schema snapshots (never DB credentials or user rows).</li>
        <li>Rate-limited per IP (15 tool calls/minute). Request bodies are processed strictly in memory and discarded immediately after responding.</li>
        <li>Standard Cloud Run operational logs record HTTP status and latency only — never SQL payloads.</li>
      </ul>
    </div>

    <div class="card">
      <h2>Self-hosting &amp; contact</h2>
      <p style="color:var(--muted)">The entire engine is MIT-licensed at <a href="https://github.com/gaussian-labs/rls-check">github.com/gaussian-labs/rls-check</a>. Regulated teams can run it purely offline in CI via <a href="https://github.com/gaussian-labs/rls-check/blob/main/action.yml"><code>action.yml</code></a> or <code>npx rls-check-cli mcp</code>.</p>
      <p style="color:var(--muted)">Questions or security disclosures: <a href="mailto:bright@gaussianlabs.dev">bright@gaussianlabs.dev</a></p>
    </div>

    <footer>
      <a href="/">← Back to rls-check</a> · <a href="https://www.gaussianlabs.dev">Gaussian Labs</a>
    </footer>
  </main>
</body>
</html>`;
}

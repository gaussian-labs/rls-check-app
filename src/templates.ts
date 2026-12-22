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
    default:
      return "An access-control check detected a potential data exposure.";
  }
}

export function renderPrComment(results: WorkerOutput[]): {
  conclusion: "success" | "failure";
  title: string;
  body: string;
} {
  const totalIssues = results.reduce((sum, r) => sum + r.unacceptedFindings.length, 0);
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
      `Replayed **${results.length}** migration root(s) in-memory (**${totalTables}** table(s), **${totalProbes}** probes, **${totalMs}ms**). No new Row-Level Security leaks or privilege widenings found.`
    );
  } else {
    lines.push(`### 🚨 rls-check blocked: ${totalIssues} issue(s), ${totalWidenings} privilege widening(s)`);
    lines.push(
      `Replayed in-memory via PGlite WASM (**${totalTables}** table(s), **${totalProbes}** probes, **${totalMs}ms**). Fix the items below before merging:`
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
      lines.push("");
      lines.push("| Severity | Rule | Target | Location |");
      lines.push("| :--- | :--- | :--- | :--- |");
      for (const f of res.unacceptedFindings) {
        lines.push(
          `| **${escapeMd(f.severity)}** | \`${escapeMd(f.ruleId)}\` | \`${escapeMd(f.table)}\` | \`${escapeMd(f.file)}:${f.line}\` |`
        );
      }

      lines.push("");
      lines.push("<details>");
      lines.push("<summary><strong>Why these matter &amp; exact fixes</strong></summary>");
      lines.push("");
      for (const f of res.unacceptedFindings) {
        lines.push(`**\`${escapeMd(f.ruleId)}\` on \`${escapeMd(f.table)}\`** (\`${escapeMd(f.file)}:${f.line}\`)`);
        lines.push(`- *Why it matters:* ${renderSafeProse(plainEnglishWhy(f.ruleId))}`);
        lines.push(`- *Proof:* ${renderSafeProse(f.counterexample)}`);
        if (f.verifiedPatch) {
          lines.push(`- *Verified SQL fix (proven inside PGlite \`SAVEPOINT\`):*`);
          lines.push("```sql");
          lines.push(f.verifiedPatch);
          lines.push("```");
        } else {
          lines.push(`- *Fix:* ${renderSafeProse(f.help)}`);
          const sql = extractSqlSnippet(f.help);
          if (sql) {
            lines.push("```sql");
            lines.push(sql);
            lines.push("```");
          }
        }
        lines.push("");
      }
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
      lines.push("Run `npx rls-check contract --write` to update your baseline.");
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

  lines.push("");
  lines.push(
    `<sub>Checked ephemerally in memory by <a href="https://www.gaussianlabs.dev/rls-check">rls-check</a> (MIT) · Zero SQL stored · Zero DB creds needed</sub>`
  );

  const title = failed
    ? `${totalIssues} RLS issue(s), ${totalWidenings} widening(s) found`
    : `No new RLS leaks (${totalTables} tables verified)`;

  return {
    conclusion: failed ? "failure" : "success",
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
  footer { font-size: 13px; color: var(--muted); margin-top: 40px; border-top: 1px solid var(--rule); padding-top: 20px; }
  footer a { color: var(--ink); }
`;

export function renderLandingPage(installUrl = "https://github.com/apps/rls-check"): string {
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
    <div class="eyebrow">Gaussian Labs · Open-Source Postgres Security</div>
    <h1>Catch Supabase RLS leaks before they merge.</h1>
    <p class="lede">
      Zero-config GitHub App powered by PGlite WASM. Replays your SQL migrations in memory, seeds two synthetic tenants, and proves whether one customer can read or edit another customer’s data — with exact one-line fixes right on your PR.
    </p>
    <div class="cta-row">
      <a class="btn btn-primary" href="${escapeHtmlAttr(safeHttpsUrl(installUrl))}">Install GitHub App (Free)</a>
      <a class="btn btn-secondary" href="https://github.com/gaussian-labs/rls-check">View MIT Source</a>
      <a class="btn btn-secondary" href="/privacy">Privacy &amp; Security</a>
    </div>

    <div class="card">
      <div class="pr-mock">
        <div class="pr-mock-head">🚨 rls-check blocked: 2 issues, 1 privilege widening</div>
        <p style="color:#5a6b82;margin-bottom:10px">Replayed in-memory via PGlite WASM (<strong>14</strong> tables, <strong>48</strong> probes, <strong>812ms</strong>).</p>
        <ul style="color:#173462">
          <li><strong>CRITICAL</strong> <code>RLS-007</code> on <code>public.admin_summary</code> — view lacks <code>security_invoker = true</code>. Fix: <code>ALTER VIEW public.admin_summary SET (security_invoker = true);</code></li>
          <li><strong>CRITICAL</strong> <code>RLS-010</code> on <code>public.profiles</code> — policy trusts self-editable <code>user_metadata</code> instead of <code>app_metadata</code>.</li>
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
        <span class="badge">Argus-Style</span>
        <h2 style="margin-top:10px">Access contracts</h2>
        <p style="color:var(--muted)">Auto-derives <code>rls.contract.json</code> so PRs only fail on <em>new</em> privilege widenings — zero alert fatigue on legacy debt.</p>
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
      <h2>Prefer running offline?</h2>
      <p style="color:var(--muted)">Your team can always run the exact same MIT engine locally or in GitHub Actions with zero network access:</p>
      <p><code>npx github:gaussian-labs/rls-check</code></p>
    </div>

    <footer>
      Built by <a href="https://www.gaussianlabs.dev">Gaussian Labs</a> · <a href="/privacy">Privacy &amp; Security</a> · <a href="https://github.com/gaussian-labs/rls-check">GitHub</a>
    </footer>
  </main>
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
    <div class="eyebrow">rls-check GitHub App</div>
    <h1>Privacy &amp; Security Model</h1>
    <p class="lede">Designed so small teams and security-conscious engineers can install it on private Supabase repos without hesitation.</p>

    <div class="card">
      <h2>What we read (and never store)</h2>
      <ul>
        <li>When a pull request touches <code>.sql</code> migration files, <code>rls.toml</code>, or <code>rls.contract.json</code>, we fetch only those files via the GitHub Git Trees API.</li>
        <li>Migrations are replayed ephemerally in memory inside an isolated PGlite WASM worker thread with a hard 3s SQL timeout and 8s worker kill timer.</li>
        <li><strong>We never persist your SQL, schema, or PR diffs</strong> to disk or any database, and we never send your code to LLMs or third-party APIs.</li>
        <li><strong>We never ask for database credentials</strong> or <code>Contents: Write</code> permissions.</li>
      </ul>
    </div>

    <div class="card">
      <h2>Self-hosting &amp; contact</h2>
      <p style="color:var(--muted)">The entire engine is MIT-licensed at <a href="https://github.com/gaussian-labs/rls-check">github.com/gaussian-labs/rls-check</a>. Regulated teams can run it purely offline inside their own CI runner using <code>action.yml</code>.</p>
      <p style="color:var(--muted)">Questions or security disclosures: <a href="mailto:bright@gaussianlabs.dev">bright@gaussianlabs.dev</a></p>
    </div>

    <footer>
      <a href="/">← Back to rls-check</a> · <a href="https://www.gaussianlabs.dev">Gaussian Labs</a>
    </footer>
  </main>
</body>
</html>`;
}

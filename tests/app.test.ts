import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync } from "node:crypto";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { createAppJwt, verifyWebhookSignature } from "../src/crypto.js";
import { discoverMigrationRoots, GitHubClient, isRelevantFilePath, PR_COMMENT_MARKER } from "../src/github.js";
import { WorkerPool } from "../src/pool.js";
import { checkPreFetchLimits, createServer, rootTouchedByFiles, sanitizeControlChars } from "../src/server.js";
import { renderLandingPage, renderPrivacyPage, renderPrComment } from "../src/templates.js";

test("verifyWebhookSignature validates HMAC timing-safely and createAppJwt signs RS256", () => {
  const secret = "top-secret-webhook";
  const body = Buffer.from(JSON.stringify({ hello: "world" }));
  const goodSig = "sha256=" + createHmac("sha256", secret).update(body).digest("hex");

  assert.equal(verifyWebhookSignature(body, goodSig, secret), true);
  assert.equal(verifyWebhookSignature(body, "sha256=deadbeef", secret), false);
  assert.equal(verifyWebhookSignature(body, undefined, secret), false);
  assert.equal(verifyWebhookSignature(Buffer.from("tampered"), goodSig, secret), false);

  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwt = createAppJwt("12345", privateKey.export({ type: "pkcs1", format: "pem" }).toString());
  assert.equal(jwt.split(".").length, 3);
});

test("isRelevantFilePath and discoverMigrationRoots handle monorepos and ignore vendored dirs", () => {
  assert.equal(isRelevantFilePath("README.md"), false);
  assert.equal(isRelevantFilePath("src/index.ts"), false);
  assert.equal(isRelevantFilePath("supabase/migrations/001.sql"), true);
  assert.equal(isRelevantFilePath("apps/web/supabase/migrations/002.sql"), true);
  assert.equal(isRelevantFilePath("apps/web/rls.contract.json"), true);
  assert.equal(isRelevantFilePath("rls.toml"), true);

  const roots = discoverMigrationRoots([
    { path: "apps/web/supabase/migrations/0001_init.sql", type: "blob", sha: "a1" },
    { path: "apps/web/rls.toml", type: "blob", sha: "t1" },
    { path: "apps/web/rls.contract.json", type: "blob", sha: "c1" },
    { path: "apps/api/migrations/0001_api.sql", type: "blob", sha: "a2" },
    { path: "node_modules/pkg/migrations/ignore.sql", type: "blob", sha: "i1" },
  ]);

  assert.equal(roots.length, 2);
  assert.equal(roots[0].dir, "apps/api/migrations");
  assert.equal(roots[0].rlsToml, undefined);
  assert.equal(roots[1].dir, "apps/web/supabase/migrations");
  assert.equal(roots[1].rlsToml?.sha, "t1");
  assert.equal(roots[1].contractJson?.sha, "c1");
});

test("WorkerPool runs rls-check in isolated worker and renders escaped, dev-friendly PR comment", async () => {
  const pool = new WorkerPool(1, 4, 15_000);
  const out = await pool.run({
    migrationDir: "supabase/migrations",
    files: [
      {
        rel: "supabase/migrations/0001_init.sql",
        content: `
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  amount integer NOT NULL
);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
CREATE POLICY inv_bad ON public.invoices FOR ALL USING (true) WITH CHECK (true);
CREATE VIEW public.invoices_summary AS SELECT id, amount FROM public.invoices;
`,
      },
    ],
  });

  assert.equal(out.ok, true);
  assert.ok(out.unacceptedFindings.some((f) => f.ruleId === "RLS-003"));
  assert.ok(out.unacceptedFindings.some((f) => f.ruleId === "RLS-007"));

  const rendered = renderPrComment([out]);
  assert.equal(rendered.conclusion, "neutral");
  assert.match(rendered.body, /Why these matter/);
  assert.match(rendered.body, /rls\.contract\.json/);
  assert.match(rendered.body, /security_invoker = true/);
  assert.match(rendered.body, /https:\/\/mcp\.gaussianlabs\.dev/);

  // Once a baseline contract exists, findings hard-fail the PR check.
  const baselined = renderPrComment([{ ...out, hasBaseContract: true }]);
  assert.equal(baselined.conclusion, "failure");

  // Ensure landing and privacy HTML render cleanly
  assert.match(renderLandingPage(), /Catch Supabase RLS leaks before they merge/);
  assert.match(renderPrivacyPage(), /never persist your SQL/);
});

test("HTTP server serves landing, privacy, healthz, rejects bad HMAC, and accepts valid HMAC", async () => {
  const secret = "webhook-test-secret";
  const server = createServer({
    appId: "1",
    privateKeyPem: "",
    webhookSecret: secret,
    installUrl: "https://github.com/apps/rls-check",
    port: 0,
  });

  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;

  try {
    const rHome = await fetch(`${base}/`);
    assert.equal(rHome.status, 200);
    assert.match(await rHome.text(), /rls-check/);

    const rPriv = await fetch(`${base}/privacy`);
    assert.equal(rPriv.status, 200);
    assert.match(await rPriv.text(), /Privacy &amp; Security Model/);

    const rHealth = await fetch(`${base}/healthz`);
    assert.equal(rHealth.status, 200);

    const payload = JSON.stringify({ action: "closed" });
    const badRes = await fetch(`${base}/webhooks/github`, {
      method: "POST",
      headers: { "x-hub-signature-256": "sha256=bad", "x-github-event": "ping" },
      body: payload,
    });
    assert.equal(badRes.status, 401);

    const goodSig = "sha256=" + createHmac("sha256", secret).update(payload).digest("hex");
    const okRes = await fetch(`${base}/webhooks/github`, {
      method: "POST",
      headers: {
        "x-hub-signature-256": goodSig,
        "x-github-event": "ping",
        "x-github-delivery": "delivery-abc-123",
      },
      body: payload,
    });
    assert.equal(okRes.status, 202);

    // Duplicate delivery ID must be short-circuited cleanly
    const dupRes = await fetch(`${base}/webhooks/github`, {
      method: "POST",
      headers: {
        "x-hub-signature-256": goodSig,
        "x-github-event": "ping",
        "x-github-delivery": "delivery-abc-123",
      },
      body: payload,
    });
    assert.equal(dupRes.status, 200);
    const dupJson = (await dupRes.json()) as { duplicate?: boolean };
    assert.equal(dupJson.duplicate, true);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("reliability: pre-fetch caps, monorepo root scoping, control-char sanitization, and >500 comment pagination", async () => {
  // Pre-fetch caps reject oversized single blob and oversized total
  assert.throws(() => checkPreFetchLimits([{ path: "a.sql", size: 2 * 1024 * 1024 }]), /single-file cap/);
  assert.throws(
    () =>
      checkPreFetchLimits(
        Array.from({ length: 6 }, (_, i) => ({ path: `m${i}.sql`, size: 950 * 1024 }))
      ),
    /Total migration SQL exceeds cap/
  );
  assert.doesNotThrow(() => checkPreFetchLimits([{ path: "001.sql", size: 1024 }]));

  // Root supabase/migrations must NOT trigger when only apps/other/migrations/001.sql changed
  assert.equal(rootTouchedByFiles("supabase/migrations", ["apps/other/migrations/001.sql"]), false);
  assert.equal(rootTouchedByFiles("supabase/migrations", ["supabase/migrations/001.sql"]), true);
  assert.equal(rootTouchedByFiles("supabase/migrations", ["rls.toml"]), true);
  assert.equal(rootTouchedByFiles("apps/web/supabase/migrations", ["apps/web/rls.contract.json"]), true);
  assert.equal(rootTouchedByFiles("apps/web/supabase/migrations", ["apps/api/migrations/001.sql"]), false);

  // Control characters stripped cleanly
  assert.equal(sanitizeControlChars("boom\r\n\tline\u0000two"), "boom line two");

  // upsertPrComment paginates past 500 comments and PATCHes existing comment on page 6
  const calls: Array<{ method: string; url: string; body?: string }> = [];
  const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method || "GET";
    calls.push({ method, url, body: init?.body ? String(init.body) : undefined });

    if (method === "GET" && url.includes("/comments?")) {
      const m = url.match(/page=(\d+)/);
      const page = Number(m?.[1] || 1);
      if (page < 6) {
        return new Response(
          JSON.stringify(Array.from({ length: 100 }, (_, i) => ({ id: page * 1000 + i, body: "noise" }))),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify([{ id: 99999, body: `${PR_COMMENT_MARKER}\nold` }]), { status: 200 });
    }
    return new Response(JSON.stringify({ id: 99999 }), { status: 200 });
  }) as typeof fetch;

  const gh = new GitHubClient("tok", mockFetch, 2_000);
  await gh.upsertPrComment("org", "repo", 1, "new report");
  assert.ok(calls.some((c) => c.method === "PATCH" && c.url.endsWith("/issues/comments/99999")));
  assert.ok(!calls.some((c) => c.method === "POST"));

  // createCheckRun truncates oversized summary safely under 65 KB
  await gh.createCheckRun("org", "repo", "sha123", "failure", "t", "x".repeat(80_000));
  const checkCall = calls.find((c) => c.method === "POST" && c.url.endsWith("/check-runs"));
  assert.ok(checkCall?.body);
  const parsedCheck = JSON.parse(checkCall.body) as { output: { summary: string } };
  assert.ok(parsedCheck.output.summary.length < 65_000);

  // getBlobText enforces decoded byte cap
  const bigBlobFetch = (async () =>
    new Response(
      JSON.stringify({ encoding: "base64", content: Buffer.alloc(2048, "a").toString("base64") }),
      { status: 200 }
    )) as typeof fetch;
  const ghBig = new GitHubClient("tok", bigBlobFetch, 2_000);
  await assert.rejects(() => ghBig.getBlobText("o", "r", "sha", 1024), /exceeds max allowed size/);
});

test("remote Streamable HTTP /mcp handles CORS, initialize, tools/list, get_snapshot_sql, and check_rls_sql", async () => {
  const server = createServer({
    appId: "12345",
    privateKeyPem: "unused",
    webhookSecret: "whsec",
    installUrl: "https://github.com/apps/rls-check",
    port: 0,
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address() as AddressInfo;
  const mcpUrl = `http://127.0.0.1:${addr.port}/mcp`;

  try {
    const optRes = await fetch(mcpUrl, { method: "OPTIONS" });
    assert.equal(optRes.status, 204);
    assert.equal(optRes.headers.get("access-control-allow-origin"), "*");

    const getRes = await fetch(mcpUrl, { method: "GET" });
    assert.equal(getRes.status, 405);

    const initRes = await fetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(initRes.status, 200);
    const initJson = (await initRes.json()) as { result: { serverInfo: { name: string } } };
    assert.equal(initJson.result.serverInfo.name, "rls-check");

    const listRes = await fetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    const listJson = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
    assert.deepEqual(
      listJson.result.tools.map((t) => t.name),
      ["check_rls_sql", "check_rls_snapshot", "get_snapshot_sql"]
    );

    const snapRes = await fetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "get_snapshot_sql", arguments: {} } }),
    });
    const snapJson = (await snapRes.json()) as { result: { content: Array<{ text: string }> } };
    assert.ok(snapJson.result.content[0].text.includes("pg_policies"));

    const chkRes = await fetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "check_rls_sql",
          arguments: {
            sql: "CREATE TABLE public.mcp_http_notes (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL, body text NOT NULL);",
          },
        },
      }),
    });
    const chkJson = (await chkRes.json()) as { result: { content: Array<{ text: string }> } };
    const payload = JSON.parse(chkJson.result.content[0].text) as {
      replayStatus: string;
      findings: Array<{ ruleId: string; verifiedPatch?: string }>;
    };
    assert.equal(payload.replayStatus, "complete");
    assert.ok(payload.findings.some((f) => f.ruleId === "RLS-001" && Boolean(f.verifiedPatch)));

    // Oversize payload (>512 KB) returns HTTP 413 cleanly without hanging/resetting
    const bigRes = await fetch(mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "a".repeat(600 * 1024),
    });
    assert.equal(bigRes.status, 413);
    const bigJson = (await bigRes.json()) as { error?: { message?: string } };
    assert.equal(bigJson.error?.message, "Payload too large");
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

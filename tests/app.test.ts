import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync } from "node:crypto";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { createAppJwt, verifyWebhookSignature } from "../src/crypto.js";
import { discoverMigrationRoots, isRelevantFilePath } from "../src/github.js";
import { WorkerPool } from "../src/pool.js";
import { createServer } from "../src/server.js";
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
  assert.equal(rendered.conclusion, "failure");
  assert.match(rendered.body, /Why these matter/);
  assert.match(rendered.body, /rls\.contract\.json/);
  assert.match(rendered.body, /security_invoker = true/);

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
      headers: { "x-hub-signature-256": goodSig, "x-github-event": "ping" },
      body: payload,
    });
    assert.equal(okRes.status, 202);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

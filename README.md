# rls-check-app

Zero-config 1-click GitHub App for Postgres & Supabase Row-Level Security (RLS), powered by [`rls-check`](https://github.com/gaussian-labs/rls-check) (PGlite WASM).

## Features
- **Zero config:** Auto-detects `supabase/migrations`, `migrations`, and monorepo `apps/*/supabase/migrations` via the Git Trees API.
- **Fast-path skipping:** Ignores PRs that don't touch `.sql` migrations, `rls.toml`, or `rls.contract.json`.
- **Hardened multi-tenant execution:** Timing-safe `X-Hub-Signature-256` HMAC verification, isolated `worker_threads` with a `10s` kill timer, concurrency cap (`2`), and `SET statement_timeout = '3000ms'` re-asserted inside PGlite.
- **Clean dev/SME UX:** Single idempotent PR comment (`<!-- rls-check-report -->`) with plain-English explanations, expandable copy-paste SQL fixes, and a 10-second `rls.contract.json` onboarding tip.
- **Built-in landing & privacy pages:** `GET /` and `GET /privacy` with zero external CDN dependencies.

## Required GitHub App Permissions (Minimal)
- **Contents:** Read
- **Pull requests:** Read & Write
- **Checks:** Write
- **Events:** `pull_request`

## Environment Variables
```bash
GITHUB_APP_ID=...
GITHUB_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"
GITHUB_WEBHOOK_SECRET=...
GITHUB_INSTALL_URL=https://github.com/apps/rls-check
PORT=3000
```

## Deploy (Free Tier)
Deploy to Render, Fly.io, or Railway (`npm install && npm run build && npm start`). Before deploying externally, update `"rls-check"` in `package.json` from `"file:../rls-check"` to `"github:gaussian-labs/rls-check#main"`.

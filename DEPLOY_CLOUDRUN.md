# Deploy `rls-check-app` to Google Cloud Run

## Prerequisites
- `gcloud` CLI authenticated against your GCP project
- GitHub App created at `https://github.com/organizations/gaussian-labs/settings/apps/new` with:
  - **Permissions:** `Contents: Read`, `Pull requests: Read & Write`, `Checks: Write`
  - **Events:** `pull_request`
  - Private key downloaded (`.pem`) and webhook secret generated (`openssl rand -hex 32`)

## Deploy

Run from `rls-check-app/`:

```bash
gcloud run deploy rls-check-app \
  --source . \
  --region us-central1 \
  --platform managed \
  --allow-unauthenticated \
  --memory 1Gi \
  --cpu 1 \
  --max-instances 2 \
  --no-cpu-throttling \
  --set-env-vars "GITHUB_APP_ID=<APP_ID>,GITHUB_INSTALL_URL=https://github.com/apps/rls-check,WAIT_FOR_WEBHOOK=false"
```

Store secrets in Secret Manager and mount them (recommended over inline env vars):
- `GITHUB_PRIVATE_KEY` (your `.pem` file contents)
- `GITHUB_WEBHOOK_SECRET` (your webhook HMAC secret)

*(If you deploy with default Cloud Run CPU throttling instead of `--no-cpu-throttling`, leave `WAIT_FOR_WEBHOOK=true` so the server finishes checking the PR before sending HTTP `200`.)*

## Wire GitHub Webhook
1. Copy the Cloud Run service URL (`https://rls-check-app-xxxxx-uc.a.run.app`).
2. Set your GitHub App **Webhook URL** to `https://<service-url>/webhooks/github`.
3. Verify `https://<service-url>/healthz` returns `{"ok":true}` and `/` loads the landing page.

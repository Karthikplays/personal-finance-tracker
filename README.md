# PulseBudget

A browser-based personal finance tracker for managing monthly cash flow, transactions, savings goals, spending limits, and subscriptions. Data is stored locally by default and can be synced to this private repository after the GitHub App and Worker are configured. Use **Backup** to export a copy.

## Run locally

Open `index.html` in a browser. Charts load from Chart.js' CDN.

## Private repository sync

Transactions retain their `YYYY-MM-DD` dates. When connected, PulseBudget stores the app state and an update timestamp in `data/finance.json`, committing changes to `main`. The Cloudflare Worker authenticates with a GitHub App; its OAuth token is held only in an encrypted, `HttpOnly` cookie and never exposed to page JavaScript. The Worker refuses to sync unless the repository is private and the signed-in user has write access.

**Keep this repository private.** Finance data is retained in Git history. `_config.yml` excludes the data and Worker source from the public Pages output.

### Configure the sync service

1. Create a GitHub App with a callback URL of `https://<worker-name>.<your-account>.workers.dev/auth/callback`, enable user authorization, and grant **Contents: Read and write**. Install it only on `Karthikplays/personal-finance-tracker`.
2. Deploy the Worker from the repository root with `npx wrangler deploy`.
3. Add the App's client ID and client secret and a fresh 32-byte session key as Worker secrets:

   ```sh
   npx wrangler secret put GITHUB_APP_CLIENT_ID
   npx wrangler secret put GITHUB_APP_CLIENT_SECRET
   openssl rand -base64 32
   npx wrangler secret put SESSION_ENCRYPTION_KEY
   ```

   Paste the generated key when prompted for `SESSION_ENCRYPTION_KEY`.
4. Set the GitHub App's callback URL to the deployed Worker URL plus `/auth/callback`.
5. Set `API_BASE_URL` in `index.html` to the Worker URL, then redeploy the Pages site.
6. Choose **Connect GitHub** in PulseBudget. Each saved change writes a dated commit to `main`; the app also keeps a local browser copy.

The Worker accepts only requests from this Pages origin and validates transaction dates before writing. GitHub Pages still uses its GitHub-managed branch deployment; its successful build currently reports a Node.js 20 deprecation warning for the bundled `actions/upload-artifact@v4`, which is not stored in this repository.

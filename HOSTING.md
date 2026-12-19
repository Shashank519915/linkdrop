# Hosting LinkDrop on Render

LinkDrop is already shaped for Render: it listens on `0.0.0.0` and reads `PORT` (Render's default is `10000`), it has a `/health` endpoint, it has no dependencies to install, and it expects TLS to be terminated in front of it (Render does this at its edge, which is also why the session cookie gets its `Secure` flag). You do not need the CLI; everything below is done in the browser.

## Pick an instance type first

| | Free | Paid (Starter or above) |
|---|---|---|
| Always on | No. Spins down after 15 minutes without inbound traffic; the next request waits about a minute | Yes |
| Good for | Trying it out, occasional small files | A downloader you actually rely on |
| Large or slow transfers | Not recommended | Yes |

Two more things to know before choosing:

- **Response time limit:** Render documents that web service HTTP responses can run for up to **100 minutes**. A 2 GB file on a slow connection can still outlast that, so it is a ceiling, not a guarantee.
- **Outbound bandwidth is metered.** Every byte LinkDrop sends to your browser counts. A Hobby workspace includes **5 GB per month**, shared across all services. Past that, Render bills the extra per GB if you have a payment method, or suspends free services for the rest of the month if you do not. Bytes LinkDrop pulls *from* the source are inbound and are not part of this. Check Render's pricing page for the current per-GB rate before downloading anything big.

I could not find Render documentation saying whether a long, in-progress streamed download counts as activity for the free plan's idle timer, so do not rely on the free plan for large files.

## 1. Put the code on GitHub

The repo only needs these files at its root: `server.mjs`, `package.json`, `public/index.html`, plus the docs. Render deploys from a Git repository (or a prebuilt Docker image); it does not accept a ZIP upload.

Public or private both work. The repo contains no secrets, because the password and session secret live only in Render's environment settings. A private repo is still reasonable for a personal tool; if you use one, you connect your GitHub account to Render in step 2.

## 2. Create the Web Service

1. Sign in at https://render.com.
2. Choose **New** → **Web Service**.
3. Select your `linkdrop` repository (connect GitHub if prompted), or paste its URL if it is public.
4. Fill in the form:
   - **Name:** `linkdrop`
   - **Region:** pick the one closest to you (Singapore is the nearest for India). The region is chosen when the service is created, so decide now.
   - **Branch:** `main`
   - **Runtime:** Node
   - **Build Command:** `npm install` (there are no dependencies and no lockfile, so do not use `npm ci`)
   - **Start Command:** `npm start`
   - **Instance type:** see the table above.
5. Open the **Advanced** section and set:
   - **Environment variables** (next section)
   - **Health Check Path:** `/health`
6. Click **Create Web Service** and wait for the first deploy.
7. Open the `onrender.com` URL. You should see the LinkDrop page with a **Private access** password prompt.

### Environment variables

| Key | Value |
|---|---|
| `NODE_ENV` | `production` |
| `ACCESS_PASSWORD` | A strong password, at least 12 characters |
| `SESSION_SECRET` | A random string, at least 32 characters, different from the password. For example, run `openssl rand -hex 32` or use a password manager |

In production the app refuses to start if either secret is missing or too short, and the deploy log will say so. Keep `SESSION_SECRET` stable: changing it signs everyone out, which is the only side effect.

The `package.json` declares Node 20 or newer. Check the build log shows Node 20 or later; if it does not, add an environment variable `NODE_VERSION` set to `22`.

## Optional: deploy from a Blueprint

If you prefer configuration as code, add this as `render.yaml` at the repo root and create the service with **New** → **Blueprint**. Change `plan` to `free` if you want the free instance.

```yaml
services:
  - type: web
    name: linkdrop
    runtime: node
    plan: starter
    buildCommand: npm install
    startCommand: npm start
    healthCheckPath: /health
    envVars:
      - key: NODE_ENV
        value: production
      - key: ACCESS_PASSWORD
        sync: false          # Render asks you for this value when you create the service
      - key: SESSION_SECRET
        generateValue: true  # Render generates a random value
```

## 3. Test before relying on it

1. Visit `https://<your-service>.onrender.com/health`. You should see `{"ok":true}`.
2. Open the main page, unlock it, and check a small direct file link (an MP4 or ZIP). The result card should show the name, size and whether resume is supported.
3. Download it and confirm the file opens.
4. Try a larger file and keep the browser open until it finishes.
5. Test on iPhone Safari and Android Chrome. On iPhone, choose **Save to Files** if prompted.
6. Open the service's **Metrics** page in Render and look at outbound bandwidth after a big transfer.

## 4. Updating the app

Commit changes to the connected branch and Render redeploys automatically. Two cautions:

- **A redeploy or restart ends any download in progress.** LinkDrop stops accepting new work on shutdown and gives running transfers a short grace period (20 seconds), but a long download will not survive. If you often run big transfers, turn **Auto-Deploy** off in the service settings and deploy manually when nothing is downloading.
- Changing an environment variable also triggers a restart.

## Things specific to this app on Render

- **Lockout counter.** Repeated wrong passwords from one address lock login for 15 minutes. The address comes from the last entry in `X-Forwarded-For`. Render puts Cloudflare and its own load balancers in front of your service, and the sources I found disagree on exactly how that header is built, so I could not confirm that entry is always the real visitor. The design is deliberately the safe way round: a visitor cannot dodge the lockout by sending a fake header. The worst case is that all visitors share one counter, so someone guessing wrongly could lock *you* out for 15 minutes. Restarting the service clears the counter, because it lives in memory.
- **Three downloads at a time.** `MAX_ACTIVE_DOWNLOADS` is 3. A fourth shows a "maximum number of downloads" message until one finishes or its browser tab is closed.
- **Idle upstream.** If a source stops sending data for 5 minutes, the transfer is cut and the browser's download fails or can be resumed, if the source supports byte ranges.
- **Only direct file links work.** Pages that need a login, HLS/DASH playlists and DRM streams are rejected by design.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Deploy fails with "No open ports detected" | The Start Command was changed. It must be `npm start`, and the app binds `0.0.0.0:$PORT` itself |
| Deploy log says "Production requires ACCESS_PASSWORD…" | A variable is missing, or `ACCESS_PASSWORD` is under 12 or `SESSION_SECRET` under 32 characters |
| Deploy never goes live | Health Check Path is not `/health` |
| First visit takes about a minute | Free instance waking from spin-down |
| Signed out unexpectedly | `SESSION_SECRET` changed, or the 12-hour session ended |
| "Too many attempts" | 10 wrong passwords; wait 15 minutes or restart the service |
| Download stops partway after a deploy | The restart ended it; start it again (it resumes if the source supports ranges) |
| "The source returned a webpage" | The link needs a login or has expired |

## Cost and responsibility

Relaying a 2 GB file uses roughly 2 GB of your outbound bandwidth allowance, plus a little protocol overhead. LinkDrop sets no file-size cap of its own, but your plan's bandwidth, the 100-minute response limit, your connection and the source server all still apply. Only download files you have permission to download.

## Render documentation

- Web services and port binding: https://render.com/docs/web-services
- Health checks: https://render.com/docs/health-checks
- Free instance limits: https://render.com/docs/free
- Outbound bandwidth: https://render.com/docs/outbound-bandwidth
- Response duration limit: https://render.com/articles/why-does-my-render-app-time-out-after-30-seconds

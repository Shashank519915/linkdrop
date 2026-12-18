# LinkDrop 2.0

A small, password-protected file-link relay. It streams bytes from a public HTTP(S) URL to the browser without buffering the whole file in browser memory.

## Requirements

- Node.js 20 or newer
- A hosting service that supports a long-running Node web process and streamed responses

## Run locally

```bash
npm start
```

Open http://localhost:3000. In local development, no password is required by default.

To test password protection locally:

```bash
ACCESS_PASSWORD='use-a-long-password' SESSION_SECRET='use-a-random-secret-at-least-32-characters-long' npm start
```

## Production environment variables

Set both values in the hosting dashboard:

- `NODE_ENV=production`
- `ACCESS_PASSWORD` — choose a strong password of at least 12 characters
- `SESSION_SECRET` — a random secret of at least 32 characters; keep it private and stable across deploys

The service listens on `process.env.PORT` and `0.0.0.0`.

## Included safeguards

- HTTP and HTTPS only; rejects embedded URL credentials.
- Blocks local/private/reserved IP destinations and validates every redirect.
- Pins DNS answers to the outbound socket to reduce DNS-rebinding/SSRF risk.
- Signed, HTTP-only, SameSite session cookie; Secure is enabled behind HTTPS.
- Login attempt throttling and a small concurrent-download limit.
- Separate upstream response-header and five-minute body-idle timeouts.
- Streams the upstream response; no full-file Blob or temporary server-side file.
- Forwards browser Range and If-Range headers and preserves upstream range/validator headers.
- Checks metadata with HEAD and falls back to a one-byte range request when useful metadata is missing.
- Rejects obvious HTML responses so login/error pages are not saved as video files.

## Important limitations

- No app-level file-size cap is configured. This is not a promise of unlimited downloads: the hosting provider's bandwidth, usage limits, process lifecycle, network stability, the source server, and the receiving device still matter.
- Resume depends on the source supporting byte ranges and the browser's download manager retrying with Range/If-Range. LinkDrop does not maintain a separate resumable-download database.
- HLS/DASH playlists, DRM-protected streams, and login-only links are not converted into downloadable media. Use a direct file URL.
- The server cannot reliably impersonate every browser or supply the original source-page cookies. Some CDNs may reject server-side requests even if the URL opens in a browser.
- The download is relayed through your hosting provider, so large transfers consume its outbound bandwidth and may incur charges.
- Use only for files you have permission to download.

## Deploy

See `HOSTING.md` for browser-based Railway deployment instructions. No CLI is required if you deploy through a private GitHub repository connected to Railway.

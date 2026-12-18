# Hosting LinkDrop without installing a CLI

## Recommendation: Render paid Web Service for longer transfers

After checking the current platform limits, I would choose **Render (paid Web Service)** over Railway for this particular downloader. Render documents an HTTP response limit of up to 100 minutes, while Railway documents a 15-minute request cap for ordinary HTTP streaming responses. A 1–2 GB file can take longer than 15 minutes on a slow connection, so Railway may cut off a transfer that is otherwise working. Neither provider guarantees an unlimited transfer; the source, client connection, and plan/network policies still apply.

Render's free web services spin down after inactivity, so use a paid always-on instance if you want a dependable personal downloader. Render dashboard deployment is browser-based, but the code source still needs to be a Git repository or a prebuilt Docker image; it is not a direct ZIP upload.

### 1. Create a private repository in GitHub (all in the browser)

1. Sign in at https://github.com.
2. Click **New repository**.
3. Name it `linkdrop` and select **Private**.
4. Create the repository.
5. On the empty repository page, choose **uploading an existing file**.
6. Open the unzipped `linkdrop-v2` folder on your computer and drag its contents (the `public` folder, `server.mjs`, `package.json`, `README.md`, and `HOSTING.md`) into GitHub's upload area. Upload the `public` folder and its `index.html` together with the root files.
7. Commit the upload. Keep the repository private.

### 2. Deploy on Render

1. Open https://render.com and sign in.
2. In the dashboard, choose **New** → **Web Service**.
3. Connect your GitHub account and select the private `linkdrop` repository.
4. Set the service name to `linkdrop` and choose a region reasonably close to you (for example, Singapore if available and suitable).
5. Confirm the runtime is **Node**. Set the build command to `npm install` and the start command to `npm start`.
6. Choose a paid, always-on instance rather than the free instance for long transfers. Check the current plan, bandwidth/usage pricing, and limits before confirming.
7. Under **Environment**, add:
   - `NODE_ENV` = `production`
   - `ACCESS_PASSWORD` = a strong password of at least 12 characters
   - `SESSION_SECRET` = a long random secret (at least 32 characters). Generate it with a password manager; do not reuse your login password.
8. Create the Web Service and wait for the first deployment to finish.
9. Open the generated `onrender.com` HTTPS URL. You should see LinkDrop and be asked for the access password.

### 3. Test before relying on it

1. Test a small direct MP4 or ZIP link.
2. Test a source that supports byte ranges and confirm the inspection reports range support.
3. Test a larger file while keeping the browser open until it finishes.
4. Test on iPhone Safari and Android Chrome. On iPhone, use the browser's download/share controls and choose **Save to Files** if prompted.
5. Check the service logs and usage after a large transfer.

### 4. Updating the app

Edit files on GitHub's website or upload the changed files, then commit. Render will redeploy from the connected branch.

## Do I need the CLI?

No. You can do the entire deployment in the browser using GitHub's file uploader and Render's dashboard. The CLI is just another way to upload a local folder directly. Railway also supports browser-based deployment from a GitHub repository; its documented local-directory deployment uses the Railway CLI.

## If you still prefer Railway

Railway is simple and its Hobby plan currently starts at $5/month, with the subscription counting toward resource usage. Its documented resource pricing lists network egress at $0.05/GB. However, Railway's documented HTTP request duration limit is 15 minutes for ordinary HTTP streaming responses. It may still work for smaller files or faster connections, but I would not make it the first choice for slow 1–2 GB downloads.

Railway browser deployment:

1. Create a private GitHub repository and upload the project files in the browser (same steps above).
2. In Railway, choose **New Project** → **Deploy from GitHub Repo**.
3. Connect GitHub and select the private repository.
4. Add the same three environment variables listed above.
5. Generate a public HTTPS domain in the service's networking settings.

## Important cost and transfer note

A 2 GB file download relayed through your host uses roughly 2 GB of outbound transfer, plus protocol overhead. LinkDrop has no app-level file-size ceiling, but that does not mean the hosting plan has unlimited bandwidth or that every transfer can run indefinitely. Compare current plan pricing, outbound transfer charges, response-duration limits, and usage caps before choosing. A very slow 2 GB transfer can still exceed even a 100-minute request window.

Platform documentation:
- Railway services and deployment sources: https://docs.railway.com/services
- Railway pricing: https://docs.railway.com/pricing
- Railway HTTP streaming request constraints: https://railway.com/guides/streaming-ai-responses
- Render web services: https://render.com/docs/web-services
- Render response duration: https://render.com/articles/why-does-my-render-app-time-out-after-30-seconds

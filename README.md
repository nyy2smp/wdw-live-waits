# WDW Live Waits

A phone-friendly web app that shows live Walt Disney World wait times, uses your live location to work out which park you're in and how far each ride is, and flags rides whose line is unusually short right now.

- **Live waits** from the free [ThemeParks.wiki API](https://themeparks.wiki/), refreshed every 5 minutes, whenever you reopen the app, or when you tap **Refresh**.
- **Live location** from your phone's GPS. Inside a park, you see only that park's unusually short lines plus walking times. Outside a park, you see unusually short lines from all four parks.
- **Unusually short** means the wait is 60% or less of the ride's all-time average and at least 15 minutes shorter. The averages come from Queue-Times and are stored in `index.html` (`AVG_RAW`).
- Installs on your Home Screen like an app. No build step, no server, no API key.

## Put it online with GitHub Pages (about 5 minutes)

1. Sign in at [github.com](https://github.com) (or make a free account).
2. Click **+** (top right) → **New repository**. Name it `wdw-live-waits`, set it to **Public** (free GitHub Pages needs a public repo), and click **Create repository**.
3. On the new repo's page, click **uploading an existing file**. Drag in every file from this folder (`index.html`, `manifest.webmanifest`, the three `icon-*.png` files and this `README.md`) and click **Commit changes**.
4. Go to **Settings → Pages**. Under **Build and deployment**, set **Source** to **Deploy from a branch**, pick **main** and **/ (root)**, then click **Save**.
5. Wait a minute or two and refresh that settings page. Your link appears at the top, like `https://YOUR-USERNAME.github.io/wdw-live-waits/`.

## Put it on your phone

1. Open your link in **Safari** on iPhone (or Chrome on Android).
2. When asked, tap **Allow** for location.
3. iPhone: tap **Share → Add to Home Screen**. Android: tap **⋮ → Add to Home screen**.

It now opens full screen from its own icon. If you turned location off by mistake: iPhone **Settings → Privacy & Security → Location Services → Safari Websites → While Using the App**.

## If the waits never load

Some data sources block requests that come straight from a web page. If you see "Couldn't load live waits" even with good signal, add a free relay:

1. Sign up at [Cloudflare Workers](https://workers.cloudflare.com/) (free), click **Create Worker**, paste this in, and deploy:

   ```js
   export default {
     async fetch(req) {
       const target = new URL(req.url).searchParams.get("url") || "";
       if (!target.startsWith("https://api.themeparks.wiki/")) return new Response("Not allowed", { status: 400 });
       const r = await fetch(target, { headers: { "User-Agent": "wdw-live-waits" } });
       return new Response(r.body, { status: r.status, headers: { "content-type": "application/json", "access-control-allow-origin": "*", "cache-control": "max-age=60" } });
     }
   };
   ```

2. In `index.html`, set `const PROXY = "https://YOUR-WORKER.workers.dev/?url=";` and commit the change on GitHub (open the file → pencil icon → edit → **Commit changes**).

## Tweaks

- **How often it refreshes:** `REFRESH_MS` in `index.html` (default 5 minutes).
- **What counts as unusually short:** search for `avg*.6` and `avg - x.w >= 15`.
- **Park boundaries:** each park in `PARKS` has a center and a radius `r` in kilometers.

Not affiliated with Disney. Waits are Disney's posted standby times and can change quickly.

## Ride alerts (optional)

`alerts-worker/worker.js` is a small Cloudflare Worker that checks waits every minute and sends push notifications for your alerts, even when the app is closed.

1. In Cloudflare, create a Worker, paste in `alerts-worker/worker.js`, and deploy.
2. Create a KV namespace and bind it to the Worker with the variable name `ALERTS`.
3. Add a cron trigger: `* * * * *` (every minute).
4. Put the Worker's URL in `ALERTS_API` near the top of `index.html`.

The Worker makes its own push keys on first run, so there are no secrets to copy. On iPhone, alerts only work from the Home Screen app (iOS 16.4 or newer).

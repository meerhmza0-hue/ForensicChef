# Hosting on Cloudflare Pages

ForensicChef is one static page. Nothing is uploaded: the page's Content
Security Policy blocks every network request, so the host only serves the file.

`npm run build:pages` builds the page and writes a `site/` folder:

- `site/index.html`: an unchanged copy of `dist/forensicchef.html`
- `site/_headers`: extra response headers (no framing, no sniffing, no referrer)

## Workers (Connect to Git under Workers)

`wrangler.jsonc` makes `npx wrangler deploy` run `npm run build:pages` and
serve `site/` as static assets, with no Worker script. The Worker name in
Cloudflare must be `forensicchef`.

## Settings in Cloudflare (Pages)

Workers & Pages > Create > **Pages** tab > Connect to Git > pick this repository.

| Setting | Value |
| --- | --- |
| Framework preset | None |
| Production branch | `main` |
| Build command | `npm run build:pages` |
| Build output directory | `site` |

Leave Cloudflare Web Analytics off. Its injected script would be blocked by the
page's policy anyway.

If the repository is not in the list, the Cloudflare GitHub app has not been
given access to it: on GitHub open Settings > Applications > Cloudflare Workers
and Pages > Configure, and add this repository.

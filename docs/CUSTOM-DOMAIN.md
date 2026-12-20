# Custom Domain — Step-by-Step

**Current live (no DNS needed):** `https://h4dh3s.pages.dev/` (Cloudflare Pages) and `https://h4dh3s.github.io/porto-BT/` (GitHub Pages).

To use a custom domain (e.g., `https://h4dh3s.dev`):

1. **Cloudflare Pages (Recommended):**
   - Go to **Workers & Pages -> `h4dh3s` -> Custom domains -> Set up a custom domain** and enter `h4dh3s.dev`.
   - Cloudflare automatically provisions DNS & SSL.

2. **GitHub Pages (Optional CNAME):**
   - Add a `CNAME` record targeting `h4dh3s.github.io` (or 4x `A` records: `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153`).
   - Add `public/CNAME` and set `SITE_URL=https://h4dh3s.dev`, `BASE_PATH=/`.

3. **Verify:** `dig h4dh3s.dev +short` and `curl -I https://h4dh3s.dev` -> `200`.

**Keep GitHub Pages source = GitHub Actions** (Settings → Pages → Source: GitHub Actions) — `.github/workflows/deploy.yml` handles deploys on `git push` to `main`.

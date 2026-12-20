import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

const isCloudflare =
  process.env.CF_PAGES === '1' ||
  process.env.WORKERS_CI === '1' ||
  process.env.DEPLOY_TARGET === 'cloudflare';
const isNetlify =
  process.env.NETLIFY === 'true' || process.env.DEPLOY_TARGET === 'netlify';
const isRootDeploy = isCloudflare || isNetlify;

const defaultSite = isRootDeploy
  ? 'https://h4dh3s.pages.dev'
  : 'https://h4dh3s.github.io';

export default defineConfig({
  site: process.env.SITE_URL || defaultSite,
  base: process.env.BASE_PATH || (isRootDeploy ? '/' : '/porto-BT/'),
  integrations: [sitemap()],
  server: { port: 4321 },
});

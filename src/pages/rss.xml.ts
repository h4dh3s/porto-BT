import type { APIRoute } from 'astro';
import { listedCases } from '../data/cases';
import { profile } from '../data/profile';

export const GET: APIRoute = ({ site }) => {
  const root = new URL(import.meta.env.BASE_URL, site ?? 'https://h4dh3s.pages.dev').toString();
  const items = listedCases
    .slice(0, 20)
    .map(
      (c) => `
    <item>
      <title><![CDATA[${c.codename}]]></title>
      <link>${root}cases/${c.id}/</link>
      <guid>${root}cases/${c.id}/</guid>
      <pubDate>${new Date(c.date + '-01').toUTCString()}</pubDate>
      <description><![CDATA[[${c.sourceLabel}] ${c.summary} — ${c.outcomeMetric}]]></description>
      <category>${c.track}</category>
    </item>`,
    )
    .join('\n');

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>${profile.name} — DFIR &amp; Security Engineering</title>
    <link>${root}</link>
    <description>Evidence-driven DFIR, detection engineering, and malware RE reports (${listedCases.length} cataloged entries, UTC-normalized).</description>
    <language>en-us</language>
    <atom:link href="${root}rss.xml" rel="self" type="application/rss+xml" />
    ${items}
  </channel>
</rss>`;

  return new Response(xml, {
    headers: { 'Content-Type': 'application/xml; charset=utf-8' },
  });
};

/**
 * Zero-dependency Markdown-to-HTML renderer and TOC extractor.
 * Designed for long DFIR/RE technical reports, tables, code blocks, and lists.
 */

import { withBase } from './url';

export interface TocItem {
  level: number;
  text: string;
  id: string;
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function escapeAttr(str: string): string {
  return escapeHtml(str).replace(/"/g, '&quot;');
}

function createSlugger() {
  const seen = new Map<string, number>();
  return (raw: string): string => {
    const clean = raw
      .replace(/`([^`]+)`/g, '$1')
      .replace(/\*\*([^*]+)\*\*/g, '$1')
      .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
      .toLowerCase()
      .replace(/[^a-z0-9\s-]/g, '')
      .trim()
      .replace(/\s+/g, '-') || 'section';
    const count = seen.get(clean) ?? 0;
    seen.set(clean, count + 1);
    return count === 0 ? clean : `${clean}-${count}`;
  };
}

function renderInline(raw: string, base = '/'): string {
  const codes: string[] = [];
  let text = escapeHtml(raw);

  // Protect inline code spans first
  text = text.replace(/`([^`]+)`/g, (_, code) => {
    const idx = codes.length;
    codes.push(`<code>${code}</code>`);
    return `\x00CODE${idx}\x00`;
  });

  // Inline images ![alt](url)
  text = text.replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, (_, alt, url) => {
    const isExternal = /^https?:\/\//i.test(url);
    const resolved = isExternal ? url : withBase(url, base);
    return `<img class="doc-inline-img" src="${escapeAttr(resolved)}" alt="${escapeAttr(alt)}" loading="lazy" />`;
  });

  // Links [label](url)
  text = text.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, url) => {
    const isExternal = /^https?:\/\//i.test(url);
    const resolved = isExternal ? url : withBase(url, base);
    return isExternal
      ? `<a href="${escapeAttr(resolved)}" target="_blank" rel="noopener">${label}</a>`
      : `<a href="${escapeAttr(resolved)}">${label}</a>`;
  });

  // Bold & italic
  text = text.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
  text = text.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, '$1<em>$2</em>');

  // Restore inline code
  return text.replace(/\x00CODE(\d+)\x00/g, (_, idx) => codes[Number(idx)] ?? '');
}

function isTableSeparator(line: string): boolean {
  const t = line.trim();
  return t.startsWith('|') && /^\|[\s:-]+(\|[\s:-]+)+\|?$/.test(t);
}

function splitTableRow(line: string): string[] {
  const t = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  return t.split('|').map((cell) => cell.trim());
}

export function extractTitle(md: string): string | null {
  const lines = md.replace(/\r\n?/g, '\n').split('\n');
  let inFence = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith('```')) {
      inFence = !inFence;
      continue;
    }
    if (!inFence && /^#\s+(.+)$/.test(trimmed)) {
      return trimmed.replace(/^#\s+/, '').trim();
    }
  }
  return null;
}

export function extractToc(md: string): TocItem[] {
  const lines = md.replace(/\r\n?/g, '\n').split('\n');
  const slugger = createSlugger();
  const toc: TocItem[] = [];
  let inFence = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith('```')) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    const m = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (!m) continue;
    const level = m[1].length;
    const rawText = m[2].replace(/\s+#+\s*$/, '').trim();
    const id = slugger(rawText);
    if (level === 2 || level === 3) {
      const displayText = rawText
        .replace(/`([^`]+)`/g, '$1')
        .replace(/\*\*([^*]+)\*\*/g, '$1')
        .replace(/\*([^*\n]+)\*/g, '$1')
        .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1');
      toc.push({ level, text: displayText, id });
    }
  }
  return toc;
}

export function renderWriteup(md: string, base = '/'): string {
  const lines = md.replace(/\r\n?/g, '\n').split('\n');
  const slugger = createSlugger();
  const out: string[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i++;
      continue;
    }

    // Fenced code block (``` or ~~~)
    const fenceMatch = trimmed.match(/^(```+|~~~+)(.*)$/);
    if (fenceMatch) {
      const fence = fenceMatch[1];
      const lang = fenceMatch[2].trim().split(/\s+/)[0] || '';
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(fence)) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      out.push(
        `<pre class="ioc-block" data-lang="${escapeAttr(lang)}"><code>${escapeHtml(codeLines.join('\n'))}</code></pre>`,
      );
      continue;
    }

    // Horizontal rule
    if (/^(---+|===+|\*\*\*+)$/.test(trimmed)) {
      out.push('<hr class="doc-hr" />');
      i++;
      continue;
    }

    // Standalone image block ![alt](url)
    const imgMatch = trimmed.match(/^!\[([^\]]*)\]\(([^)\s]+)\)$/);
    if (imgMatch) {
      const alt = imgMatch[1].trim();
      const url = imgMatch[2].trim();
      const isExternal = /^https?:\/\//i.test(url);
      const resolved = isExternal ? url : withBase(url, base);
      const caption = alt ? `<figcaption>${escapeHtml(alt)}</figcaption>` : '';
      out.push(
        `<figure class="doc-figure"><a href="${escapeAttr(resolved)}" target="_blank" rel="noopener"><img src="${escapeAttr(resolved)}" alt="${escapeAttr(alt)}" loading="lazy" /></a>${caption}</figure>`,
      );
      i++;
      continue;
    }

    // Heading (# to ####)
    const hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const level = hMatch[1].length;
      const rawText = hMatch[2].replace(/\s+#+\s*$/, '').trim();
      const id = slugger(rawText);
      const tag = level === 1 ? 'h2' : `h${level}`;
      out.push(`<${tag} id="${id}">${renderInline(rawText, base)}</${tag}>`);
      i++;
      continue;
    }

    // Markdown table
    if (trimmed.startsWith('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = splitTableRow(lines[i]);
      i += 2; // skip header + separator
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        rows.push(splitTableRow(lines[i]));
        i++;
      }
      const thead = `<thead><tr>${headers.map((h) => `<th>${renderInline(h, base)}</th>`).join('')}</tr></thead>`;
      const tbody = `<tbody>${rows
        .map((r) => `<tr>${r.map((c) => `<td>${renderInline(c, base)}</td>`).join('')}</tr>`)
        .join('')}</tbody>`;
      out.push(`<div class="table-wrap"><table class="report-table">${thead}${tbody}</table></div>`);
      continue;
    }

    // Blockquote
    if (trimmed.startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i++;
      }
      out.push(`<blockquote><p>${quoteLines.map((l) => renderInline(l, base)).join('<br/>')}</p></blockquote>`);
      continue;
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*+]\s+/, '').trim());
        i++;
      }
      out.push(`<ul>${items.map((item) => `<li>${renderInline(item, base)}</li>`).join('')}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, '').trim());
        i++;
      }
      out.push(`<ol>${items.map((item) => `<li>${renderInline(item, base)}</li>`).join('')}</ol>`);
      continue;
    }

    // Paragraph (stop at blank line or start of next block construct)
    const paraLines: string[] = [];
    while (i < lines.length) {
      const cur = lines[i];
      const ct = cur.trim();
      if (
        !ct ||
        ct.startsWith('```') ||
        ct.startsWith('~~~') ||
        /^#{1,4}\s+/.test(ct) ||
        ct.startsWith('>') ||
        /^(---+|===+|\*\*\*+)$/.test(ct) ||
        /^\s*[-*+]\s+/.test(cur) ||
        /^\s*\d+\.\s+/.test(cur) ||
        /^!\[([^\]]*)\]\(([^)\s]+)\)$/.test(ct) ||
        (ct.startsWith('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
      ) {
        break;
      }
      paraLines.push(ct);
      i++;
    }
    if (paraLines.length > 0) {
      out.push(`<p>${paraLines.map((l) => renderInline(l, base)).join('<br/>')}</p>`);
    }
  }

  return out.join('\n');
}

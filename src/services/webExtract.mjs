import dns from "node:dns/promises";
import net from "node:net";

const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
const MAX_REDIRECTS = 3;

export function isPrivateOrReservedIp(ip) {
  const fam = net.isIP(ip);
  if (fam === 4) {
    const parts = ip.split(".").map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (fam === 6) {
    const norm = ip.toLowerCase();
    if (norm === "::" || norm === "::1") return true;
    if (norm.startsWith("fe80:") || norm.startsWith("fc") || norm.startsWith("fd") || norm.startsWith("ff")) {
      return true;
    }
    const v4Mapped = norm.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (v4Mapped) return isPrivateOrReservedIp(v4Mapped[1]);
    return false;
  }
  return true;
}

export async function assertSafePublicUrl(rawUrl, lookupFn = (host) => dns.lookup(host, { all: true })) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("Invalid URL.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// URLs are allowed.");
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!hostname || hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".internal") || hostname.endsWith(".local")) {
    throw new Error("Blocked internal or localhost URL.");
  }
  if (net.isIP(hostname) !== 0) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new Error("Blocked private or reserved IP address.");
    }
    return parsed;
  }
  const records = await lookupFn(hostname);
  if (!records || records.length === 0) {
    throw new Error("Hostname could not be resolved.");
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(`Blocked resolved private/reserved IP: ${rec.address}`);
    }
  }
  return parsed;
}

function decodeHtmlEntities(str) {
  return String(str || "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Math.min(0x10ffff, Number(n))));
}

function extractMeta(html) {
  const og = {};
  const metaRe = /<meta\b[^>]*>/gi;
  let description = null;
  let m;
  while ((m = metaRe.exec(html)) !== null) {
    const tag = m[0];
    const nameMatch = tag.match(/(?:name|property)\s*=\s*["']([^"']+)["']/i);
    const contentMatch = tag.match(/content\s*=\s*["']([^"']*)["']/i);
    if (!nameMatch || !contentMatch) continue;
    const key = nameMatch[1].toLowerCase();
    const val = decodeHtmlEntities(contentMatch[1]).trim();
    if (key === "description" && !description) description = val;
    if (key.startsWith("og:")) og[key] = val;
  }
  const canonicalMatch = html.match(/<link\b[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["']/i);
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const jsonLd = [];
  const ldRe = /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let ld;
  while ((ld = ldRe.exec(html)) !== null && jsonLd.length < 5) {
    try {
      jsonLd.push(JSON.parse(ld[1].trim()));
    } catch {
      // skip malformed JSON-LD block
    }
  }
  return {
    title: titleMatch ? decodeHtmlEntities(titleMatch[1]).replace(/\s+/g, " ").trim() : null,
    description,
    canonical: canonicalMatch ? canonicalMatch[1].trim() : null,
    openGraph: og,
    jsonLd,
  };
}

function htmlToMarkdown(html, baseUrl) {
  const stripped = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, "")
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, "")
    .replace(/<!--[\s\S]*?-->/g, "");

  const headings = [];
  const hRe = /<(h[1-3])\b[^>]*>([\s\S]*?)<\/\1>/gi;
  let hm;
  while ((hm = hRe.exec(stripped)) !== null && headings.length < 30) {
    const text = decodeHtmlEntities(hm[2].replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
    if (text) headings.push({ level: hm[1].toLowerCase(), text });
  }

  const links = [];
  const seenLinks = new Set();
  const aRe = /<a\b[^>]*href=["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let am;
  while ((am = aRe.exec(stripped)) !== null && links.length < 40) {
    let href = am[1].trim();
    if (/^(javascript|data|mailto):/i.test(href)) continue;
    try {
      href = new URL(href, baseUrl).toString();
    } catch {
      continue;
    }
    if (seenLinks.has(href)) continue;
    seenLinks.add(href);
    const label = decodeHtmlEntities(am[2].replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
    links.push({ url: href, text: label.slice(0, 120) });
  }

  const md = decodeHtmlEntities(
    stripped
      .replace(/<h1\b[^>]*>([\s\S]*?)<\/h1>/gi, "\n# $1\n")
      .replace(/<h2\b[^>]*>([\s\S]*?)<\/h2>/gi, "\n## $1\n")
      .replace(/<h3\b[^>]*>([\s\S]*?)<\/h3>/gi, "\n### $1\n")
      .replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, "\n- $1")
      .replace(/<(?:p|div|br|tr|section|article)\b[^>]*>/gi, "\n")
      .replace(/<[^>]+>/g, " ")
  )
    .replace(/[ \t]+/g, " ")
    .replace(/\n[ \t]+/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  return {
    markdown: md.slice(0, 20000),
    truncated: md.length > 20000,
    headings,
    links,
  };
}

async function readBodyCapped(res, maxBytes) {
  const reader = res.body?.getReader();
  if (!reader) {
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new Error("Response exceeded maximum allowed size (1 MiB).");
    }
    return text;
  }
  const chunks = [];
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error("Response exceeded maximum allowed size (1 MiB).");
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function extractWebContent(rawUrl, { fetchFn = globalThis.fetch, lookupFn } = {}) {
  let currentUrl = await assertSafePublicUrl(rawUrl, lookupFn);
  let res = null;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      res = await fetchFn(currentUrl.toString(), {
        method: "GET",
        redirect: "manual",
        headers: {
          "User-Agent": "ChainPulseExtractor/1.0 (+x402)",
          Accept: "text/html,application/xhtml+xml,text/plain;q=0.9",
        },
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
    if (res.status >= 300 && res.status < 400 && res.headers.get("location")) {
      const next = new URL(res.headers.get("location"), currentUrl).toString();
      currentUrl = await assertSafePublicUrl(next, lookupFn);
      continue;
    }
    break;
  }

  if (!res) throw new Error("Failed to fetch target URL.");
  const contentType = res.headers.get("content-type") || "";
  if (!/(text\/html|application\/xhtml\+xml|text\/plain)/i.test(contentType)) {
    throw new Error(`Unsupported content-type: ${contentType}`);
  }
  const html = await readBodyCapped(res, MAX_BODY_BYTES);
  const metadata = extractMeta(html);
  const content = htmlToMarkdown(html, currentUrl.toString());

  return {
    checkedAt: new Date().toISOString(),
    url: currentUrl.toString(),
    httpStatus: res.status,
    contentType,
    bytes: Buffer.byteLength(html, "utf8"),
    metadata,
    ...content,
  };
}

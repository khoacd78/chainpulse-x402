import { assertSafePublicUrl } from "./webExtract.mjs";

const MAX_HTML_BYTES = 512 * 1024;

async function fetchSafeText(url, { fetchFn, lookupFn, timeoutMs = 6000, maxBytes = 65536 } = {}) {
  const safe = await assertSafePublicUrl(url, lookupFn);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(safe.toString(), {
      method: "GET",
      redirect: "manual",
      headers: { "User-Agent": "ChainPulseSEOAudit/1.1 (+x402)" },
      signal: controller.signal,
    });
    const text = (await res.text()).slice(0, maxBytes);
    return { ok: res.ok, status: res.status, url: safe.toString(), text, headers: res.headers };
  } catch (err) {
    return { ok: false, status: 0, url: safe.toString(), text: "", error: err.message };
  } finally {
    clearTimeout(timer);
  }
}

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 55) return "D";
  return "F";
}

export async function auditSeoAndAiReadiness(rawUrl, { fetchFn = globalThis.fetch, lookupFn } = {}) {
  const target = await assertSafePublicUrl(rawUrl, lookupFn);
  const origin = target.origin;

  const [page, robots, sitemap, llms] = await Promise.all([
    fetchSafeText(target.toString(), { fetchFn, lookupFn, maxBytes: MAX_HTML_BYTES }),
    fetchSafeText(`${origin}/robots.txt`, { fetchFn, lookupFn, maxBytes: 16384 }),
    fetchSafeText(`${origin}/sitemap.xml`, { fetchFn, lookupFn, maxBytes: 16384 }),
    fetchSafeText(`${origin}/llms.txt`, { fetchFn, lookupFn, maxBytes: 16384 }),
  ]);

  const html = page.text || "";
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim() : "";
  const descMatch = html.match(/<meta\b[^>]*name=["']description["'][^>]*content=["']([^"']*)["']/i);
  const description = descMatch ? descMatch[1].trim() : "";
  const canonicalMatch = html.match(/<link\b[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["']/i);
  const hasOgTitle = /<meta\b[^>]*property=["']og:title["']/i.test(html);
  const hasOgDesc = /<meta\b[^>]*property=["']og:description["']/i.test(html);
  const hasOgImage = /<meta\b[^>]*property=["']og:image["']/i.test(html);
  const hasJsonLd = /<script\b[^>]*type=["']application\/ld\+json["']/i.test(html);
  const h1Count = (html.match(/<h1\b/gi) || []).length;
  const h2Count = (html.match(/<h2\b/gi) || []).length;
  const hasViewport = /<meta\b[^>]*name=["']viewport["']/i.test(html);
  const isHttps = target.protocol === "https:";
  const robotsOk = robots.ok && robots.text.length > 0;
  const sitemapOk = sitemap.ok && /<(urlset|sitemapindex)\b/i.test(sitemap.text);
  const llmsOk = llms.ok && llms.text.trim().length > 20;

  const checks = [
    { id: "https", pass: isHttps, points: 10, fix: "Serve the site over HTTPS." },
    { id: "http_200", pass: page.status >= 200 && page.status < 300, points: 10, fix: "Ensure the target page returns HTTP 200." },
    { id: "title", pass: title.length >= 10 && title.length <= 70, points: 10, fix: "Add a concise <title> (10–70 chars)." },
    { id: "meta_description", pass: description.length >= 50 && description.length <= 170, points: 10, fix: "Add a meta description (50–170 chars)." },
    { id: "canonical", pass: Boolean(canonicalMatch), points: 10, fix: "Add <link rel=\"canonical\" href=\"...\">." },
    { id: "viewport", pass: hasViewport, points: 5, fix: "Add a responsive viewport meta tag." },
    { id: "headings_h1", pass: h1Count === 1, points: 10, fix: "Use exactly one <h1> tag per page." },
    { id: "open_graph", pass: hasOgTitle && hasOgDesc && hasOgImage, points: 10, fix: "Include og:title, og:description, and og:image meta tags." },
    { id: "json_ld", pass: hasJsonLd, points: 5, fix: "Add structured data (application/ld+json)." },
    { id: "robots_txt", pass: robotsOk, points: 5, fix: "Publish /robots.txt." },
    { id: "sitemap_xml", pass: sitemapOk, points: 5, fix: "Publish a valid /sitemap.xml." },
    { id: "llms_txt", pass: llmsOk, points: 10, fix: "Publish /llms.txt so AI agents and answer engines can index your site." },
  ];

  const score = checks.reduce((sum, c) => sum + (c.pass ? c.points : 0), 0);
  const recommendations = checks.filter((c) => !c.pass).map((c) => ({ check: c.id, impactPoints: c.points, fix: c.fix }));

  return {
    checkedAt: new Date().toISOString(),
    url: target.toString(),
    httpStatus: page.status,
    score,
    grade: gradeFromScore(score),
    summary: {
      isHttps,
      title: title || null,
      titleLength: title.length,
      descriptionLength: description.length,
      canonical: canonicalMatch ? canonicalMatch[1].trim() : null,
      h1Count,
      h2Count,
      hasOpenGraph: hasOgTitle && hasOgDesc && hasOgImage,
      hasJsonLd,
      robotsTxt: { present: robotsOk, status: robots.status },
      sitemapXml: { present: sitemapOk, status: sitemap.status },
      llmsTxt: { present: llmsOk, status: llms.status },
    },
    recommendations,
    checks,
  };
}

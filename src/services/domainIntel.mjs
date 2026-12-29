import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";

const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const BLOCKED_SUFFIXES = [".local", ".localhost", ".internal", ".lan", ".home", ".arpa"];

export function validateDomain(input) {
  const domain = String(input || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split(":")[0]
    .replace(/\.$/, "");

  if (!domain || net.isIP(domain) !== 0 || !HOSTNAME_RE.test(domain)) {
    throw new Error("Invalid public domain name.");
  }
  if (BLOCKED_SUFFIXES.some((s) => domain.endsWith(s) || domain === s.slice(1))) {
    throw new Error("Internal/private domains are not allowed.");
  }
  return domain;
}

function inspectTls(domain, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: domain, port: 443, servername: domain, rejectUnauthorized: false },
      () => {
        const cert = socket.getPeerCertificate(false);
        const authorized = socket.authorized;
        const authError = socket.authorizationError || null;
        socket.end();
        if (!cert || !cert.valid_to) {
          resolve({ ok: false, error: "no_certificate" });
          return;
        }
        const validToMs = Date.parse(cert.valid_to);
        const daysRemaining = Number.isFinite(validToMs)
          ? Math.floor((validToMs - Date.now()) / 86400_000)
          : null;
        resolve({
          ok: true,
          authorized,
          authError: authError ? String(authError) : null,
          subject: cert.subject?.CN || null,
          issuer: cert.issuer?.O || cert.issuer?.CN || null,
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          daysRemaining,
          protocol: socket.getProtocol ? socket.getProtocol() : null,
        });
      }
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve({ ok: false, error: "tls_timeout" });
    });
    socket.on("error", (err) => {
      resolve({ ok: false, error: err.message });
    });
  });
}

async function inspectHttpHeaders(domain, timeoutMs = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`https://${domain}/`, {
      method: "HEAD",
      redirect: "manual",
      headers: { "User-Agent": "ChainPulseDomainAudit/1.0" },
      signal: controller.signal,
    });
    const wanted = [
      "strict-transport-security",
      "content-security-policy",
      "x-frame-options",
      "x-content-type-options",
      "referrer-policy",
    ];
    const headers = {};
    for (const h of wanted) {
      headers[h] = res.headers.get(h);
    }
    return { ok: true, status: res.status, headers };
  } catch (err) {
    return { ok: false, error: err.message, headers: {} };
  } finally {
    clearTimeout(timer);
  }
}

export async function auditDomain(rawDomain) {
  const domain = validateDomain(rawDomain);

  const [a, aaaa, mx, ns, txt, dmarcTxt, tlsInfo, httpInfo] = await Promise.all([
    dns.resolve4(domain).catch(() => []),
    dns.resolve6(domain).catch(() => []),
    dns.resolveMx(domain).catch(() => []),
    dns.resolveNs(domain).catch(() => []),
    dns.resolveTxt(domain).catch(() => []),
    dns.resolveTxt(`_dmarc.${domain}`).catch(() => []),
    inspectTls(domain),
    inspectHttpHeaders(domain),
  ]);

  const flatTxt = txt.map((parts) => parts.join(""));
  const flatDmarc = dmarcTxt.map((parts) => parts.join(""));
  const spfRecord = flatTxt.find((t) => /^v=spf1\b/i.test(t)) || null;
  const dmarcRecord = flatDmarc.find((t) => /^v=DMARC1\b/i.test(t)) || null;

  let score = 0;
  const checks = [];

  if (tlsInfo.ok && tlsInfo.authorized && (tlsInfo.daysRemaining ?? 0) > 14) {
    score += 30;
    checks.push({ id: "TLS_VALID", status: "pass", points: 30 });
  } else if (tlsInfo.ok && tlsInfo.authorized) {
    score += 15;
    checks.push({ id: "TLS_EXPIRING", status: "warn", points: 15 });
  } else {
    checks.push({ id: "TLS_INVALID", status: "fail", points: 0 });
  }

  if (spfRecord) {
    const strict = /-all\b/i.test(spfRecord) || /~all\b/i.test(spfRecord);
    const pts = strict ? 15 : 10;
    score += pts;
    checks.push({ id: "DNS_SPF", status: "pass", points: pts });
  } else {
    checks.push({ id: "DNS_SPF", status: "missing", points: 0 });
  }

  if (dmarcRecord) {
    const policy = /p=(reject|quarantine)/i.test(dmarcRecord) ? 15 : 8;
    score += policy;
    checks.push({ id: "DNS_DMARC", status: "pass", points: policy });
  } else {
    checks.push({ id: "DNS_DMARC", status: "missing", points: 0 });
  }

  const hdrWeights = [
    ["strict-transport-security", 12],
    ["content-security-policy", 10],
    ["x-frame-options", 6],
    ["x-content-type-options", 6],
    ["referrer-policy", 6],
  ];
  for (const [hdr, pts] of hdrWeights) {
    const present = Boolean(httpInfo.headers?.[hdr]);
    if (present) score += pts;
    checks.push({ id: `HDR_${hdr.toUpperCase()}`, status: present ? "pass" : "missing", points: present ? pts : 0 });
  }

  const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";

  return {
    checkedAt: new Date().toISOString(),
    domain,
    score,
    grade,
    dns: { a, aaaa, mx, ns, spf: spfRecord, dmarc: dmarcRecord },
    tls: tlsInfo,
    http: httpInfo,
    checks,
  };
}

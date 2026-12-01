const express = require('express');
const axios = require('axios');
const dns = require('dns').promises;
const tls = require('tls');
const { URL } = require('url');

const urlFeatures = require('./engine/urlFeatures');
const analyzer = require('./engine/analyzer');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '64kb' }));
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.use(express.static('.'));

// Simple in-memory TTL cache (5 minutes) to prevent duplicate reputation requests
const reputationCache = new Map();
const CACHE_TTL_MS = 5 * 60 * 1000;

/**
 * SSRF Guard: blocks localhost, RFC-1918 private IPs, link-local / cloud metadata, and IPv6 local.
 */
function isForbiddenIpOrHost(hostnameOrIp) {
  const lower = (hostnameOrIp || '').toLowerCase();
  if (!lower || lower === 'localhost' || lower.endsWith('.local') || lower.endsWith('.internal')) {
    return true;
  }
  const blockedPatterns = [
    /^127\.\d+\.\d+\.\d+$/,
    /^10\.\d+\.\d+\.\d+$/,
    /^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/,
    /^192\.168\.\d+\.\d+$/,
    /^169\.254\.\d+\.\d+$/,
    /^0\.\d+\.\d+\.\d+$/,
    /^255\.255\.255\.255$/,
    /^::1$/,
    /^fc00:/i,
    /^fe80:/i
  ];
  return blockedPatterns.some(re => re.test(lower));
}

/**
 * Resolve DNS records via Node dns.promises with SSRF validation.
 */
async function resolveDnsSafe(hostname) {
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
    return { status: 'OK', A: [hostname], AAAA: [], MX: [], NS: [], CNAME: [] };
  }
  try {
    const [a, aaaa, mx, ns, cname] = await Promise.allSettled([
      dns.resolve4(hostname),
      dns.resolve6(hostname),
      dns.resolveMx(hostname),
      dns.resolveNs(hostname),
      dns.resolveCname(hostname)
    ]);

    const aRecords = a.status === 'fulfilled' ? a.value : [];
    const aaaaRecords = aaaa.status === 'fulfilled' ? aaaa.value : [];
    const isNx = a.status === 'rejected' && a.reason?.code === 'ENOTFOUND';

    return {
      status: isNx ? 'NXDOMAIN' : (aRecords.length || aaaaRecords.length ? 'OK' : 'UNKNOWN'),
      A: aRecords,
      AAAA: aaaaRecords,
      MX: mx.status === 'fulfilled' ? mx.value.map(m => m.exchange) : [],
      NS: ns.status === 'fulfilled' ? ns.value : [],
      CNAME: cname.status === 'fulfilled' ? cname.value : []
    };
  } catch (_) {
    return { status: 'UNKNOWN', A: [], AAAA: [], MX: [], NS: [], CNAME: [] };
  }
}

/**
 * Real TLS socket inspection (issuer, expiry, hostname validation).
 */
function inspectTlsSocket(hostname, isHttps) {
  if (!isHttps) {
    return Promise.resolve({ status: 'HTTP_ONLY', valid: false, expired: false, hostnameMismatch: false, issuer: null, validTo: null, note: 'Plaintext HTTP' });
  }
  return new Promise(resolve => {
    let settled = false;
    const done = (res) => {
      if (!settled) {
        settled = true;
        resolve(res);
      }
    };

    const socket = tls.connect({ host: hostname, port: 443, servername: hostname, rejectUnauthorized: false }, () => {
      try {
        const cert = socket.getPeerCertificate();
        const authorized = socket.authorized;
        const authErr = socket.authorizationError || null;
        socket.end();

        if (!cert || Object.keys(cert).length === 0) {
          return done({ status: 'INVALID', valid: false, expired: false, hostnameMismatch: false, issuer: null, validTo: null, note: 'No peer certificate presented' });
        }

        const validToMs = cert.valid_to ? Date.parse(cert.valid_to) : null;
        const expired = Boolean(validToMs && validToMs < Date.now());
        const hostnameMismatch = authErr === 'ERR_TLS_CERT_ALTNAME_INVALID';
        const issuer = cert.issuer ? (cert.issuer.O || cert.issuer.CN || 'Unknown Issuer') : 'Unknown Issuer';

        done({
          status: authorized && !expired ? 'VALID' : 'INVALID',
          valid: Boolean(authorized && !expired),
          expired,
          hostnameMismatch,
          issuer,
          validFrom: cert.valid_from || null,
          validTo: cert.valid_to || null,
          note: authorized ? `Valid certificate issued by ${issuer}` : `TLS verification error: ${authErr || 'untrusted'}`
        });
      } catch (_) {
        done({ status: 'UNKNOWN', valid: null, expired: false, hostnameMismatch: false, issuer: null, validTo: null, note: 'TLS inspection error' });
      }
    });

    socket.setTimeout(3500, () => {
      socket.destroy();
      done({ status: 'UNKNOWN', valid: null, expired: false, hostnameMismatch: false, issuer: null, validTo: null, note: 'TLS handshake timed out' });
    });

    socket.on('error', () => {
      done({ status: 'UNKNOWN', valid: null, expired: false, hostnameMismatch: false, issuer: null, validTo: null, note: 'TLS connection failed' });
    });
  });
}

/**
 * Server-side external Threat Intelligence queries (keys protected in process.env).
 */
async function queryBackendThreatFeeds(targetUrl, hostname) {
  const cached = reputationCache.get(targetUrl);
  if (cached && (Date.now() - cached.ts) < CACHE_TTL_MS) {
    return cached.sources;
  }

  const checkedAt = new Date().toISOString();

  // Run all configured Threat Intelligence feeds in parallel for fast response
  const vtPromise = process.env.VIRUSTOTAL_API_KEY
    ? axios.get(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(hostname)}`, {
        headers: { 'x-apikey': process.env.VIRUSTOTAL_API_KEY },
        timeout: 4500
      }).then(vtRes => {
        const stats = vtRes.data?.data?.attributes?.last_analysis_stats || {};
        const mal = stats.malicious || 0;
        const susp = stats.suspicious || 0;
        return {
          source: 'VirusTotal API v3',
          status: mal > 0 ? 'MALICIOUS' : (susp > 0 ? 'SUSPICIOUS' : 'CLEAN'),
          malicious: mal,
          suspicious: susp,
          details: `Malicious: ${mal}, Suspicious: ${susp}, Harmless: ${stats.harmless || 0}`,
          checkedAt
        };
      }).catch(err => {
        const rateLimited = err?.response?.status === 429;
        return { source: 'VirusTotal API v3', status: 'UNKNOWN', malicious: 0, suspicious: 0, details: rateLimited ? 'Rate limit exceeded' : 'API request failed', checkedAt };
      })
    : Promise.resolve({ source: 'VirusTotal API v3', status: 'UNCONFIGURED', malicious: 0, suspicious: 0, details: 'Set VIRUSTOTAL_API_KEY in .env to enable', checkedAt });

  const gsbPromise = process.env.GOOGLE_SAFE_BROWSING_API_KEY
    ? axios.post(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(process.env.GOOGLE_SAFE_BROWSING_API_KEY)}`,
        {
          client: { clientId: 'zplus-analyzer', clientVersion: '2.4.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: targetUrl }]
          }
        },
        { timeout: 4500 }
      ).then(gsbRes => {
        const matches = gsbRes.data?.matches || [];
        return {
          source: 'Google Safe Browsing API',
          status: matches.length > 0 ? 'MALICIOUS' : 'CLEAN',
          malicious: matches.length,
          suspicious: 0,
          details: matches.length > 0 ? `Matched: ${matches.map(m => m.threatType).join(', ')}` : 'No Safe Browsing matches',
          checkedAt
        };
      }).catch(() => ({ source: 'Google Safe Browsing API', status: 'UNKNOWN', malicious: 0, suspicious: 0, details: 'API request failed', checkedAt }))
    : Promise.resolve({ source: 'Google Safe Browsing API', status: 'UNCONFIGURED', malicious: 0, suspicious: 0, details: 'Set GOOGLE_SAFE_BROWSING_API_KEY in .env to enable', checkedAt });

  const sources = await Promise.all([vtPromise, gsbPromise]);

  reputationCache.set(targetUrl, { ts: Date.now(), sources });
  return sources;
}

/**
 * SSRF-safe HTTP redirect & HTML fetcher (max 6 hops, validates DNS/IP at every hop, never executes scripts).
 */
async function traceRedirectsAndFetchHtmlSafe(initialUrl) {
  const hops = [];
  let currentUrl = initialUrl;
  const visited = new Set([currentUrl]);
  let loopDetected = false;
  let finalHtml = null;
  let initialStatusCode = 200;
  let inspectionStatus = 'UNKNOWN';

  for (let i = 0; i < 6; i++) {
    let parsed;
    try {
      parsed = new URL(currentUrl);
    } catch (_) {
      break;
    }

    if (isForbiddenIpOrHost(parsed.hostname)) {
      break;
    }

    const dnsRes = await resolveDnsSafe(parsed.hostname);
    if ((dnsRes.A || []).some(ip => isForbiddenIpOrHost(ip))) {
      break;
    }

    try {
      const res = await axios.get(currentUrl, {
        maxRedirects: 0,
        timeout: 3500,
        validateStatus: s => s >= 200 && s < 400,
        headers: { 'User-Agent': 'Zplus-Security-Scanner/2.4' },
        maxContentLength: 512 * 1024
      });
      inspectionStatus = 'OK';
      if (i === 0) initialStatusCode = res.status;

      if (res.status >= 300 && res.status < 400 && res.headers.location) {
        const nextUrl = new URL(res.headers.location, currentUrl).href;
        if (visited.has(nextUrl)) {
          loopDetected = true;
          break;
        }
        visited.add(nextUrl);
        hops.push({ sourceUrl: currentUrl, statusCode: res.status, destinationUrl: nextUrl });
        currentUrl = nextUrl;
        continue;
      }

      if (typeof res.data === 'string') {
        finalHtml = res.data;
      }
      break;
    } catch (_) {
      break;
    }
  }

  return { hops, finalHtml, loopDetected, initialStatusCode, inspectionStatus };
}

async function performFullScan(rawUrl) {
  const parsed = urlFeatures.parseAndNormalizeUrl(rawUrl);
  if (!parsed.valid) {
    return { valid: false, error: parsed.error };
  }

  if (isForbiddenIpOrHost(parsed.hostname)) {
    return { valid: false, error: 'SSRF protection: private/loopback targets are blocked on the server.' };
  }

  const [dnsData, tlsData, externalThreatSources, netTrace] = await Promise.all([
    resolveDnsSafe(parsed.hostname),
    inspectTlsSocket(parsed.hostname, parsed.isHttps),
    queryBackendThreatFeeds(parsed.normalizedUrl, parsed.hostname),
    traceRedirectsAndFetchHtmlSafe(parsed.normalizedUrl)
  ]);

  return analyzer.analyzeUrl(parsed.normalizedUrl, {
    dnsData,
    tlsData,
    externalThreatSources,
    redirectHops: netTrace.hops,
    redirectInspectionStatus: netTrace.inspectionStatus,
    loopDetected: netTrace.loopDetected,
    html: netTrace.finalHtml,
    previewMode: netTrace.finalHtml ? 'live' : 'unavailable'
  });
}

app.post('/api/scan', async (req, res) => {
  const { url } = req.body || {};
  if (!url || typeof url !== 'string') {
    return res.status(400).json({ success: false, error: 'URL is required' });
  }
  try {
    const report = await performFullScan(url);
    if (!report.valid) {
      return res.status(400).json({ success: false, error: report.error });
    }
    res.json({ success: true, data: report });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Scan failed' });
  }
});

if (require.main === module) {
  app.listen(PORT, () => console.log(`Zplus Backend running on http://localhost:${PORT}`));
}

module.exports = { app, performFullScan, isForbiddenIpOrHost };

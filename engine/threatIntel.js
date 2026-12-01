/**
 * Zplus — Threat Intelligence & Reputation Engine (Category A: Max 30 points)
 * Queries real-time feeds without exposing secrets or treating API failures as safe.
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.ZplusEngine = root.ZplusEngine || {};
        root.ZplusEngine.threatIntel = factory();
    }
}(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    async function fetchWithTimeout(url, options, timeoutMs, fetchFn) {
        const doFetch = fetchFn || (typeof fetch === 'function' ? fetch.bind(globalThis) : null);
        if (!doFetch) throw new Error('Fetch unavailable');

        const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
        try {
            const res = await doFetch(url, {
                ...(options || {}),
                signal: controller ? controller.signal : undefined
            });
            if (timer) clearTimeout(timer);
            return res;
        } catch (err) {
            if (timer) clearTimeout(timer);
            throw err;
        }
    }

    /**
     * Cloudflare Security DNS (1.1.1.2) — blocks known malware & phishing domains with 0.0.0.0.
     */
    async function checkCloudflareSecurityDns(hostname, fetchFn) {
        const checkedAt = new Date().toISOString();
        try {
            const [stdRes, secRes] = await Promise.all([
                fetchWithTimeout(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`, { headers: { Accept: 'application/dns-json' } }, 3500, fetchFn),
                fetchWithTimeout(`https://security.cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`, { headers: { Accept: 'application/dns-json' } }, 3500, fetchFn)
            ]);

            if (!stdRes.ok || !secRes.ok) {
                return { source: 'Cloudflare Security DNS (1.1.1.2)', status: 'UNKNOWN', malicious: 0, suspicious: 0, details: 'DNS security query returned non-OK status', checkedAt };
            }

            const stdData = await stdRes.json();
            const secData = await secRes.json();
            const hasStdIp = Array.isArray(stdData.Answer) && stdData.Answer.length > 0;
            const hasSecIp = Array.isArray(secData.Answer) && secData.Answer.length > 0;

            if (hasStdIp) {
                const stdIp = stdData.Answer[0].data;
                const secIp = hasSecIp ? secData.Answer[0].data : null;
                if (!hasSecIp || (secIp === '0.0.0.0' && stdIp !== '0.0.0.0')) {
                    return {
                        source: 'Cloudflare Security DNS (1.1.1.2)',
                        status: 'MALICIOUS',
                        malicious: 1,
                        suspicious: 0,
                        details: 'Blocked by Cloudflare Malware/Phishing DNS sinkhole (0.0.0.0).',
                        checkedAt
                    };
                }
            }

            return {
                source: 'Cloudflare Security DNS (1.1.1.2)',
                status: 'CLEAN',
                malicious: 0,
                suspicious: 0,
                details: 'Not blocked by Cloudflare 1.1.1.2 malware/phishing resolver.',
                checkedAt
            };
        } catch (err) {
            return {
                source: 'Cloudflare Security DNS (1.1.1.2)',
                status: 'UNKNOWN',
                malicious: 0,
                suspicious: 0,
                details: err && err.name === 'AbortError' ? 'Lookup timed out' : 'Lookup failed or blocked',
                checkedAt
            };
        }
    }

    /**
     * GACS Public Domain Reputation API
     */
    async function checkGacsReputation(hostname, fetchFn) {
        const checkedAt = new Date().toISOString();
        try {
            const res = await fetchWithTimeout(`https://gacs.app/api/public/check-domain?host=${encodeURIComponent(hostname)}`, { mode: 'cors' }, 3500, fetchFn);
            if (!res.ok) {
                return { source: 'GACS Threat Registry', status: 'UNKNOWN', malicious: 0, suspicious: 0, details: `HTTP ${res.status}`, checkedAt };
            }
            const data = await res.json();
            if (data && data.listed) {
                const sev = (data.severity || 'high').toLowerCase();
                const isMalicious = sev === 'critical' || sev === 'high';
                return {
                    source: 'GACS Threat Registry',
                    status: isMalicious ? 'MALICIOUS' : 'SUSPICIOUS',
                    malicious: isMalicious ? 1 : 0,
                    suspicious: isMalicious ? 0 : 1,
                    details: `Listed in GACS database (severity: ${sev.toUpperCase()}).`,
                    checkedAt
                };
            }
            return {
                source: 'GACS Threat Registry',
                status: 'CLEAN',
                malicious: 0,
                suspicious: 0,
                details: 'No active listing in GACS registry.',
                checkedAt
            };
        } catch (err) {
            return {
                source: 'GACS Threat Registry',
                status: 'UNKNOWN',
                malicious: 0,
                suspicious: 0,
                details: 'API unreachable or CORS restricted',
                checkedAt
            };
        }
    }

    /**
     * Evaluates Threat Intelligence sources & computes risk points (Max 30).
     * External backend results (VirusTotal, Google Safe Browsing, OpenPhish, PhishTank) can be passed in `externalSources`.
     */
    async function evaluateThreatIntelligence(parsed, options = {}) {
        const fetchFn = options.fetchFn;
        const hostname = parsed.hostname;
        const checkedAt = new Date().toISOString();

        // Skip external reputation lookups for private/loopback IPs
        const isPrivate = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)/.test(hostname) || hostname === 'localhost';

        let sources = [];
        if (isPrivate) {
            sources = [
                { source: 'Cloudflare Security DNS (1.1.1.2)', status: 'UNKNOWN', malicious: 0, suspicious: 0, details: 'Skipped for private/loopback address', checkedAt },
                { source: 'GACS Threat Registry', status: 'UNKNOWN', malicious: 0, suspicious: 0, details: 'Skipped for private/loopback address', checkedAt }
            ];
        } else if (Array.isArray(options.precomputedSources)) {
            sources = options.precomputedSources;
        } else {
            const [cfRes, gacsRes] = await Promise.all([
                checkCloudflareSecurityDns(hostname, fetchFn),
                checkGacsReputation(hostname, fetchFn)
            ]);
            sources.push(cfRes, gacsRes);
        }

        // Append backend-configured or unconfigured enterprise feed placeholders so transparency is clear
        if (Array.isArray(options.externalSources) && options.externalSources.length > 0) {
            sources.push(...options.externalSources);
        } else if (!options.omitUnconfiguredPlaceholders) {
            const existingNames = new Set(sources.map(s => s.source));
            const backendFeeds = [
                { source: 'VirusTotal API v3', envVar: 'VIRUSTOTAL_API_KEY' },
                { source: 'Google Safe Browsing API', envVar: 'GOOGLE_SAFE_BROWSING_API_KEY' }
            ];
            for (const feed of backendFeeds) {
                if (!existingNames.has(feed.source)) {
                    sources.push({
                        source: feed.source,
                        status: 'UNCONFIGURED',
                        malicious: 0,
                        suspicious: 0,
                        details: `Requires server-side configuration (${feed.envVar}) — not exposed in client browser.`,
                        checkedAt
                    });
                }
            }
        }

        const maliciousMatches = sources.filter(s => s.status === 'MALICIOUS');
        const suspiciousMatches = sources.filter(s => s.status === 'SUSPICIOUS');
        const respondedSources = sources.filter(s => s.status === 'CLEAN' || s.status === 'MALICIOUS' || s.status === 'SUSPICIOUS');

        const totalMalicious = sources.reduce((acc, s) => acc + (s.malicious || 0), 0);
        const totalSuspicious = sources.reduce((acc, s) => acc + (s.suspicious || 0), 0);

        let score = 0;
        let reputationStatus = 'UNKNOWN';
        let confirmedMalicious = false;
        const indicators = [];

        if (maliciousMatches.length > 0) {
            score = 30;
            reputationStatus = 'MALICIOUS';
            confirmedMalicious = true;
            indicators.push({
                name: 'Confirmed Malicious Threat Intelligence Match',
                points: 30,
                severity: 'critical',
                evidence: maliciousMatches.map(m => `${m.source}: ${m.details}`).join(' | '),
                explanation: 'Trusted threat intelligence feed confirmed phishing or malware activity.'
            });
        } else if (suspiciousMatches.length >= 2) {
            score = 20;
            reputationStatus = 'SUSPICIOUS';
            indicators.push({
                name: 'Multiple Suspicious Reputation Signals',
                points: 20,
                severity: 'high',
                evidence: suspiciousMatches.map(m => m.source).join(', '),
                explanation: 'Multiple independent reputation feeds flagged suspicious activity.'
            });
        } else if (suspiciousMatches.length === 1) {
            score = 12;
            reputationStatus = 'SUSPICIOUS';
            indicators.push({
                name: 'Suspicious Reputation Signal',
                points: 12,
                severity: 'medium',
                evidence: `${suspiciousMatches[0].source}: ${suspiciousMatches[0].details}`,
                explanation: 'Reputation provider flagged potentially suspicious domain activity.'
            });
        } else if (respondedSources.length > 0) {
            score = 0;
            reputationStatus = 'NO_KNOWN_THREATS';
        } else {
            score = 0;
            reputationStatus = 'UNKNOWN';
        }

        return {
            category: 'Threat Intelligence & Reputation',
            maxWeight: 30,
            score: Math.min(30, score),
            reputationStatus,
            confirmedMalicious,
            totalMalicious,
            totalSuspicious,
            respondedSourceCount: respondedSources.length,
            checkedAt,
            sources,
            indicators
        };
    }

    return {
        evaluateThreatIntelligence,
        checkCloudflareSecurityDns,
        checkGacsReputation
    };
}));

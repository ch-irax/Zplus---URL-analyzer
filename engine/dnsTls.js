/**
 * Zplus — DNS & TLS Analysis Engine (Category F: Max 5 points)
 * Inspects A, AAAA, MX, NS, CNAME records, IP safety, and TLS certificate status.
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.ZplusEngine = root.ZplusEngine || {};
        root.ZplusEngine.dnsTls = factory();
    }
}(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    async function queryDohRecord(hostname, type, fetchFn, timeoutMs = 3000) {
        const doFetch = fetchFn || (typeof fetch === 'function' ? fetch.bind(globalThis) : null);
        if (!doFetch) return { status: 'UNKNOWN', records: [] };

        const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

        try {
            const res = await doFetch(`https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=${type}`, {
                headers: { Accept: 'application/dns-json' },
                signal: controller ? controller.signal : undefined
            });
            if (timer) clearTimeout(timer);
            if (!res.ok) return { status: 'UNKNOWN', records: [] };

            const data = await res.json();
            // DNS Status 3 = NXDOMAIN
            if (data.Status === 3) {
                return { status: 'NXDOMAIN', records: [] };
            }
            const records = Array.isArray(data.Answer) ? data.Answer.map(a => a.data).filter(Boolean) : [];
            return { status: 'OK', records };
        } catch (_) {
            if (timer) clearTimeout(timer);
            return { status: 'UNKNOWN', records: [] };
        }
    }

    function classifyIp(ip) {
        if (!ip) {
            return { isNxDomain: true, isPrivate: false, isInvalid: false, cdnProvider: null, cdnNote: null };
        }
        if (/^0\./.test(ip) || ip === '255.255.255.255') {
            return { isNxDomain: false, isPrivate: false, isInvalid: true, cdnProvider: null, cdnNote: null };
        }
        if (/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)/.test(ip)) {
            return { isNxDomain: false, isPrivate: true, isInvalid: false, cdnProvider: null, cdnNote: null };
        }

        let cdnProvider = null;
        if (/^(104\.(1[6-9]|2[0-7])\.|172\.6[4-9]\.|172\.7[0-1]\.|162\.15[8-9]\.|108\.162\.|198\.41\.|141\.101\.)/.test(ip)) {
            cdnProvider = 'Cloudflare';
        } else if (/^(23\.|104\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.)/.test(ip)) {
            cdnProvider = 'Akamai';
        } else if (/^(151\.101\.|199\.232\.)/.test(ip)) {
            cdnProvider = 'Fastly';
        } else if (/^(13\.(3[2-5])\.|18\.6[4-9]\.|5[24]\.)/.test(ip)) {
            cdnProvider = 'AWS CloudFront';
        }

        const cdnNote = cdnProvider ? `Behind ${cdnProvider} CDN (IP may vary by location)` : null;
        return { isNxDomain: false, isPrivate: false, isInvalid: false, cdnProvider, cdnNote };
    }

    async function probeBrowserTls(hostname, isHttps, fetchFn) {
        if (!isHttps) {
            return { status: 'HTTP_ONLY', valid: false, expired: false, hostnameMismatch: false, issuer: null, validTo: null, note: 'Site uses unencrypted HTTP.' };
        }
        const doFetch = fetchFn || (typeof fetch === 'function' ? fetch.bind(globalThis) : null);
        if (!doFetch) {
            return { status: 'UNKNOWN', valid: null, expired: false, hostnameMismatch: false, issuer: null, validTo: null, note: 'TLS inspection unavailable.' };
        }

        const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = controller ? setTimeout(() => controller.abort(), 3000) : null;
        try {
            await doFetch(`https://${hostname}/`, {
                method: 'HEAD',
                mode: 'no-cors',
                signal: controller ? controller.signal : undefined
            });
            if (timer) clearTimeout(timer);
            return {
                status: 'VALID',
                valid: true,
                expired: false,
                hostnameMismatch: false,
                issuer: 'Verified by browser CA trust store (exact issuer requires backend TLS socket)',
                validTo: null,
                note: 'TLS handshake succeeded. Note: valid HTTPS does not prove a site is legitimate.'
            };
        } catch (err) {
            if (timer) clearTimeout(timer);
            if (err && err.name === 'AbortError') {
                return { status: 'UNKNOWN', valid: null, expired: false, hostnameMismatch: false, issuer: null, validTo: null, note: 'TLS probe timed out.' };
            }
            return { status: 'UNKNOWN', valid: null, expired: false, hostnameMismatch: false, issuer: null, validTo: null, note: 'TLS handshake could not be verified from browser (unreachable or blocked).' };
        }
    }

    /**
     * Evaluate DNS & TLS (Max 5 points).
     * Accepts optional `precomputedDns` and `precomputedTls` (for Node.js backend or unit tests).
     */
    async function evaluateDnsAndTls(parsed, options = {}) {
        const hostname = parsed.hostname;
        const fetchFn = options.fetchFn;

        let dns;
        if (options.precomputedDns) {
            dns = options.precomputedDns;
        } else if (parsed.isIp) {
            dns = {
                status: 'OK',
                A: [hostname],
                AAAA: [],
                MX: [],
                NS: [],
                CNAME: []
            };
        } else {
            const [aRes, aaaaRes, mxRes, nsRes, cnameRes] = await Promise.all([
                queryDohRecord(hostname, 'A', fetchFn),
                queryDohRecord(hostname, 'AAAA', fetchFn),
                queryDohRecord(hostname, 'MX', fetchFn),
                queryDohRecord(hostname, 'NS', fetchFn),
                queryDohRecord(hostname, 'CNAME', fetchFn)
            ]);

            const overallStatus = aRes.status === 'NXDOMAIN' ? 'NXDOMAIN' : (aRes.status === 'OK' || aaaaRes.status === 'OK' ? 'OK' : 'UNKNOWN');
            dns = {
                status: overallStatus,
                A: aRes.records.filter(r => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(r)),
                AAAA: aaaaRes.records,
                MX: mxRes.records,
                NS: nsRes.records,
                CNAME: cnameRes.records
            };
        }

        const primaryIp = dns.A && dns.A.length > 0 ? dns.A[0] : null;
        const ipClass = dns.status === 'NXDOMAIN'
            ? { isNxDomain: true, isPrivate: false, isInvalid: false, cdnProvider: null, cdnNote: null }
            : (primaryIp ? classifyIp(primaryIp) : { isNxDomain: dns.status !== 'UNKNOWN', isPrivate: false, isInvalid: false, cdnProvider: null, cdnNote: null });

        const tls = options.precomputedTls || await probeBrowserTls(hostname, parsed.isHttps, fetchFn);

        const indicators = [];
        let points = 0;
        let suspiciousConfig = false;
        let suspiciousReason = null;

        if (dns.status === 'NXDOMAIN' || (dns.status === 'OK' && !primaryIp && (!dns.AAAA || dns.AAAA.length === 0))) {
            points += 2;
            indicators.push({
                name: 'DNS Resolution Failure (NXDOMAIN)',
                points: 2,
                severity: 'medium',
                evidence: `${hostname} has no A/AAAA records`,
                explanation: 'Domain fails to resolve to an active IP address.'
            });
        }

        if (ipClass.isPrivate || ipClass.isInvalid) {
            points += 3;
            suspiciousConfig = true;
            suspiciousReason = ipClass.isInvalid ? `Invalid IP (${primaryIp})` : `Private/loopback IP (${primaryIp})`;
            indicators.push({
                name: ipClass.isInvalid ? 'Invalid IP Address' : 'Private/Loopback IP Resolution',
                points: 3,
                severity: 'high',
                evidence: primaryIp,
                explanation: 'Public URL resolves to a non-routable private, loopback, or reserved IP range.'
            });
        }

        if (!parsed.isHttps) {
            points += 2;
            indicators.push({
                name: 'Unencrypted HTTP Protocol',
                points: 2,
                severity: 'low',
                evidence: 'http://',
                explanation: 'Site is served over plaintext HTTP instead of HTTPS.'
            });
        } else if (tls.status === 'INVALID' || tls.valid === false) {
            if (tls.expired) {
                points += 3;
                indicators.push({
                    name: 'Expired TLS Certificate',
                    points: 3,
                    severity: 'medium',
                    evidence: tls.validTo || 'Expired',
                    explanation: 'The site TLS certificate has expired.'
                });
            } else {
                points += 5;
                indicators.push({
                    name: 'Invalid TLS Certificate',
                    points: 5,
                    severity: 'high',
                    evidence: tls.note || 'Certificate validation failed',
                    explanation: 'TLS certificate is untrusted, self-signed, or mismatched.'
                });
            }
        }

        const score = Math.min(5, points);

        return {
            category: 'DNS & TLS Analysis',
            maxWeight: 5,
            score,
            rawPoints: points,
            dnsStatus: dns.status,
            resolvedIp: primaryIp,
            records: {
                A: dns.A || [],
                AAAA: dns.AAAA || [],
                MX: dns.MX || [],
                NS: dns.NS || [],
                CNAME: dns.CNAME || []
            },
            ipClassification: ipClass,
            suspiciousConfig,
            suspiciousReason,
            tls,
            indicators
        };
    }

    return {
        evaluateDnsAndTls,
        classifyIp,
        queryDohRecord
    };
}));

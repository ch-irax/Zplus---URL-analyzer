/**
 * Zplus — Redirect Analysis Engine (Category E: Max 10 points)
 * Traces redirect chains safely, detects cross-domain hops, shorteners, loops, and malicious destinations.
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        const urlFeatures = require('./urlFeatures');
        module.exports = factory(urlFeatures);
    } else {
        root.ZplusEngine = root.ZplusEngine || {};
        root.ZplusEngine.redirectAnalyzer = factory(root.ZplusEngine.urlFeatures);
    }
}(typeof self !== 'undefined' ? self : this, function (urlFeatures) {
    'use strict';

    const URL_SHORTENERS = new Set([
        'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
        'buff.ly', 'rb.gy', 'cutt.ly', 'shorturl.at', 'tiny.cc', 'rebrand.ly'
    ]);

    function isShortenerDomain(hostname) {
        const clean = (hostname || '').toLowerCase();
        return URL_SHORTENERS.has(clean);
    }

    /**
     * Evaluate a redirect trace array or perform safe client-side meta/JS redirect inspection.
     * Each hop in `hops` has: { sourceUrl, statusCode, destinationUrl }
     */
    function evaluateRedirects(parsed, hopsInput, options = {}) {
        const originUrl = parsed.normalizedUrl;
        const originDomainInfo = urlFeatures.extractRegisteredDomain(parsed.hostname);
        const originRegistered = originDomainInfo.registeredDomain;

        const hops = Array.isArray(hopsInput) ? hopsInput : [];
        const redirectCount = hops.length;
        const isShortener = isShortenerDomain(parsed.hostname);
        const loopDetected = Boolean(options.loopDetected);
        const confirmedMaliciousDestination = Boolean(options.confirmedMaliciousDestination);

        const enrichedChain = [];
        let crossDomainRedirect = false;
        let finalUrl = originUrl;
        let finalDomain = originRegistered;

        if (hops.length === 0) {
            enrichedChain.push({
                hop: 1,
                sourceUrl: originUrl,
                statusCode: options.initialStatusCode || (options.inspectionStatus === 'OK' ? 200 : 'N/A'),
                destinationUrl: originUrl,
                sourceDomain: originRegistered,
                destDomain: originRegistered,
                isCrossDomain: false,
                riskContribution: 0
            });
        } else {
            hops.forEach((h, idx) => {
                let srcDom = originRegistered;
                let dstDom = originRegistered;
                try {
                    srcDom = urlFeatures.extractRegisteredDomain(new URL(h.sourceUrl).hostname).registeredDomain;
                } catch (_) {}
                try {
                    dstDom = urlFeatures.extractRegisteredDomain(new URL(h.destinationUrl).hostname).registeredDomain;
                } catch (_) {}

                const isCross = Boolean(srcDom && dstDom && srcDom !== dstDom);
                if (isCross) crossDomainRedirect = true;
                finalUrl = h.destinationUrl || finalUrl;
                finalDomain = dstDom || finalDomain;

                enrichedChain.push({
                    hop: idx + 1,
                    sourceUrl: h.sourceUrl,
                    statusCode: h.statusCode || '302',
                    destinationUrl: h.destinationUrl,
                    sourceDomain: srcDom,
                    destDomain: dstDom,
                    isCrossDomain: isCross,
                    riskContribution: isCross ? 5 : 1
                });
            });
        }

        const hasSuspiciousParams = /(?:redirect|url|next|goto|target|return|dest|continue)=https?%3A|https?:\/\//i.test(parsed.search) ||
            /(?:redirect|url|next|goto|target|return|dest|continue)=/i.test(parsed.search);

        const indicators = [];
        let points = 0;

        if (confirmedMaliciousDestination) {
            points += 10;
            indicators.push({
                name: 'Confirmed Malicious Redirect Destination',
                points: 10,
                severity: 'critical',
                evidence: finalUrl,
                explanation: 'Redirect chain terminates at a confirmed malicious destination.'
            });
        }

        if (redirectCount >= 4) {
            points += 6;
            indicators.push({
                name: 'Excessive Redirect Chain (4+ hops)',
                points: 6,
                severity: 'high',
                evidence: `${redirectCount} redirects`,
                explanation: 'Long redirect chains are commonly used to evade URL scanners.'
            });
        } else if (redirectCount >= 2) {
            points += 3;
            indicators.push({
                name: 'Multi-Hop Redirection',
                points: 3,
                severity: 'medium',
                evidence: `${redirectCount} redirects`,
                explanation: 'Multiple intermediate redirects before reaching final page.'
            });
        } else if (redirectCount === 1) {
            points += 1;
            indicators.push({
                name: 'Single Redirection Hop',
                points: 1,
                severity: 'low',
                evidence: `1 redirect (${enrichedChain[0].statusCode})`,
                explanation: 'URL redirects once before landing.'
            });
        }

        if (crossDomainRedirect && finalDomain !== originRegistered) {
            points += 5;
            indicators.push({
                name: 'Cross-Domain Redirection',
                points: 5,
                severity: 'medium',
                evidence: `${originRegistered} → ${finalDomain}`,
                explanation: 'Redirects user to an unrelated registered domain.'
            });
        }

        if (hasSuspiciousParams) {
            points += 3;
            indicators.push({
                name: 'Suspicious Redirect Parameter',
                points: 3,
                severity: 'medium',
                evidence: parsed.search.slice(0, 60),
                explanation: 'URL query string contains open-redirect style parameters.'
            });
        }

        if (isShortener && redirectCount === 0) {
            points += 2;
            indicators.push({
                name: 'URL Shortener Service',
                points: 2,
                severity: 'low',
                evidence: parsed.hostname,
                explanation: 'Uses a link shortener that masks the true destination.'
            });
        }

        if (loopDetected) {
            points += 4;
            indicators.push({
                name: 'Redirect Loop Detected',
                points: 4,
                severity: 'high',
                evidence: 'Circular redirection',
                explanation: 'Page redirects back to a previously visited URL.'
            });
        }

        const score = Math.min(10, points);

        return {
            category: 'Redirect Analysis',
            maxWeight: 10,
            score,
            rawPoints: points,
            inspectionStatus: options.inspectionStatus || 'OK',
            originUrl,
            finalUrl,
            originDomain: originRegistered,
            finalDomain,
            redirectCount,
            crossDomainRedirect,
            isShortener,
            loopDetected,
            hasSuspiciousParams,
            confirmedMaliciousDestination,
            chain: enrichedChain,
            indicators
        };
    }

    /**
     * Browser-safe redirect inspection via CORS proxy (max depth 5, never executes scripts).
     */
    async function inspectClientRedirects(parsed, fetchFn) {
        const doFetch = fetchFn || (typeof fetch === 'function' ? fetch.bind(globalThis) : null);
        if (!doFetch) {
            return evaluateRedirects(parsed, [], { inspectionStatus: 'UNKNOWN' });
        }

        const hops = [];
        let currentUrl = parsed.normalizedUrl;
        const visited = new Set([currentUrl]);
        let loopDetected = false;
        let inspectionStatus = 'UNKNOWN';

        for (let i = 0; i < 5; i++) {
            const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
            const timer = controller ? setTimeout(() => controller.abort(), 2500) : null;
            try {
                const proxyUrl = `https://api.allorigins.win/get?url=${encodeURIComponent(currentUrl)}`;
                const res = await doFetch(proxyUrl, { signal: controller ? controller.signal : undefined });
                if (timer) clearTimeout(timer);
                if (!res.ok) break;

                const data = await res.json();
                const html = data && data.contents;
                if (!html) break;
                inspectionStatus = 'OK';

                let nextUrl = null;
                let statusCode = 'Meta/JS';

                // Safe regex/DOMParser inspection without executing scripts
                const metaMatch = html.match(/<meta[^>]*http-equiv=["']?refresh["']?[^>]*content=["'][^"']*url=([^"'\s>]+)/i);
                if (metaMatch && metaMatch[1]) {
                    nextUrl = metaMatch[1];
                    statusCode = 'Meta-Refresh';
                } else {
                    const jsMatch = html.match(/(?:window\.)?location(?:\.href|\.replace)?\s*=?\s*\(?\s*['"](https?:\/\/[^'"]+)['"]/i);
                    if (jsMatch && jsMatch[1]) {
                        nextUrl = jsMatch[1];
                        statusCode = 'JS-Redirect';
                    }
                }

                if (!nextUrl) break;
                const resolved = new URL(nextUrl, currentUrl).href;
                if (visited.has(resolved)) {
                    loopDetected = true;
                    break;
                }
                visited.add(resolved);
                hops.push({ sourceUrl: currentUrl, statusCode, destinationUrl: resolved });
                currentUrl = resolved;
            } catch (_) {
                if (timer) clearTimeout(timer);
                break;
            }
        }

        return evaluateRedirects(parsed, hops, { inspectionStatus, loopDetected });
    }

    return {
        evaluateRedirects,
        inspectClientRedirects,
        isShortenerDomain
    };
}));

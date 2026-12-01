/**
 * Zplus — Domain Intelligence Engine (Category B: Max 20 points)
 * RDAP/WHOIS age, registrar, nameservers, brand impersonation, typosquatting, DGA, Punycode, TLD.
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        const urlFeatures = require('./urlFeatures');
        module.exports = factory(urlFeatures);
    } else {
        root.ZplusEngine = root.ZplusEngine || {};
        root.ZplusEngine.domainIntel = factory(root.ZplusEngine.urlFeatures);
    }
}(typeof self !== 'undefined' ? self : this, function (urlFeatures) {
    'use strict';

    const FAMOUS_BRANDS = [
        { name: 'paypal', official: ['paypal.com', 'paypal.me'] },
        { name: 'google', official: ['google.com', 'google.co.in', 'google.co.uk', 'googleapis.com', 'accounts.google.com'] },
        { name: 'microsoft', official: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com'] },
        { name: 'apple', official: ['apple.com', 'icloud.com'] },
        { name: 'amazon', official: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'aws.amazon.com'] },
        { name: 'facebook', official: ['facebook.com', 'fb.com', 'meta.com'] },
        { name: 'instagram', official: ['instagram.com'] },
        { name: 'netflix', official: ['netflix.com'] },
        { name: 'github', official: ['github.com', 'github.io'] },
        { name: 'wikipedia', official: ['wikipedia.org', 'wikimedia.org'] },
        { name: 'chase', official: ['chase.com'] },
        { name: 'bankofamerica', official: ['bankofamerica.com'] },
        { name: 'wellsfargo', official: ['wellsfargo.com'] },
        { name: 'citibank', official: ['citibank.com', 'citi.com'] },
        { name: 'coinbase', official: ['coinbase.com'] },
        { name: 'binance', official: ['binance.com', 'binance.us'] },
        { name: 'stripe', official: ['stripe.com'] },
        { name: 'dropbox', official: ['dropbox.com'] },
        { name: 'linkedin', official: ['linkedin.com'] },
        { name: 'docusign', official: ['docusign.com', 'docusign.net'] }
    ];

    const HIGH_RISK_TLDS = new Set([
        '.xyz', '.top', '.link', '.pw', '.tk', '.ga', '.ml', '.cf', '.gq',
        '.icu', '.work', '.loan', '.click', '.buzz', '.rest', '.surf', '.zip', '.mov'
    ]);

    function levenshtein(a, b) {
        const m = a.length;
        const n = b.length;
        const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
        for (let i = 0; i <= m; i++) dp[i][0] = i;
        for (let j = 0; j <= n; j++) dp[0][j] = j;
        for (let i = 1; i <= m; i++) {
            for (let j = 1; j <= n; j++) {
                const cost = a[i - 1] === b[j - 1] ? 0 : 1;
                dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
            }
        }
        return dp[m][n];
    }

    function detectHomograph(hostname) {
        const isPunycode = /(^|\.)xn--/i.test(hostname);
        const normalized = hostname.normalize('NFC');
        const cyrillic = /[\u0400-\u04FF]/;
        const latin = /[a-zA-Z]/;
        const greek = /[\u0370-\u03FF]/;

        let isMixedScript = false;
        const scripts = new Set();
        for (const part of normalized.split('.')) {
            const hasC = cyrillic.test(part);
            const hasL = latin.test(part);
            const hasG = greek.test(part);
            if (hasC) scripts.add('Cyrillic');
            if (hasL) scripts.add('Latin');
            if (hasG) scripts.add('Greek');
            if ((hasC && hasL) || (hasC && hasG) || (hasL && hasG)) {
                isMixedScript = true;
            }
        }

        return {
            detected: isPunycode || isMixedScript,
            isPunycode,
            isMixedScript,
            scripts: Array.from(scripts)
        };
    }

    function detectDgaPattern(domainInfo) {
        const sld = domainInfo.sld || '';
        if (sld.length < 6) {
            return { isDga: false, entropy: Number(urlFeatures.calculateEntropy(sld).toFixed(2)), reason: null };
        }
        const entropy = Number(urlFeatures.calculateEntropy(sld).toFixed(2));
        const vowels = (sld.match(/[aeiou]/gi) || []).length;
        const vowelRatio = vowels / sld.length;
        const consonantCluster = /[^aeiou0-9-]{5,}/i.test(sld);

        const isDga = entropy > 3.8 || (vowelRatio < 0.15 && sld.length > 8 && consonantCluster);
        let reason = null;
        if (entropy > 3.8) reason = `High label entropy (${entropy} bits/char)`;
        else if (isDga) reason = 'Abnormal consonant cluster / low vowel ratio';

        return { isDga, entropy, vowelRatio: Number(vowelRatio.toFixed(2)), reason };
    }

    function detectBrandImpersonation(hostname, domainInfo) {
        const registeredDomain = domainInfo.registeredDomain;
        const sld = domainInfo.sld;
        const subdomain = domainInfo.subdomain;

        for (const brand of FAMOUS_BRANDS) {
            if (brand.official.some(off => registeredDomain === off || registeredDomain.endsWith(`.${off}`))) {
                return { detected: false, targetBrand: null, method: null };
            }

            // 1. Subdomain masquerading (e.g. google.com.fake-site.example or login.paypal.fake-example.com)
            if (subdomain && subdomain.includes(brand.name)) {
                return {
                    detected: true,
                    targetBrand: brand.name,
                    method: 'Subdomain Brand Masquerading',
                    evidence: `Brand "${brand.name}" in subdomain of "${registeredDomain}"`
                };
            }

            // 2. Containment in registered SLD (e.g. paypal-security.com)
            if (sld.includes(brand.name) && sld !== brand.name) {
                return {
                    detected: true,
                    targetBrand: brand.name,
                    method: 'Brand Keyword Spoofing in Domain',
                    evidence: `"${brand.name}" embedded in "${registeredDomain}"`
                };
            }

            // 3. Typosquatting via Levenshtein distance <= 2 (e.g. paypa1, g00gle)
            if (sld.length >= 4 && brand.name.length >= 4) {
                const dist = levenshtein(sld.replace(/0/g, 'o').replace(/1/g, 'l'), brand.name);
                const rawDist = levenshtein(sld, brand.name);
                if ((rawDist > 0 && rawDist <= 2) || (dist === 0 && sld !== brand.name)) {
                    return {
                        detected: true,
                        targetBrand: brand.name,
                        method: 'Typosquatting / Homoglyph Substitution',
                        evidence: `"${sld}" closely mimics "${brand.name}"`
                    };
                }
            }
        }

        return { detected: false, targetBrand: null, method: null };
    }

    /**
     * Live RDAP Lookup (no API key required, CORS-friendly on rdap.org).
     * Returns status: 'OK' | 'UNKNOWN'
     */
    async function fetchRdapInfo(registeredDomain, fetchFn, timeoutMs = 4000) {
        if (!registeredDomain || /^(?:\d{1,3}\.){3}\d{1,3}$/.test(registeredDomain) || registeredDomain === 'localhost') {
            return { status: 'UNKNOWN', reason: 'Not a public domain name' };
        }
        const doFetch = fetchFn || (typeof fetch === 'function' ? fetch.bind(globalThis) : null);
        if (!doFetch) {
            return { status: 'UNKNOWN', reason: 'Fetch unavailable' };
        }

        const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

        try {
            const res = await doFetch(`https://rdap.org/domain/${encodeURIComponent(registeredDomain)}`, {
                headers: { 'Accept': 'application/rdap+json, application/json' },
                signal: controller ? controller.signal : undefined
            });
            if (timer) clearTimeout(timer);

            if (!res.ok) {
                return { status: 'UNKNOWN', reason: `RDAP HTTP ${res.status}` };
            }

            const data = await res.json();
            const events = Array.isArray(data.events) ? data.events : [];
            const regEvent = events.find(e => e.eventAction === 'registration');
            const expEvent = events.find(e => e.eventAction === 'expiration');

            const creationDate = regEvent ? regEvent.eventDate : null;
            const expirationDate = expEvent ? expEvent.eventDate : null;

            let domainAgeDays = null;
            if (creationDate) {
                const createdMs = Date.parse(creationDate);
                if (!Number.isNaN(createdMs)) {
                    domainAgeDays = Math.max(0, Math.floor((Date.now() - createdMs) / 86400000));
                }
            }

            let registrar = 'Unknown';
            if (Array.isArray(data.entities)) {
                const regEntity = data.entities.find(ent => Array.isArray(ent.roles) && ent.roles.includes('registrar'));
                if (regEntity && Array.isArray(regEntity.vcardArray) && Array.isArray(regEntity.vcardArray[1])) {
                    const fnEntry = regEntity.vcardArray[1].find(item => item[0] === 'fn');
                    if (fnEntry && fnEntry[3]) registrar = String(fnEntry[3]);
                } else if (regEntity && regEntity.handle) {
                    registrar = regEntity.handle;
                }
            }

            const nameservers = Array.isArray(data.nameservers)
                ? data.nameservers.map(ns => ns.ldhName).filter(Boolean).slice(0, 6)
                : [];

            return {
                status: 'OK',
                creationDate,
                expirationDate,
                domainAgeDays,
                registrar,
                nameservers
            };
        } catch (err) {
            if (timer) clearTimeout(timer);
            return { status: 'UNKNOWN', reason: err && err.name === 'AbortError' ? 'RDAP lookup timed out' : 'RDAP unavailable' };
        }
    }

    /**
     * Evaluate Domain Intelligence & compute risk points (Max 20).
     */
    function evaluateDomainIntelligence(parsed, rdapData, dnsSummary) {
        const domainInfo = urlFeatures.extractRegisteredDomain(parsed.hostname);
        const homograph = detectHomograph(parsed.hostname);
        const dga = detectDgaPattern(domainInfo);
        const brandImpersonation = parsed.isIp
            ? { detected: false, targetBrand: null, method: null }
            : detectBrandImpersonation(parsed.hostname, domainInfo);
        const suspiciousTld = HIGH_RISK_TLDS.has(domainInfo.tld);

        const rdap = rdapData || { status: 'UNKNOWN' };
        const indicators = [];
        let points = 0;

        // 1. Domain Age (from RDAP)
        if (rdap.status === 'OK' && typeof rdap.domainAgeDays === 'number') {
            if (rdap.domainAgeDays <= 7) {
                points += 12;
                indicators.push({ name: 'Newly Registered Domain (≤7d)', points: 12, severity: 'high', evidence: `${rdap.domainAgeDays} days old`, explanation: 'Domains registered within the last 7 days are heavily associated with disposable phishing campaigns.' });
            } else if (rdap.domainAgeDays <= 30) {
                points += 8;
                indicators.push({ name: 'Recent Domain Registration (≤30d)', points: 8, severity: 'medium', evidence: `${rdap.domainAgeDays} days old`, explanation: 'Domain registered less than 30 days ago.' });
            } else if (rdap.domainAgeDays <= 90) {
                points += 4;
                indicators.push({ name: 'Young Domain (≤90d)', points: 4, severity: 'low', evidence: `${rdap.domainAgeDays} days old`, explanation: 'Domain is under 90 days old.' });
            }
        }

        // 2. Brand Impersonation / Typosquatting (+15)
        if (brandImpersonation.detected) {
            points += 15;
            indicators.push({
                name: brandImpersonation.method,
                points: 15,
                severity: 'high',
                evidence: brandImpersonation.evidence,
                explanation: `Attempts to impersonate trusted brand "${brandImpersonation.targetBrand}".`
            });
        }

        // 3. Suspicious/random domain pattern or Homograph (+5, avoiding double-counting)
        if (homograph.detected) {
            points += 5;
            indicators.push({
                name: 'Punycode / Homograph Domain',
                points: 5,
                severity: 'high',
                evidence: homograph.isPunycode ? 'xn-- Punycode' : homograph.scripts.join('+'),
                explanation: 'Internationalized or mixed-script characters used to visually spoof ASCII letters.'
            });
        } else if (dga.isDga) {
            points += 5;
            indicators.push({
                name: 'Random / DGA Domain Pattern',
                points: 5,
                severity: 'medium',
                evidence: dga.reason,
                explanation: 'Registered domain label exhibits algorithmic randomness.'
            });
        }

        // 4. Suspicious DNS config (+5) if reported by DNS check
        if (dnsSummary && dnsSummary.suspiciousConfig) {
            points += 5;
            indicators.push({
                name: 'Suspicious DNS Configuration',
                points: 5,
                severity: 'medium',
                evidence: dnsSummary.suspiciousReason || 'Missing NS or private/invalid A record',
                explanation: 'Domain DNS records show anomalous or non-routable configuration.'
            });
        }

        // 5. Suspicious TLD (+3 — kept modest so standalone TLD never flags a site as malicious)
        if (suspiciousTld) {
            points += 3;
            indicators.push({
                name: 'High-Abuse TLD',
                points: 3,
                severity: 'low',
                evidence: domainInfo.tld,
                explanation: 'Top-level domain has elevated spam/phishing abuse rates.'
            });
        }

        const score = Math.min(20, points);

        return {
            category: 'Domain Intelligence',
            maxWeight: 20,
            score,
            rawPoints: points,
            registeredDomain: domainInfo.registeredDomain,
            tld: domainInfo.tld,
            subdomain: domainInfo.subdomain,
            subdomainCount: domainInfo.subdomainCount,
            rdapStatus: rdap.status,
            creationDate: rdap.creationDate || null,
            expirationDate: rdap.expirationDate || null,
            domainAgeDays: rdap.domainAgeDays ?? null,
            registrar: rdap.registrar || 'Unknown',
            nameservers: rdap.nameservers || [],
            homograph,
            dga,
            brandImpersonation,
            suspiciousTld,
            indicators
        };
    }

    return {
        fetchRdapInfo,
        evaluateDomainIntelligence,
        detectBrandImpersonation,
        detectHomograph,
        detectDgaPattern,
        HIGH_RISK_TLDS
    };
}));

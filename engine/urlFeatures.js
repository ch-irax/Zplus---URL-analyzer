/**
 * Zplus — URL Normalization, PSL Domain Parsing, Structure & Phishing Indicators
 * Works in both Browser (window.ZplusEngine) and Node.js (module.exports).
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.ZplusEngine = root.ZplusEngine || {};
        root.ZplusEngine.urlFeatures = factory();
    }
}(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    // Common multi-label public suffixes (PSL subset for accurate registered domain extraction)
    const MULTI_PART_SUFFIXES = new Set([
        'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk',
        'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
        'co.in', 'net.in', 'org.in', 'firm.in', 'gen.in', 'ind.in', 'ac.in', 'gov.in',
        'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
        'com.br', 'net.br', 'org.br', 'gov.br',
        'com.sg', 'org.sg', 'edu.sg', 'gov.sg',
        'co.nz', 'org.nz', 'govt.nz',
        'co.za', 'org.za', 'gov.za',
        'com.mx', 'org.mx', 'gob.mx',
        'com.cn', 'net.cn', 'org.cn', 'gov.cn',
        'com.hk', 'org.hk', 'edu.hk', 'gov.hk',
        'com.tw', 'org.tw', 'edu.tw', 'gov.tw',
        'co.kr', 'or.kr', 'go.kr',
        'com.tr', 'org.tr', 'gov.tr',
        'com.ar', 'com.co', 'com.pe', 'com.ve',
        'co.id', 'or.id', 'web.id', 'go.id',
        'co.th', 'in.th', 'ac.th', 'go.th',
        'com.my', 'org.my', 'gov.my',
        'com.ph', 'org.ph', 'gov.ph',
        'com.vn', 'org.vn', 'gov.vn',
        'com.pk', 'org.pk', 'gov.pk',
        'com.bd', 'org.bd', 'gov.bd',
        'com.ng', 'org.ng', 'gov.ng',
        'com.eg', 'org.eg', 'gov.eg',
        'co.il', 'org.il', 'gov.il',
        'eu.org', 'uk.com', 'us.com', 'de.com', 'jp.net'
    ]);

    const SUSPICIOUS_EXTENSIONS = [
        '.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse',
        '.msi', '.dll', '.apk', '.iso', '.img', '.hta', '.jar', '.zip', '.rar', '.7z'
    ];

    const PHISHING_KEYWORDS = [
        'login', 'signin', 'verify', 'secure', 'account', 'update', 'password',
        'credential', 'banking', 'wallet', 'payment', 'suspended', 'urgent',
        'free', 'reward', 'claim', 'gift', 'authentication', 'recovery'
    ];

    const LURE_KEYWORDS = new Set(['free', 'reward', 'claim', 'gift', 'urgent', 'suspended']);
    const CREDENTIAL_KEYWORDS = new Set([
        'login', 'signin', 'verify', 'secure', 'account', 'update',
        'password', 'credential', 'banking', 'wallet', 'payment', 'authentication', 'recovery'
    ]);

    const TRUSTED_COMMON_DOMAINS = new Set([
        'google.com', 'github.com', 'microsoft.com', 'wikipedia.org', 'apple.com',
        'amazon.com', 'paypal.com', 'netflix.com', 'facebook.com', 'instagram.com',
        'linkedin.com', 'twitter.com', 'x.com', 'chase.com', 'bankofamerica.com',
        'wellsfargo.com', 'coinbase.com', 'binance.com', 'cloudflare.com', 'mozilla.org'
    ]);

    function calculateEntropy(str) {
        if (!str || str.length === 0) return 0;
        const len = str.length;
        const freq = Object.create(null);
        for (let i = 0; i < len; i++) {
            const ch = str[i];
            freq[ch] = (freq[ch] || 0) + 1;
        }
        let entropy = 0;
        for (const ch in freq) {
            const p = freq[ch] / len;
            entropy -= p * Math.log2(p);
        }
        return entropy;
    }

    /**
     * Validates and normalizes user-supplied URL input.
     * Rejects malformed URLs like "not-a-url", "https://", "ht!tp://google.com", or empty input.
     */
    function parseAndNormalizeUrl(rawInput) {
        if (typeof rawInput !== 'string') {
            return { valid: false, error: 'URL input must be a string.' };
        }
        const trimmed = rawInput.trim();
        if (!trimmed) {
            return { valid: false, error: 'URL input cannot be empty.' };
        }
        if (/\s/.test(trimmed)) {
            return { valid: false, error: 'URL cannot contain whitespace.' };
        }

        // Reject malformed scheme characters like ht!tp://
        const schemeMatch = trimmed.match(/^([a-zA-Z0-9+.-]*[^a-zA-Z0-9+.-]+.*):\/\//);
        if (schemeMatch) {
            return { valid: false, error: `Malformed URL scheme: "${schemeMatch[1]}://"` };
        }

        // Reject explicit non-http(s) schemes
        if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
            return { valid: false, error: 'Only HTTP and HTTPS URLs are supported.' };
        }

        // Reject bare scheme like "https://" or "http://"
        if (/^https?:\/\/$/i.test(trimmed)) {
            return { valid: false, error: 'URL is missing a hostname.' };
        }

        const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

        let parsed;
        try {
            parsed = new URL(withScheme);
        } catch (e) {
            return { valid: false, error: 'Invalid URL format.' };
        }

        const hostname = (parsed.hostname || '').toLowerCase();
        if (!hostname) {
            return { valid: false, error: 'URL is missing a valid hostname.' };
        }

        const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.includes(':');
        if (isIp && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
            const octets = hostname.split('.').map(Number);
            if (octets.some(o => o < 0 || o > 255)) {
                return { valid: false, error: 'Invalid IPv4 address in URL.' };
            }
        } else if (!isIp) {
            // Must contain at least one dot and valid TLD (unless localhost)
            if (hostname !== 'localhost' && (!hostname.includes('.') || hostname.endsWith('.'))) {
                return { valid: false, error: 'Hostname is not a valid domain name (e.g. "not-a-url").' };
            }
            const tld = hostname.split('.').pop();
            if (hostname !== 'localhost' && (!tld || tld.length < 2 || !/^[a-z0-9-]+$/i.test(tld))) {
                return { valid: false, error: 'Invalid top-level domain.' };
            }
        }

        return {
            valid: true,
            originalUrl: trimmed,
            normalizedUrl: parsed.href,
            protocol: parsed.protocol,
            isHttps: parsed.protocol === 'https:',
            hostname,
            port: parsed.port || '',
            pathname: parsed.pathname || '/',
            search: parsed.search || '',
            hash: parsed.hash || '',
            hasAtSymbol: trimmed.includes('@') || (parsed.username !== '' || parsed.password !== ''),
            isIp
        };
    }

    /**
     * Public Suffix List-aware domain extraction.
     * Example: login.paypal.fake-example.com -> registeredDomain: "fake-example.com", subdomain: "login.paypal"
     */
    function extractRegisteredDomain(hostname) {
        const clean = (hostname || '').toLowerCase().replace(/\.$/, '');
        if (!clean) {
            return { registeredDomain: '', sld: '', tld: '', subdomain: '', subdomainLabels: [], subdomainCount: 0 };
        }

        const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(clean) || clean.includes(':');
        if (isIp || clean === 'localhost') {
            return {
                registeredDomain: clean,
                sld: clean,
                tld: '',
                subdomain: '',
                subdomainLabels: [],
                subdomainCount: 0
            };
        }

        const parts = clean.split('.').filter(Boolean);
        if (parts.length <= 2) {
            return {
                registeredDomain: clean,
                sld: parts[0] || '',
                tld: parts.length === 2 ? `.${parts[1]}` : '',
                subdomain: '',
                subdomainLabels: [],
                subdomainCount: 0
            };
        }

        const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
        let suffixLen = 1;
        if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
            suffixLen = 2;
        }

        const tld = `.${parts.slice(parts.length - suffixLen).join('.')}`;
        const sld = parts[parts.length - suffixLen - 1] || '';
        const registeredDomain = parts.slice(parts.length - suffixLen - 1).join('.');
        const subdomainLabels = parts.slice(0, parts.length - suffixLen - 1);
        const subdomain = subdomainLabels.join('.');

        return {
            registeredDomain,
            sld,
            tld,
            subdomain,
            subdomainLabels,
            subdomainCount: subdomainLabels.length
        };
    }

    /**
     * Category C: URL Structure Analysis (Max 15 points)
     */
    function analyzeUrlStructure(parsed) {
        const url = parsed.normalizedUrl;
        const hostname = parsed.hostname;
        const domainInfo = extractRegisteredDomain(hostname);
        const pathAndQuery = `${parsed.pathname}${parsed.search}`;

        const totalLength = url.length;
        const hostnameLength = hostname.length;
        const domainLength = domainInfo.registeredDomain.length;
        const subdomainCount = domainInfo.subdomainCount;
        const pathLength = parsed.pathname.length;

        let queryParamCount = 0;
        try {
            const sp = new URLSearchParams(parsed.search);
            queryParamCount = Array.from(sp.keys()).length;
        } catch (_) {
            queryParamCount = parsed.search ? parsed.search.split('&').length : 0;
        }

        const specialChars = url.match(/[^a-zA-Z0-9]/g) || [];
        const specialCharCount = specialChars.length;
        const hyphenCount = (hostname.match(/-/g) || []).length;
        const digitCount = (url.match(/\d/g) || []).length;
        const digitPercentage = totalLength > 0 ? Number(((digitCount / totalLength) * 100).toFixed(1)) : 0;
        const urlEntropy = Number(calculateEntropy(url).toFixed(2));

        const hasAtSymbol = parsed.hasAtSymbol || url.includes('@');
        const hasConsecutiveSeparators = /(\/\/(?!$)|--|\.\.|__)/.test(url.replace(/^https?:\/\//i, ''));
        const hasUrlEncoding = /%[0-9A-Fa-f]{2}/.test(url);
        const hasDoubleUrlEncoding = /%25[0-9A-Fa-f]{2}/.test(url);
        const isPunycode = /(^|\.)xn--/i.test(hostname);

        const portNum = parsed.port ? parseInt(parsed.port, 10) : null;
        const isUnusualPort = Boolean(portNum && portNum !== 80 && portNum !== 443);

        const lowerPath = parsed.pathname.toLowerCase();
        const suspiciousExtension = SUSPICIOUS_EXTENSIONS.find(ext => lowerPath.endsWith(ext)) || null;
        const suspiciousFragment = Boolean(parsed.hash && /(login|verify|token|http|script|<|>)/i.test(parsed.hash));
        const hasEmbeddedUrl = /https?:\/\//i.test(pathAndQuery);
        const redirectParamMatches = pathAndQuery.match(/(?:redirect|url|next|goto|target|return|dest|continue)=/gi) || [];
        const excessiveRedirectParams = redirectParamMatches.length > 0;

        // Calculate score (max 15, avoiding duplicate penalties)
        const indicators = [];
        let points = 0;

        if (parsed.isIp) {
            points += 6;
            indicators.push({ name: 'IP-based URL', points: 6, severity: 'high', evidence: hostname, explanation: 'Uses a raw IP address instead of a registered domain name.' });
        }
        if (hasAtSymbol) {
            points += 5;
            indicators.push({ name: '@ Symbol in URL', points: 5, severity: 'high', evidence: '@', explanation: 'The @ symbol can disguise the true destination host in browsers.' });
        }
        if (hasDoubleUrlEncoding || hasEmbeddedUrl || hasConsecutiveSeparators) {
            points += 5;
            const reasons = [];
            if (hasDoubleUrlEncoding) reasons.push('double URL encoding');
            if (hasEmbeddedUrl) reasons.push('embedded URL in path/query');
            if (hasConsecutiveSeparators) reasons.push('consecutive separators');
            indicators.push({ name: 'URL Obfuscation', points: 5, severity: 'high', evidence: reasons.join(', '), explanation: 'Structural obfuscation often used to evade filters.' });
        }
        if (urlEntropy > 4.3 && totalLength > 45) {
            points += 4;
            indicators.push({ name: 'High URL Entropy', points: 4, severity: 'medium', evidence: `${urlEntropy} bits/char`, explanation: 'Random-looking URL string indicating generated tokens or obfuscation.' });
        }
        if (totalLength > 100) {
            points += 3;
            indicators.push({ name: 'Excessive URL Length', points: 3, severity: 'low', evidence: `${totalLength} chars`, explanation: 'Unusually long URLs can hide suspicious destinations on small screens.' });
        }
        if (subdomainCount >= 3) {
            points += 3;
            indicators.push({ name: 'Excessive Subdomains', points: 3, severity: 'medium', evidence: `${subdomainCount} subdomains (${domainInfo.subdomain})`, explanation: 'Deep subdomain nesting can masquerade as legitimate brand paths.' });
        }
        if (isUnusualPort) {
            points += 3;
            indicators.push({ name: 'Non-Standard Port', points: 3, severity: 'medium', evidence: `:${portNum}`, explanation: 'Serving web pages on non-standard ports outside 80/443.' });
        }
        if (suspiciousExtension) {
            points += 3;
            indicators.push({ name: 'Suspicious File Extension', points: 3, severity: 'high', evidence: suspiciousExtension, explanation: 'URL points directly to an executable or archive payload type.' });
        }
        if (hyphenCount >= 3) {
            points += 2;
            indicators.push({ name: 'Suspicious Hostname Hyphens', points: 2, severity: 'low', evidence: `${hyphenCount} hyphens`, explanation: 'Multiple hyphens in the hostname are common in spoofed lookalike domains.' });
        }

        const score = Math.min(15, points);

        return {
            category: 'URL Structure Analysis',
            maxWeight: 15,
            score,
            rawPoints: points,
            domainInfo,
            metrics: {
                totalLength,
                hostnameLength,
                domainLength,
                subdomainCount,
                pathLength,
                queryParamCount,
                specialCharCount,
                hyphenCount,
                digitCount,
                digitPercentage,
                urlEntropy,
                isIpAddress: parsed.isIp,
                hasAtSymbol,
                hasConsecutiveSeparators,
                hasUrlEncoding,
                hasDoubleUrlEncoding,
                isPunycode,
                port: portNum || (parsed.isHttps ? 443 : 80),
                isUnusualPort,
                suspiciousExtension,
                suspiciousFragment,
                hasEmbeddedUrl,
                excessiveRedirectParams
            },
            indicators
        };
    }

    /**
     * Category D: Contextual Phishing Indicators (Max 15 points)
     * Ensures github.com/login is NOT flagged, while secure-paypal-account-verify.fake-example.com IS flagged.
     */
    function analyzePhishingIndicators(parsed, domainIntel) {
        const domainInfo = extractRegisteredDomain(parsed.hostname);
        const registeredDomain = domainInfo.registeredDomain;
        const hostLabels = parsed.hostname.toLowerCase();
        const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();

        const hostMatches = PHISHING_KEYWORDS.filter(kw => hostLabels.includes(kw));
        const pathMatches = PHISHING_KEYWORDS.filter(kw => !hostMatches.includes(kw) && pathAndQuery.includes(kw));
        const allMatches = [...new Set([...hostMatches, ...pathMatches])];

        const isTrustedDomain = TRUSTED_COMMON_DOMAINS.has(registeredDomain);
        const hasBrandImpersonation = Boolean(domainIntel && domainIntel.brandImpersonation && domainIntel.brandImpersonation.detected);
        const isSuspiciousTld = Boolean(domainIntel && domainIntel.suspiciousTld);

        const indicators = [];
        let points = 0;

        if (isTrustedDomain && !hasBrandImpersonation) {
            // Known legitimate site (e.g., github.com/login)
            return {
                category: 'Phishing Indicators',
                maxWeight: 15,
                score: 0,
                rawPoints: 0,
                hostKeywords: hostMatches,
                pathKeywords: pathMatches,
                allKeywords: allMatches,
                contextualNote: allMatches.length > 0
                    ? `Benign keyword context on verified domain (${registeredDomain}).`
                    : 'No suspicious phishing terms detected.',
                indicators: []
            };
        }

        // Hostname keyword combinations carry high contextual signal
        if (hostMatches.length >= 3) {
            points += 8;
            indicators.push({
                name: 'Stacked Hostname Phishing Terms',
                points: 8,
                severity: 'high',
                evidence: hostMatches.join(', '),
                explanation: 'Multiple credential/security terms stacked directly inside the domain name.'
            });
        } else if (hostMatches.length === 2) {
            points += 5;
            indicators.push({
                name: 'Combined Hostname Phishing Terms',
                points: 5,
                severity: 'medium',
                evidence: hostMatches.join(', '),
                explanation: 'Multiple sensitive keywords paired inside the hostname.'
            });
        } else if (hostMatches.length === 1) {
            // Single keyword in hostname only adds risk when combined with other suspicious context
            if (hasBrandImpersonation || isSuspiciousTld || parsed.isIp || hostLabels.includes('-')) {
                points += 3;
                indicators.push({
                    name: 'Contextual Hostname Keyword',
                    points: 3,
                    severity: 'medium',
                    evidence: hostMatches[0],
                    explanation: 'Sensitive term in hostname combined with hyphenation, IP host, or impersonation.'
                });
            }
        }

        // Lure / urgency terms (free, reward, claim, gift, urgent, suspended)
        const lureMatches = allMatches.filter(kw => LURE_KEYWORDS.has(kw));
        if (lureMatches.length >= 2) {
            points += 5;
            indicators.push({
                name: 'Social Engineering Lure Terms',
                points: 5,
                severity: 'high',
                evidence: lureMatches.join(', '),
                explanation: 'Combines urgency or prize/reward terms typical of phishing lures.'
            });
        } else if (lureMatches.length === 1 && (hostMatches.length > 0 || pathMatches.length > 0)) {
            points += 3;
            indicators.push({
                name: 'Urgency / Reward Lure Term',
                points: 3,
                severity: 'medium',
                evidence: lureMatches[0],
                explanation: 'Contains social-engineering lure wording alongside action terms.'
            });
        }

        // Brand impersonation + credential keywords synergy
        const credMatches = allMatches.filter(kw => CREDENTIAL_KEYWORDS.has(kw));
        if (hasBrandImpersonation && credMatches.length > 0) {
            points += 5;
            indicators.push({
                name: 'Brand + Credential Keyword Combination',
                points: 5,
                severity: 'high',
                evidence: `${domainIntel.brandImpersonation.targetBrand} + [${credMatches.slice(0, 3).join(', ')}]`,
                explanation: 'Combines an impersonated brand name with credential harvesting terminology.'
            });
        }

        // Path-only credential keyword (e.g. /login) on an IP or brand-impersonating host
        if (pathMatches.length > 0 && hostMatches.length === 0 && (parsed.isIp || hasBrandImpersonation)) {
            points += 3;
            indicators.push({
                name: 'Credential Path on Suspicious Host',
                points: 3,
                severity: 'medium',
                evidence: pathMatches.join(', '),
                explanation: 'Login/verification path hosted on an IP address or impersonated domain.'
            });
        }

        const score = Math.min(15, points);

        return {
            category: 'Phishing Indicators',
            maxWeight: 15,
            score,
            rawPoints: points,
            hostKeywords: hostMatches,
            pathKeywords: pathMatches,
            allKeywords: allMatches,
            contextualNote: indicators.length === 0 && allMatches.length > 0
                ? `Single generic term (${allMatches.join(', ')}) without corroborating malicious context.`
                : (indicators.length > 0 ? 'Contextual keyword risk identified.' : 'No suspicious phishing terms detected.'),
            indicators
        };
    }

    return {
        parseAndNormalizeUrl,
        extractRegisteredDomain,
        analyzeUrlStructure,
        analyzePhishingIndicators,
        calculateEntropy,
        TRUSTED_COMMON_DOMAINS,
        PHISHING_KEYWORDS
    };
}));

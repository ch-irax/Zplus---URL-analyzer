/**
 * Zplus — Website Content Analysis Engine (Category G: Max 5 points)
 * Inspects HTML metadata, forms, credential fields, external scripts, and brand mismatch
 * without executing any untrusted page JavaScript.
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        const urlFeatures = require('./urlFeatures');
        module.exports = factory(urlFeatures);
    } else {
        root.ZplusEngine = root.ZplusEngine || {};
        root.ZplusEngine.contentAnalyzer = factory(root.ZplusEngine.urlFeatures);
    }
}(typeof self !== 'undefined' ? self : this, function (urlFeatures) {
    'use strict';

    const KNOWN_BRANDS = [
        'paypal', 'google', 'microsoft', 'apple', 'amazon', 'facebook',
        'instagram', 'netflix', 'github', 'chase', 'bankofamerica', 'wellsfargo',
        'coinbase', 'binance', 'stripe', 'docusign'
    ];

    /**
     * Parses HTML safely without executing scripts.
     * Works with Browser DOMParser or lightweight regex/string extraction in Node.
     */
    function analyzeHtmlContent(html, parsed, domainIntel, options = {}) {
        const domainInfo = urlFeatures.extractRegisteredDomain(parsed.hostname);
        const registeredDomain = domainInfo.registeredDomain;
        const isTrusted = urlFeatures.TRUSTED_COMMON_DOMAINS.has(registeredDomain);

        if (!html || typeof html !== 'string') {
            return {
                category: 'Website Content Analysis',
                maxWeight: 5,
                score: 0,
                rawPoints: 0,
                status: 'UNAVAILABLE',
                previewMode: options.previewMode || 'unavailable',
                title: null,
                metaDescription: null,
                formsCount: 0,
                hasLoginForm: false,
                hasPasswordField: false,
                hasEmailOrUsernameField: false,
                hasPaymentField: false,
                hasHiddenForm: false,
                externalFormTargets: [],
                externalScriptDomains: [],
                detectedBrands: [],
                titleDomainMismatch: false,
                verifiedCredentialHarvesting: false,
                indicators: []
            };
        }

        let title = '';
        let metaDescription = '';
        let formsCount = 0;
        let hasPasswordField = false;
        let hasEmailOrUsernameField = false;
        let hasPaymentField = false;
        let hasHiddenForm = false;
        const externalFormTargets = [];
        const externalScriptDomains = new Set();
        let hasSuspiciousScript = false;

        if (typeof DOMParser !== 'undefined') {
            const doc = new DOMParser().parseFromString(html, 'text/html');
            title = (doc.title || '').trim();
            const metaDescEl = doc.querySelector('meta[name="description"], meta[property="og:description"]');
            metaDescription = metaDescEl ? (metaDescEl.getAttribute('content') || '').trim() : '';

            const forms = doc.querySelectorAll('form');
            formsCount = forms.length;
            forms.forEach(form => {
                const style = (form.getAttribute('style') || '').toLowerCase();
                if (style.includes('display:none') || style.includes('visibility:hidden') || form.hasAttribute('hidden')) {
                    hasHiddenForm = true;
                }
                const action = form.getAttribute('action') || '';
                if (action && /^https?:\/\//i.test(action)) {
                    try {
                        const actionHost = new URL(action).hostname.toLowerCase();
                        const actionReg = urlFeatures.extractRegisteredDomain(actionHost).registeredDomain;
                        if (actionReg && actionReg !== registeredDomain) {
                            externalFormTargets.push(actionHost);
                        }
                    } catch (_) {}
                }
            });

            hasPasswordField = doc.querySelectorAll('input[type="password"]').length > 0;
            hasEmailOrUsernameField = doc.querySelectorAll('input[type="email"], input[name*="user" i], input[name*="email" i], input[name*="login" i]').length > 0;
            hasPaymentField = doc.querySelectorAll('input[name*="card" i], input[name*="cvv" i], input[name*="ccnum" i], input[autocomplete="cc-number"]').length > 0;

            doc.querySelectorAll('script').forEach(sc => {
                const src = sc.getAttribute('src');
                if (src && /^https?:\/\//i.test(src)) {
                    try {
                        const scHost = new URL(src).hostname.toLowerCase();
                        const scReg = urlFeatures.extractRegisteredDomain(scHost).registeredDomain;
                        if (scReg && scReg !== registeredDomain) externalScriptDomains.add(scHost);
                    } catch (_) {}
                }
                const code = sc.textContent || '';
                if (/\b(eval\(|atob\(|fromCharCode|unescape\()\b/.test(code)) {
                    hasSuspiciousScript = true;
                }
            });
        } else {
            // Safe static regex fallback for Node environments without DOMParser
            const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
            title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : '';

            const metaMatch = html.match(/<meta[^>]*name=["']description["'][^>]*content=["']([^"']*)["']/i);
            metaDescription = metaMatch ? metaMatch[1].trim() : '';

            const formMatches = html.match(/<form\b[^>]*>/gi) || [];
            formsCount = formMatches.length;
            for (const fTag of formMatches) {
                if (/display\s*:\s*none|visibility\s*:\s*hidden|\bhidden\b/i.test(fTag)) {
                    hasHiddenForm = true;
                }
                const actMatch = fTag.match(/action=["'](https?:\/\/[^"']+)["']/i);
                if (actMatch && actMatch[1]) {
                    try {
                        const actionHost = new URL(actMatch[1]).hostname.toLowerCase();
                        const actionReg = urlFeatures.extractRegisteredDomain(actionHost).registeredDomain;
                        if (actionReg && actionReg !== registeredDomain) {
                            externalFormTargets.push(actionHost);
                        }
                    } catch (_) {}
                }
            }

            hasPasswordField = /<input[^>]*type=["']?password["']?/i.test(html);
            hasEmailOrUsernameField = /<input[^>]*(?:type=["']?email["']?|name=["'][^"']*(?:user|email|login)[^"']*["'])/i.test(html);
            hasPaymentField = /<input[^>]*(?:name=["'][^"']*(?:card|cvv|ccnum)[^"']*["']|autocomplete=["']cc-number["'])/i.test(html);

            const scriptSrcMatches = html.matchAll(/<script[^>]*src=["'](https?:\/\/[^"']+)["']/gi);
            for (const m of scriptSrcMatches) {
                try {
                    const scHost = new URL(m[1]).hostname.toLowerCase();
                    const scReg = urlFeatures.extractRegisteredDomain(scHost).registeredDomain;
                    if (scReg && scReg !== registeredDomain) externalScriptDomains.add(scHost);
                } catch (_) {}
            }
            if (/\b(eval\(|atob\(|fromCharCode|unescape\()\b/.test(html)) {
                hasSuspiciousScript = true;
            }
        }

        const hasLoginForm = formsCount > 0 && (hasPasswordField || hasEmailOrUsernameField);
        const lowerTitle = title.toLowerCase();
        const lowerHtml = html.toLowerCase();

        const detectedBrands = [];
        for (const brand of KNOWN_BRANDS) {
            if ((lowerTitle.includes(brand) || lowerHtml.includes(`logo` ) && lowerTitle.includes(brand)) && !registeredDomain.includes(brand)) {
                detectedBrands.push(brand);
            }
        }
        const titleDomainMismatch = detectedBrands.length > 0;
        const hasExternalFormSubmission = externalFormTargets.length > 0;
        const isSuspiciousHost = Boolean(
            (domainIntel && (domainIntel.brandImpersonation?.detected || domainIntel.suspiciousTld || (domainIntel.domainAgeDays !== null && domainIntel.domainAgeDays <= 30))) ||
            parsed.isIp
        );

        const indicators = [];
        let points = 0;

        if (titleDomainMismatch) {
            points += 5;
            indicators.push({
                name: 'Content Brand Impersonation',
                points: 5,
                severity: 'high',
                evidence: `Page title "${title.slice(0, 50)}" mentions [${detectedBrands.join(', ')}] on "${registeredDomain}"`,
                explanation: 'Website title/branding does not match the registered domain.'
            });
        }

        if (hasExternalFormSubmission) {
            points += 5;
            indicators.push({
                name: 'External Form Submission',
                points: 5,
                severity: 'high',
                evidence: externalFormTargets.slice(0, 3).join(', '),
                explanation: 'HTML form submits user input to a different external domain.'
            });
        }

        if (hasPasswordField && !isTrusted) {
            points += 3;
            indicators.push({
                name: 'Password Collection Detected',
                points: 3,
                severity: isSuspiciousHost ? 'high' : 'low',
                evidence: 'input[type="password"]',
                explanation: 'Page contains a password input field.'
            });
        }

        if (hasPaymentField && !isTrusted) {
            points += 3;
            indicators.push({
                name: 'Payment Information Collection',
                points: 3,
                severity: 'high',
                evidence: 'Credit card / CVV input fields',
                explanation: 'Page requests payment card information.'
            });
        }

        if (hasLoginForm && isSuspiciousHost && !hasPasswordField) {
            points += 2;
            indicators.push({
                name: 'Login Form on Suspicious Domain',
                points: 2,
                severity: 'medium',
                evidence: `${formsCount} form(s)`,
                explanation: 'Login form hosted on a newly registered, IP-based, or suspicious domain.'
            });
        }

        if (hasHiddenForm) {
            points += 2;
            indicators.push({
                name: 'Hidden Form Element',
                points: 2,
                severity: 'medium',
                evidence: 'display:none / hidden form',
                explanation: 'Hidden forms can be used for silent credential or CSRF submission.'
            });
        }

        if (hasSuspiciousScript) {
            points += 2;
            indicators.push({
                name: 'Obfuscated Script Patterns',
                points: 2,
                severity: 'medium',
                evidence: 'eval / atob / fromCharCode',
                explanation: 'Page HTML contains obfuscated JavaScript primitives.'
            });
        }

        // Verified credential harvesting: password/payment collection + (external exfiltration OR brand impersonation)
        const verifiedCredentialHarvesting = Boolean(
            (hasPasswordField || hasPaymentField) &&
            (hasExternalFormSubmission || titleDomainMismatch || (domainIntel && domainIntel.brandImpersonation?.detected))
        );

        const score = Math.min(5, points);

        return {
            category: 'Website Content Analysis',
            maxWeight: 5,
            score,
            rawPoints: points,
            status: 'OK',
            previewMode: options.previewMode || 'live',
            title: title || 'Untitled Page',
            metaDescription: metaDescription || null,
            formsCount,
            hasLoginForm,
            hasPasswordField,
            hasEmailOrUsernameField,
            hasPaymentField,
            hasHiddenForm,
            externalFormTargets,
            externalScriptDomains: Array.from(externalScriptDomains).slice(0, 10),
            detectedBrands,
            titleDomainMismatch,
            verifiedCredentialHarvesting,
            indicators
        };
    }

    async function inspectClientContent(parsed, domainIntel, fetchFn) {
        const doFetch = fetchFn || (typeof fetch === 'function' ? fetch.bind(globalThis) : null);
        if (!doFetch) {
            return analyzeHtmlContent(null, parsed, domainIntel, { previewMode: 'unavailable' });
        }

        const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = controller ? setTimeout(() => controller.abort(), 3500) : null;
        try {
            const proxyUrl = `https://api.allorigins.win/get?url=${encodeURIComponent(parsed.normalizedUrl)}`;
            const res = await doFetch(proxyUrl, { signal: controller ? controller.signal : undefined });
            if (timer) clearTimeout(timer);
            if (!res.ok) {
                return analyzeHtmlContent(null, parsed, domainIntel, { previewMode: 'unavailable' });
            }
            const data = await res.json();
            if (!data || !data.contents) {
                return analyzeHtmlContent(null, parsed, domainIntel, { previewMode: 'unavailable' });
            }
            return analyzeHtmlContent(data.contents, parsed, domainIntel, { previewMode: 'live' });
        } catch (_) {
            if (timer) clearTimeout(timer);
            return analyzeHtmlContent(null, parsed, domainIntel, { previewMode: 'unavailable' });
        }
    }

    return {
        analyzeHtmlContent,
        inspectClientContent
    };
}));

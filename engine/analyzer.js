/**
 * Zplus — Unified Modular Threat Intelligence Orchestrator
 * Coordinates all 7 analysis categories, Risk Scoring, Confidence, and Report Generation.
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory(
            require('./urlFeatures'),
            require('./domainIntel'),
            require('./threatIntel'),
            require('./dnsTls'),
            require('./redirectAnalyzer'),
            require('./contentAnalyzer'),
            require('./riskScoring')
        );
    } else {
        root.ZplusEngine = root.ZplusEngine || {};
        root.ZplusEngine.analyzer = factory(
            root.ZplusEngine.urlFeatures,
            root.ZplusEngine.domainIntel,
            root.ZplusEngine.threatIntel,
            root.ZplusEngine.dnsTls,
            root.ZplusEngine.redirectAnalyzer,
            root.ZplusEngine.contentAnalyzer,
            root.ZplusEngine.riskScoring
        );
    }
}(typeof self !== 'undefined' ? self : this, function (
    urlFeatures,
    domainIntel,
    threatIntel,
    dnsTls,
    redirectAnalyzer,
    contentAnalyzer,
    riskScoring
) {
    'use strict';

    /**
     * Runs the complete modular analysis pipeline for a given URL string.
     * Supports `options.offline` or precomputed fixtures for deterministic unit testing.
     */
    async function analyzeUrl(rawUrl, options = {}) {
        const analyzedAt = new Date().toISOString();
        const parsed = urlFeatures.parseAndNormalizeUrl(rawUrl);

        if (!parsed.valid) {
            return {
                valid: false,
                error: parsed.error,
                originalUrl: rawUrl,
                analyzedAt
            };
        }

        const urlStructure = urlFeatures.analyzeUrlStructure(parsed);
        const registeredDomain = urlStructure.domainInfo.registeredDomain;

        // Run network-dependent telemetry in parallel with full fault isolation
        let rdapResult = { status: 'UNKNOWN' };
        let threatResult = null;
        let dnsTlsResult = null;
        let redirectResult = null;

        if (options.offline) {
            rdapResult = options.rdapData || { status: 'UNKNOWN' };
            threatResult = await threatIntel.evaluateThreatIntelligence(parsed, {
                precomputedSources: options.threatSources || [],
                omitUnconfiguredPlaceholders: options.omitUnconfiguredPlaceholders
            });
            dnsTlsResult = await dnsTls.evaluateDnsAndTls(parsed, {
                precomputedDns: options.dnsData || { status: 'UNKNOWN', A: [], AAAA: [], MX: [], NS: [], CNAME: [] },
                precomputedTls: options.tlsData || { status: parsed.isHttps ? 'VALID' : 'HTTP_ONLY', valid: parsed.isHttps, expired: false, note: parsed.isHttps ? 'Simulated HTTPS' : 'Plain HTTP' }
            });
            redirectResult = redirectAnalyzer.evaluateRedirects(parsed, options.redirectHops || [], {
                inspectionStatus: options.redirectInspectionStatus || 'OK',
                confirmedMaliciousDestination: Boolean(options.confirmedMaliciousDestination),
                loopDetected: Boolean(options.loopDetected)
            });
        } else {
            const [rdapSettled, threatSettled, dnsTlsSettled, redirectSettled] = await Promise.allSettled([
                options.rdapData ? Promise.resolve(options.rdapData) : domainIntel.fetchRdapInfo(registeredDomain, options.fetchFn),
                threatIntel.evaluateThreatIntelligence(parsed, {
                    fetchFn: options.fetchFn,
                    externalSources: options.externalThreatSources,
                    precomputedSources: options.threatSources
                }),
                dnsTls.evaluateDnsAndTls(parsed, {
                    fetchFn: options.fetchFn,
                    precomputedDns: options.dnsData,
                    precomputedTls: options.tlsData
                }),
                options.redirectHops
                    ? Promise.resolve(redirectAnalyzer.evaluateRedirects(parsed, options.redirectHops, { inspectionStatus: 'OK' }))
                    : redirectAnalyzer.inspectClientRedirects(parsed, options.fetchFn)
            ]);

            if (rdapSettled.status === 'fulfilled') rdapResult = rdapSettled.value;
            if (threatSettled.status === 'fulfilled') {
                threatResult = threatSettled.value;
            } else {
                threatResult = await threatIntel.evaluateThreatIntelligence(parsed, { precomputedSources: [] });
            }
            if (dnsTlsSettled.status === 'fulfilled') {
                dnsTlsResult = dnsTlsSettled.value;
            } else {
                dnsTlsResult = await dnsTls.evaluateDnsAndTls(parsed, {
                    precomputedDns: { status: 'UNKNOWN', A: [], AAAA: [], MX: [], NS: [], CNAME: [] },
                    precomputedTls: { status: 'UNKNOWN', valid: null }
                });
            }
            if (redirectSettled.status === 'fulfilled') {
                redirectResult = redirectSettled.value;
            } else {
                redirectResult = redirectAnalyzer.evaluateRedirects(parsed, [], { inspectionStatus: 'UNKNOWN' });
            }
        }

        // Domain Intelligence (combines PSL domain, RDAP, brand impersonation, DGA, and DNS config)
        const domainResult = domainIntel.evaluateDomainIntelligence(parsed, rdapResult, {
            suspiciousConfig: dnsTlsResult.suspiciousConfig,
            suspiciousReason: dnsTlsResult.suspiciousReason
        });

        // Contextual Phishing Indicators
        const phishingResult = urlFeatures.analyzePhishingIndicators(parsed, domainResult);

        // Website Content Analysis
        let contentResult;
        if (options.html !== undefined) {
            contentResult = contentAnalyzer.analyzeHtmlContent(options.html, parsed, domainResult, {
                previewMode: options.html ? (options.previewMode || 'live') : 'unavailable'
            });
        } else if (options.offline) {
            contentResult = contentAnalyzer.analyzeHtmlContent(null, parsed, domainResult, { previewMode: 'unavailable' });
        } else {
            contentResult = await contentAnalyzer.inspectClientContent(parsed, domainResult, options.fetchFn);
        }

        // Weighted Risk Scoring, Critical Overrides & Confidence
        const assessment = riskScoring.computeFinalAssessment({
            threatIntel: threatResult,
            domainIntel: domainResult,
            urlStructure,
            phishingIndicators: phishingResult,
            redirectAnalysis: redirectResult,
            dnsTls: dnsTlsResult,
            contentAnalysis: contentResult
        });

        // Build unified 20-point Security Report
        return {
            valid: true,
            originalUrl: parsed.originalUrl,
            normalizedUrl: parsed.normalizedUrl,
            finalDestinationUrl: redirectResult.finalUrl,
            hostname: parsed.hostname,
            registeredDomain,
            verdict: assessment.verdict,
            classification: assessment.classification,
            riskLevel: assessment.riskLevel,
            riskScore: assessment.riskScore,
            rawRiskScore: assessment.rawRiskScore,
            trustScore: assessment.trustScore,
            confidence: assessment.confidence,
            isOverride: assessment.isOverride,
            overrideReasons: assessment.overrideReasons,
            overrideSources: assessment.overrideSources,
            summaryText: assessment.summaryText,
            analyzedAt,
            breakdown: assessment.breakdown,
            recommendations: assessment.recommendations,
            categories: {
                threatIntelligence: threatResult,
                domainIntelligence: domainResult,
                urlStructure,
                phishingIndicators: phishingResult,
                redirectAnalysis: redirectResult,
                dnsTls: dnsTlsResult,
                contentAnalysis: contentResult
            }
        };
    }

    return {
        analyzeUrl
    };
}));

/**
 * Zplus — Weighted Risk Scoring Engine, Critical Overrides & Confidence Calculator
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.ZplusEngine = root.ZplusEngine || {};
        root.ZplusEngine.riskScoring = factory();
    }
}(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    const CATEGORY_WEIGHTS = {
        threatIntelligence: 30,
        domainIntelligence: 20,
        urlStructure: 15,
        phishingIndicators: 15,
        redirectAnalysis: 10,
        dnsTls: 5,
        contentAnalysis: 5
    };

    function classifyRiskScore(riskScore) {
        if (riskScore >= 80) return 'Critical Risk';
        if (riskScore >= 60) return 'High Risk';
        if (riskScore >= 40) return 'Suspicious';
        if (riskScore >= 20) return 'Caution';
        return 'Low Risk';
    }

    function classifyConfidence(confidenceScore) {
        if (confidenceScore >= 90) return 'Very High Confidence';
        if (confidenceScore >= 70) return 'High Confidence';
        if (confidenceScore >= 40) return 'Moderate Confidence';
        return 'Low Confidence';
    }

    /**
     * Independent Analysis Confidence Score (0-100%).
     * Never confused with Risk Score or Trust Score.
     */
    function calculateConfidence(modules) {
        const {
            threatIntel,
            domainIntel,
            dnsTls,
            redirectAnalysis,
            contentAnalysis
        } = modules;

        let score = 0;
        const missingModules = [];

        // 1. Threat intelligence availability (25 pts)
        const respondedIntel = threatIntel ? (threatIntel.respondedSourceCount || 0) : 0;
        if (respondedIntel >= 2) {
            score += 25;
        } else if (respondedIntel === 1) {
            score += 15;
            missingModules.push('Limited threat intelligence feeds responded');
        } else {
            missingModules.push('Threat intelligence feeds unavailable or unconfigured');
        }

        // 2. DNS lookup (15 pts)
        if (dnsTls && (dnsTls.dnsStatus === 'OK' || dnsTls.dnsStatus === 'NXDOMAIN')) {
            score += 15;
        } else {
            missingModules.push('DNS resolution status unknown');
        }

        // 3. Domain registration / RDAP lookup (20 pts)
        if (domainIntel && domainIntel.rdapStatus === 'OK') {
            score += 20;
        } else {
            missingModules.push('Domain registration (RDAP/WHOIS) unavailable');
        }

        // 4. TLS inspection (15 pts)
        if (dnsTls && dnsTls.tls && (dnsTls.tls.status === 'VALID' || dnsTls.tls.status === 'INVALID' || dnsTls.tls.status === 'HTTP_ONLY')) {
            score += 15;
        } else {
            missingModules.push('TLS certificate inspection incomplete');
        }

        // 5. Redirect analysis (10 pts)
        if (redirectAnalysis && redirectAnalysis.inspectionStatus === 'OK') {
            score += 10;
        } else {
            missingModules.push('Live redirect chain inspection unavailable');
        }

        // 6. Website content inspection (15 pts)
        if (contentAnalysis && contentAnalysis.status === 'OK') {
            score += 15;
        } else {
            missingModules.push('Website content preview unavailable');
        }

        // Cap confidence: never claim 100% just because requests succeeded;
        // >90% requires multiple independent threat intel sources + all telemetry.
        const maxCap = respondedIntel >= 3 ? 96 : 90;
        const finalConfidence = Math.min(maxCap, Math.max(0, Math.round(score)));

        return {
            score: finalConfidence,
            classification: classifyConfidence(finalConfidence),
            isIncomplete: missingModules.length > 0,
            missingModules,
            message: missingModules.length > 0
                ? `Analysis partially incomplete (${missingModules.length} telemetry source(s) unavailable). Missing data is marked UNKNOWN, not SAFE.`
                : 'All core telemetry modules responded.'
        };
    }

    /**
     * Combines all 7 category modules into a final Risk Score, Trust Score, Verdict, and Override state.
     */
    function computeFinalAssessment(modules) {
        const {
            threatIntel,
            domainIntel,
            urlStructure,
            phishingIndicators,
            redirectAnalysis,
            dnsTls,
            contentAnalysis
        } = modules;

        const breakdown = [
            {
                key: 'threatIntelligence',
                label: 'Threat Intelligence',
                score: Math.min(CATEGORY_WEIGHTS.threatIntelligence, threatIntel?.score || 0),
                maxWeight: CATEGORY_WEIGHTS.threatIntelligence,
                indicators: threatIntel?.indicators || [],
                summary: threatIntel?.reputationStatus === 'MALICIOUS'
                    ? 'Confirmed malicious match in threat intelligence.'
                    : (threatIntel?.reputationStatus === 'SUSPICIOUS' ? 'Suspicious reputation reported.' : (threatIntel?.reputationStatus === 'NO_KNOWN_THREATS' ? 'No known threats in queried feeds.' : 'Reputation status UNKNOWN.'))
            },
            {
                key: 'domainIntelligence',
                label: 'Domain Intelligence',
                score: Math.min(CATEGORY_WEIGHTS.domainIntelligence, domainIntel?.score || 0),
                maxWeight: CATEGORY_WEIGHTS.domainIntelligence,
                indicators: domainIntel?.indicators || [],
                summary: domainIntel?.brandImpersonation?.detected
                    ? `Brand impersonation (${domainIntel.brandImpersonation.targetBrand}) detected.`
                    : `Registered domain: ${domainIntel?.registeredDomain || 'N/A'}.`
            },
            {
                key: 'urlStructure',
                label: 'URL Structure',
                score: Math.min(CATEGORY_WEIGHTS.urlStructure, urlStructure?.score || 0),
                maxWeight: CATEGORY_WEIGHTS.urlStructure,
                indicators: urlStructure?.indicators || [],
                summary: (urlStructure?.indicators?.length || 0) > 0
                    ? `${urlStructure.indicators.length} structural anomaly indicator(s) found.`
                    : 'Standard URL structure.'
            },
            {
                key: 'phishingIndicators',
                label: 'Phishing Indicators',
                score: Math.min(CATEGORY_WEIGHTS.phishingIndicators, phishingIndicators?.score || 0),
                maxWeight: CATEGORY_WEIGHTS.phishingIndicators,
                indicators: phishingIndicators?.indicators || [],
                summary: phishingIndicators?.contextualNote || 'No contextual phishing indicators.'
            },
            {
                key: 'redirectAnalysis',
                label: 'Redirect Analysis',
                score: Math.min(CATEGORY_WEIGHTS.redirectAnalysis, redirectAnalysis?.score || 0),
                maxWeight: CATEGORY_WEIGHTS.redirectAnalysis,
                indicators: redirectAnalysis?.indicators || [],
                summary: `${redirectAnalysis?.redirectCount || 0} redirect(s) observed.`
            },
            {
                key: 'dnsTls',
                label: 'DNS & TLS',
                score: Math.min(CATEGORY_WEIGHTS.dnsTls, dnsTls?.score || 0),
                maxWeight: CATEGORY_WEIGHTS.dnsTls,
                indicators: dnsTls?.indicators || [],
                summary: `DNS: ${dnsTls?.dnsStatus || 'UNKNOWN'} • TLS: ${dnsTls?.tls?.status || 'UNKNOWN'}.`
            },
            {
                key: 'contentAnalysis',
                label: 'Website Content',
                score: Math.min(CATEGORY_WEIGHTS.contentAnalysis, contentAnalysis?.score || 0),
                maxWeight: CATEGORY_WEIGHTS.contentAnalysis,
                indicators: contentAnalysis?.indicators || [],
                summary: contentAnalysis?.status === 'OK'
                    ? `Inspected ${contentAnalysis.formsCount} form(s) (${contentAnalysis.previewMode}).`
                    : 'Content inspection unavailable.'
            }
        ];

        const rawRiskScore = Math.min(100, breakdown.reduce((sum, c) => sum + c.score, 0));

        // Critical Risk Overrides (only from verified high-confidence evidence)
        const overrideReasons = [];
        const overrideSources = [];

        if (threatIntel && threatIntel.confirmedMalicious) {
            const malSources = (threatIntel.sources || []).filter(s => s.status === 'MALICIOUS');
            overrideReasons.push('Confirmed phishing or malware URL from trusted threat intelligence.');
            malSources.forEach(s => overrideSources.push(s.source));
        }

        if (redirectAnalysis && redirectAnalysis.confirmedMaliciousDestination) {
            overrideReasons.push('Redirect chain leads to a confirmed malicious destination.');
            overrideSources.push('Redirect Threat Correlation');
        }

        if (contentAnalysis && contentAnalysis.verifiedCredentialHarvesting) {
            overrideReasons.push('Verified credential harvesting (credential/payment form combined with brand impersonation or external form exfiltration).');
            overrideSources.push('Content & Brand Correlation');
        }

        const isOverride = overrideReasons.length > 0;
        const riskScore = isOverride ? Math.max(rawRiskScore, 90) : rawRiskScore;
        const trustScore = Math.max(0, 100 - riskScore);
        const riskLevel = isOverride ? 'Critical Risk' : classifyRiskScore(riskScore);

        const confidence = calculateConfidence(modules);

        // Accurate, non-absolute verdict wording (never "100% Safe")
        let verdict;
        let classification;
        let summaryText;

        if (isOverride) {
            verdict = 'CRITICAL';
            classification = 'Confirmed Malicious';
            summaryText = `Critical risk override triggered: ${overrideReasons.join(' ')}`;
        } else if (riskScore >= 80) {
            verdict = 'CRITICAL';
            classification = 'Likely Malicious';
            summaryText = 'Severe multi-category threat indicators detected. Avoid visiting or entering credentials.';
        } else if (riskScore >= 60) {
            verdict = 'HIGH RISK';
            classification = 'Likely Malicious';
            summaryText = 'Multiple high-risk phishing or impersonation signals detected.';
        } else if (riskScore >= 40) {
            verdict = 'SUSPICIOUS';
            classification = 'Suspicious';
            summaryText = 'Suspicious structural, domain, or behavioral anomalies detected. Proceed with caution.';
        } else if (riskScore >= 20) {
            verdict = 'CAUTION';
            classification = 'Caution';
            summaryText = 'Minor anomalies or unverified configuration detected. Verify destination before submitting sensitive data.';
        } else if (confidence.score < 40 && threatIntel?.reputationStatus === 'UNKNOWN') {
            verdict = 'UNKNOWN';
            classification = 'Unknown';
            summaryText = 'Insufficient telemetry to confirm reputation. No malicious indicators found locally, but external verification is incomplete.';
        } else {
            verdict = 'LOW RISK';
            classification = 'No known threats detected';
            summaryText = 'No known threats detected across queried heuristics and telemetry. Exercise standard caution.';
        }

        // Recommended security actions
        const recommendations = [];
        if (isOverride || riskScore >= 60) {
            recommendations.push('Do not open this link or enter any credentials, passwords, or payment details.');
            recommendations.push('Block the domain/IP in your organization DNS/web proxy and report it if received via email.');
        } else if (riskScore >= 20) {
            recommendations.push('Independently verify the domain through an official bookmark or search engine before signing in.');
            recommendations.push('Inspect the registered domain and TLS certificate carefully before sharing sensitive information.');
        } else {
            recommendations.push('No known threats detected; continue following standard security hygiene and verify login prompts.');
        }

        return {
            riskScore,
            rawRiskScore,
            trustScore,
            riskLevel,
            verdict,
            classification,
            summaryText,
            isOverride,
            overrideReasons,
            overrideSources: [...new Set(overrideSources)],
            confidence,
            breakdown,
            recommendations
        };
    }

    return {
        CATEGORY_WEIGHTS,
        classifyRiskScore,
        classifyConfidence,
        calculateConfidence,
        computeFinalAssessment
    };
}));

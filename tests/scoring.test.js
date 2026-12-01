/**
 * Zplus — Automated Unit & Validation Test Suite
 * Run with: node tests/scoring.test.js (or npm test)
 */
const assert = require('assert');
const urlFeatures = require('../engine/urlFeatures');
const domainIntel = require('../engine/domainIntel');
const riskScoring = require('../engine/riskScoring');
const analyzer = require('../engine/analyzer');

let passed = 0;
let failed = 0;

async function runTest(name, fn) {
    try {
        await fn();
        console.log(`✔ PASS: ${name}`);
        passed++;
    } catch (err) {
        console.error(`✖ FAIL: ${name}\n  ${err.message}`);
        failed++;
    }
}

async function main() {
    console.log('=== ZPLUS THREAT INTELLIGENCE & SCORING TEST SUITE ===\n');

    // 1. Malformed URLs
    await runTest('Malformed URLs are rejected cleanly', async () => {
        for (const bad of ['not-a-url', 'https://', 'ht!tp://google.com', '', '   ']) {
            const res = await analyzer.analyzeUrl(bad, { offline: true });
            assert.strictEqual(res.valid, false, `Expected "${bad}" to be invalid`);
            assert.ok(res.error && res.error.length > 0, `Expected error message for "${bad}"`);
        }
    });

    // 2. PSL Domain Extraction
    await runTest('PSL-aware registered domain extraction', () => {
        const d1 = urlFeatures.extractRegisteredDomain('login.paypal.fake-example.com');
        assert.strictEqual(d1.registeredDomain, 'fake-example.com');
        assert.strictEqual(d1.subdomain, 'login.paypal');
        assert.strictEqual(d1.subdomainCount, 2);

        const d2 = urlFeatures.extractRegisteredDomain('portal.bank.co.uk');
        assert.strictEqual(d2.registeredDomain, 'bank.co.uk');
        assert.strictEqual(d2.tld, '.co.uk');
        assert.strictEqual(d2.subdomain, 'portal');
    });

    // 3. Safe URLs & False Positive Prevention
    await runTest('Safe URLs score Low Risk and never say "100% Safe"', async () => {
        const safeUrls = [
            'https://www.google.com',
            'https://github.com',
            'https://github.com/login',
            'https://www.microsoft.com',
            'https://www.wikipedia.org'
        ];
        const cleanSources = [
            { source: 'Cloudflare Security DNS (1.1.1.2)', status: 'CLEAN', malicious: 0, suspicious: 0, details: 'Clean' },
            { source: 'GACS Threat Registry', status: 'CLEAN', malicious: 0, suspicious: 0, details: 'Clean' }
        ];
        const cleanDns = { status: 'OK', A: ['142.250.190.46'], AAAA: [], MX: ['mx.example.com'], NS: ['ns1.example.com'], CNAME: [] };
        const validTls = { status: 'VALID', valid: true, expired: false };
        const oldRdap = { status: 'OK', domainAgeDays: 5000, registrar: 'MarkMonitor', nameservers: ['ns1.example.com'] };

        for (const u of safeUrls) {
            const r = await analyzer.analyzeUrl(u, {
                offline: true,
                threatSources: cleanSources,
                dnsData: cleanDns,
                tlsData: validTls,
                rdapData: oldRdap,
                html: '<html><head><title>Official Portal</title></head><body></body></html>'
            });
            assert.strictEqual(r.valid, true);
            assert.ok(r.riskScore < 20, `${u} riskScore was ${r.riskScore}, expected < 20`);
            assert.strictEqual(r.riskLevel, 'Low Risk');
            assert.strictEqual(r.classification, 'No known threats detected');
            assert.ok(!/100%\s*safe/i.test(r.classification), 'Must never display "100% Safe"');
        }
    });

    // 4. False Positive Guard: HTTP + single keyword + long URL alone should NOT trigger critical override
    await runTest('HTTP + single keyword alone does not trigger Critical Override', async () => {
        const r = await analyzer.analyzeUrl('http://my-personal-blog-archive-2026.example/login', { offline: true });
        assert.strictEqual(r.isOverride, false);
        assert.ok(r.riskScore < 60, `Expected < 60, got ${r.riskScore}`);
    });

    // 5. Synthetic Suspicious URLs
    await runTest('Synthetic suspicious URLs score elevated risk appropriately', async () => {
        const cases = [
            { url: 'http://login-verify-account.example/login', minRisk: 10 },
            { url: 'http://secure-banking-update.example/verify', minRisk: 10 },
            { url: 'http://192.168.1.100/login', minRisk: 15 },
            { url: 'http://google.com.fake-site.example/login', minRisk: 20 },
            { url: 'http://example.com@evil.example', minRisk: 5 },
            { url: 'http://free-reward-claim.example/redeem', minRisk: 10 }
        ];
        for (const c of cases) {
            const r = await analyzer.analyzeUrl(c.url, { offline: true });
            assert.strictEqual(r.valid, true);
            assert.ok(r.riskScore >= c.minRisk, `${c.url} scored ${r.riskScore}, expected >= ${c.minRisk}`);
        }
    });

    // 6. Category Caps
    await runTest('Category scores never exceed their defined maximum weights', async () => {
        const r = await analyzer.analyzeUrl('http://192.168.1.1:8443/a/b/c//login.exe?redirect=https://evil.example@test', {
            offline: true,
            redirectHops: [
                { sourceUrl: 'http://a.example', statusCode: 302, destinationUrl: 'http://b.example' },
                { sourceUrl: 'http://b.example', statusCode: 302, destinationUrl: 'http://c.example' },
                { sourceUrl: 'http://c.example', statusCode: 302, destinationUrl: 'http://d.example' },
                { sourceUrl: 'http://d.example', statusCode: 302, destinationUrl: 'http://e.example' }
            ],
            confirmedMaliciousDestination: true,
            html: '<form action="https://steal.example"><input type="password"><input name="card"></form>'
        });
        const expectedCaps = {
            threatIntelligence: 30,
            domainIntelligence: 20,
            urlStructure: 15,
            phishingIndicators: 15,
            redirectAnalysis: 10,
            dnsTls: 5,
            contentAnalysis: 5
        };
        for (const cat of r.breakdown) {
            assert.ok(cat.score <= expectedCaps[cat.key], `${cat.key} exceeded cap: ${cat.score} > ${expectedCaps[cat.key]}`);
        }
        assert.ok(r.riskScore <= 100);
        assert.strictEqual(r.trustScore, 100 - r.riskScore);
    });

    // 7. Critical Overrides
    await runTest('Confirmed Threat Intel triggers Critical Risk Override while preserving category breakdown', async () => {
        const r = await analyzer.analyzeUrl('https://clean-looking-domain.example', {
            offline: true,
            threatSources: [
                { source: 'VirusTotal API v3', status: 'MALICIOUS', malicious: 14, suspicious: 2, details: '14 engines flagged phishing' }
            ]
        });
        assert.strictEqual(r.isOverride, true);
        assert.strictEqual(r.verdict, 'CRITICAL');
        assert.strictEqual(r.riskLevel, 'Critical Risk');
        assert.ok(r.overrideSources.includes('VirusTotal API v3'));
        assert.strictEqual(r.breakdown.length, 7);
    });

    // 8. Confidence & Unknown API Handling
    await runTest('Missing/unknown APIs reduce Confidence and mark reputation UNKNOWN (not SAFE)', async () => {
        const r = await analyzer.analyzeUrl('https://some-unknown-site.example', {
            offline: true,
            threatSources: [{ source: 'Cloudflare Security DNS (1.1.1.2)', status: 'UNKNOWN', malicious: 0, suspicious: 0, details: 'Timeout' }],
            omitUnconfiguredPlaceholders: true
        });
        assert.strictEqual(r.categories.threatIntelligence.reputationStatus, 'UNKNOWN');
        assert.strictEqual(r.confidence.isIncomplete, true);
        assert.ok(r.confidence.score < 70, `Expected < 70 confidence when APIs missing, got ${r.confidence.score}`);
    });

    // 9. Deterministic Output
    await runTest('Scoring is deterministic for identical inputs and evidence', async () => {
        const opts = { offline: true, html: '<title>Login</title><form><input type="password"></form>' };
        const r1 = await analyzer.analyzeUrl('http://secure-paypal-account-verify.fake-example.com', opts);
        const r2 = await analyzer.analyzeUrl('http://secure-paypal-account-verify.fake-example.com', opts);
        assert.strictEqual(r1.riskScore, r2.riskScore);
        assert.strictEqual(r1.trustScore, r2.trustScore);
        assert.strictEqual(r1.confidence.score, r2.confidence.score);
        assert.strictEqual(r1.verdict, r2.verdict);
    });

    console.log(`\nSummary: ${passed} passed, ${failed} failed.`);
    if (failed > 0) process.exit(1);
}

main();

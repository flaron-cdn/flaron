import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
    formatCount,
    evaluateJSONPath,
    extractLocalStorageTokens,
    tryVerifySession,
    workerMain,
    solveChallenge,
    collectHeadlessSignals,
    runChallengeFlow,
    runRateLimitUpgrade,
} from "./load.mjs";

function leadingZeroBits(buf) {
    let bits = 0;
    for (const b of buf) {
        if (b === 0) {
            bits += 8;
            continue;
        }
        bits += Math.clz32(b) - 24;
        break;
    }
    return bits;
}

function makeFakeStorage(entries = {}) {
    return {
        getItem(k) {
            return Object.prototype.hasOwnProperty.call(entries, k) ? entries[k] : null;
        },
    };
}

function makeFakeDocument(mode = "challenge") {
    const classSet = new Set(mode === "ratelimit" ? ["is-rate-limited"] : []);
    const mainEl = {
        dataset: {
            shieldMode: mode,
        },
        classList: {
            add: (c) => classSet.add(c),
            remove: (c) => classSet.delete(c),
            contains: (c) => classSet.has(c),
        },
    };
    const elements = {
        status: { textContent: "" },
        "pow-progress": { hidden: true },
        "pow-bar": {
            style: { width: "2%" },
            attrs: {},
            setAttribute(k, v) {
                this.attrs[k] = v;
            },
        },
        "pow-stats": { textContent: "" },
        "pow-hint": { hidden: true },
        "retry-btn": { hidden: true },
        "login-btn": {
            hidden: true,
            attrs: {},
            getAttribute(k) {
                return this.attrs[k] || null;
            },
            setAttribute(k, v) {
                this.attrs[k] = v;
            },
        },
    };
    return {
        mainEl,
        elements,
        querySelector: (sel) => (sel.startsWith("main") ? mainEl : null),
        getElementById: (id) => elements[id] || null,
    };
}

test("formatCount formats units", () => {
    assert.equal(formatCount(42), "42");
    assert.equal(formatCount(1500), "1.5k");
    assert.equal(formatCount(2500000), "2.50M");
});

test("evaluateJSONPath supports dot paths, a|b fallback, predicates, and dynamic indices", () => {
    // Dot paths
    assert.deepEqual(evaluateJSONPath({ auth: { session: { token: "abc" } } }, "auth.session.token"), ["abc"]);
    assert.deepEqual(evaluateJSONPath({ auth: { token: "xyz" } }, "$.auth.token"), ["xyz"]);

    // Fallback a|b
    assert.deepEqual(evaluateJSONPath({ i: "legacy_tok" }, "token|i"), ["legacy_tok"]);
    assert.deepEqual(evaluateJSONPath({ token: "primary_tok", i: "legacy_tok" }, "token|i"), [
        "primary_tok",
        "legacy_tok",
    ]);

    // Array predicate matching root reference: arr[k=$.ref].field
    const multiProfile = {
        activeProfile: "user-b",
        profiles: [
            { id: "user-a", jwt: "jwt_user_a_0000000000" },
            { id: "user-b", jwt: "jwt_user_b_1111111111" },
        ],
    };
    assert.deepEqual(
        evaluateJSONPath(multiProfile, "profiles[id=$.activeProfile].jwt|profiles[0].jwt"),
        ["jwt_user_b_1111111111", "jwt_user_a_0000000000"]
    );

    // Nested root reference in predicate
    const nestedRef = {
        meta: { current: "acct-2" },
        accounts: [
            { key: "acct-1", secret: "sec_1" },
            { key: "acct-2", secret: "sec_2" },
        ],
    };
    assert.deepEqual(evaluateJSONPath(nestedRef, "accounts[key=$.meta.current].secret"), ["sec_2"]);

    // Dynamic numeric index: arr[$.idx].field
    const idxProfile = {
        activeIndex: 1,
        profiles: [
            { jwt: "jwt_0" },
            { jwt: "jwt_1" },
        ],
    };
    assert.deepEqual(evaluateJSONPath(idxProfile, "profiles[$.activeIndex].jwt"), ["jwt_1"]);

    // Literal boolean/string predicates and wildcard
    const flags = {
        items: [
            { role: "guest", active: false, tok: "t0" },
            { role: "member", active: true, tok: "t1" },
        ],
    };
    assert.deepEqual(evaluateJSONPath(flags, "items[active=true].tok"), ["t1"]);
    assert.deepEqual(evaluateJSONPath(flags, 'items[role="member"].tok'), ["t1"]);
    assert.deepEqual(evaluateJSONPath(flags, "items[*].tok"), ["t0", "t1"]);
});

test("extractLocalStorageTokens uses declarative extractors safely", () => {
    const storage = makeFakeStorage({
        user_account: JSON.stringify({ token: "spa_account_token_1234567890" }),
        profile_store: JSON.stringify({
            activeId: "p2",
            profiles: [
                { id: "p1", jwt: "inactive_jwt_0000000000000000" },
                { id: "p2", jwt: "active_jwt_111111111111111111" },
            ],
        }),
        raw_session: "plain_raw_token_abcdef1234567890",
        short_val: JSON.stringify({ token: "short" }),
        broken_json: "{not valid json",
    });

    const extractors = [
        { ruleName: "rule-a", key: "user_account", jsonPath: "token|i", minLength: 16 },
        { ruleName: "rule-b", key: "profile_store", jsonPath: "profiles[id=$.activeId].jwt|profiles[0].jwt", minLength: 16 },
        { ruleName: "rule-raw", key: "raw_session", jsonPath: "", minLength: 16 },
        { ruleName: "rule-short", key: "short_val", jsonPath: "token", minLength: 16 },
        { ruleName: "rule-bad", key: "broken_json", jsonPath: "token", minLength: 16 },
    ];

    const tokens = extractLocalStorageTokens(storage, extractors);
    assert.deepEqual(tokens, [
        { token: "spa_account_token_1234567890", ruleName: "rule-a" },
        { token: "active_jwt_111111111111111111", ruleName: "rule-b" },
        { token: "inactive_jwt_0000000000000000", ruleName: "rule-b" },
        { token: "plain_raw_token_abcdef1234567890", ruleName: "rule-raw" },
    ]);

    // No extractors configured -> never inspects localStorage
    let touched = false;
    const spyStorage = {
        getItem() {
            touched = true;
            return null;
        },
    };
    assert.deepEqual(extractLocalStorageTokens(spyStorage, []), []);
    assert.equal(touched, false);

    // Throwing storage handled safely
    const throwing = {
        getItem() {
            throw new Error("SecurityError");
        },
    };
    assert.deepEqual(extractLocalStorageTokens(throwing, extractors), []);
});

test("single-block pure-JS SHA-256 solver matches Node crypto SHA-256", () => {
    const engine = workerMain();
    for (const difficulty of [8, 12, 16]) {
        const challengeHex = crypto.randomBytes(32).toString("hex");
        const solved = engine.solveFastSingleBlock(challengeHex, difficulty, 0, 1);

        assert.equal(solved.result.length, 80, "solution must be 40 bytes (80 hex chars)");
        assert.ok(solved.result.startsWith(challengeHex), "solution must start with challenge prefix");
        assert.ok(solved.hashes >= 1);

        const raw = Buffer.from(solved.result, "hex");
        const digest = crypto.createHash("sha256").update(raw).digest();
        assert.ok(
            leadingZeroBits(digest) >= difficulty,
            `expected >= ${difficulty} leading zero bits, got ${leadingZeroBits(digest)}`
        );
    }
});

test("crypto.subtle fallback solver matches Node crypto SHA-256", async () => {
    const engine = workerMain();
    const challengeHex = crypto.randomBytes(16).toString("hex");
    const targetHex = "01" + "00".repeat(31);
    const solved = await engine.solveFallbackAsync(challengeHex, targetHex, 0);
    assert.ok(solved.result.startsWith(challengeHex));
    assert.equal(solved.result.length, 32 + 16);
    const digest = crypto.createHash("sha256").update(Buffer.from(solved.result, "hex")).digest();
    assert.equal(digest[0], 0);
});

test("runChallengeFlow reads window.__FLARON_SHIELD_CONFIG__ and bypasses PoW on valid session", async () => {
    const doc = makeFakeDocument("challenge");
    const calls = [];
    let reloaded = false;

    globalThis.__FLARON_SHIELD_CONFIG__ = {
        verifyEndpoint: "/_edge/verify-session",
        makeChallengeEndpoint: "/_edge/shield/make-challenge",
        verifyChallengeEndpoint: "/_edge/shield/verify",
        localStorageExtractors: [
            { ruleName: "spa-auth", key: "session", jsonPath: "auth.token|i", minLength: 16 },
        ],
    };

    try {
        const storage = makeFakeStorage({
            session: JSON.stringify({ auth: { token: "valid_session_token_1234567890" } }),
        });
        const fetchImpl = async (url, init) => {
            calls.push({ url, init });
            if (url === "/_edge/verify-session") {
                const body = JSON.parse(init.body);
                assert.equal(body.token, "valid_session_token_1234567890");
                assert.equal(body.rule, "spa-auth");
                return { ok: true, status: 200 };
            }
            throw new Error("unexpected fetch to " + url);
        };

        const res = await runChallengeFlow({
            doc,
            storage,
            fetchImpl,
            WorkerCtor: undefined,
            reload: () => {
                reloaded = true;
            },
        });

        assert.equal(res.method, "session");
        assert.equal(reloaded, true);
        assert.equal(calls.length, 1);
        assert.equal(doc.elements.status.textContent, "Session verified \u2014 loading...");
        assert.equal(doc.mainEl.classList.contains("is-done"), true);
    } finally {
        delete globalThis.__FLARON_SHIELD_CONFIG__;
    }
});

test("runChallengeFlow falls back to PoW when configured localStorage session fails verification", async () => {
    const doc = makeFakeDocument("challenge");
    const calls = [];
    let reloaded = false;
    const challengeHex = crypto.randomBytes(32).toString("hex");
    const challengeToken = "signed.challenge.token";

    const config = {
        verifyEndpoint: "/_edge/verify-session",
        makeChallengeEndpoint: "/_edge/shield/make-challenge",
        verifyChallengeEndpoint: "/_edge/shield/verify",
        localStorageExtractors: [
            { ruleName: "spa-jwt", key: "profiles", jsonPath: "items[id=$.current].jwt", minLength: 16 },
        ],
    };
    const storage = makeFakeStorage({
        profiles: JSON.stringify({
            current: "u1",
            items: [{ id: "u1", jwt: "expired_jwt_1234567890123456" }],
        }),
    });

    const fetchImpl = async (url, init) => {
        calls.push({ url, init });
        if (url === "/_edge/verify-session") {
            return { ok: false, status: 401 };
        }
        if (url === "/_edge/shield/make-challenge") {
            return {
                ok: true,
                status: 200,
                json: async () => ({
                    challenge: challengeHex,
                    challenge_token: challengeToken,
                    difficulty: 10,
                }),
            };
        }
        if (url === "/_edge/shield/verify") {
            const body = JSON.parse(init.body);
            assert.equal(body.challenge_token, challengeToken);
            assert.ok(body.token.startsWith(challengeHex));
            const digest = crypto.createHash("sha256").update(Buffer.from(body.token, "hex")).digest();
            assert.ok(leadingZeroBits(digest) >= 10);
            return { ok: true, status: 200 };
        }
        throw new Error("unexpected fetch " + url);
    };

    const res = await runChallengeFlow({
        config,
        doc,
        storage,
        fetchImpl,
        WorkerCtor: undefined,
        reload: () => {
            reloaded = true;
        },
    });

    assert.equal(res.method, "pow");
    assert.equal(reloaded, true);
    assert.deepEqual(
        calls.map((c) => c.url),
        ["/_edge/verify-session", "/_edge/shield/make-challenge", "/_edge/shield/verify"]
    );
    assert.equal(doc.elements["pow-progress"].hidden, false);
    assert.equal(doc.elements["pow-bar"].style.width, "100%");
    assert.equal(doc.mainEl.classList.contains("is-done"), true);
});

test("runRateLimitUpgrade auto-upgrades 429 page using generic config extractors", async () => {
    const doc = makeFakeDocument("ratelimit");
    let reloaded = false;
    const config = {
        verifyEndpoint: "/_edge/verify-session",
        loginUrl: "/auth/signin",
        localStorageExtractors: [
            { ruleName: "spa-rule", key: "state", jsonPath: "profiles[id=$.selected].jwt", minLength: 16 },
        ],
    };
    const storage = makeFakeStorage({
        state: JSON.stringify({
            selected: "main",
            profiles: [{ id: "main", jwt: "valid_spa_jwt_1234567890123456" }],
        }),
    });
    const fetchImpl = async (url, init) => {
        assert.equal(url, "/_edge/verify-session");
        const body = JSON.parse(init.body);
        assert.equal(body.token, "valid_spa_jwt_1234567890123456");
        return { ok: true, status: 200 };
    };

    const res = await runRateLimitUpgrade({
        config,
        doc,
        storage,
        fetchImpl,
        reload: () => {
            reloaded = true;
        },
    });

    assert.equal(res.upgraded, true);
    assert.equal(reloaded, true);
    assert.equal(doc.mainEl.classList.contains("is-rate-limited"), false);
    assert.equal(doc.mainEl.classList.contains("is-done"), true);
    assert.equal(doc.elements.status.textContent, "Session verified \u2014 loading...");
});

test("runRateLimitUpgrade leaves 429 page intact when logged out or unconfigured", async () => {
    const doc = makeFakeDocument("ratelimit");
    let reloaded = false;
    const storage = makeFakeStorage({});
    const fetchImpl = async () => {
        throw new Error("should not call fetch when no token exists");
    };

    const res = await runRateLimitUpgrade({
        config: { verifyEndpoint: "/_edge/verify-session", loginUrl: "/login", localStorageExtractors: [] },
        doc,
        storage,
        fetchImpl,
        reload: () => {
            reloaded = true;
        },
    });

    assert.equal(res.upgraded, false);
    assert.equal(reloaded, false);
    assert.equal(doc.mainEl.classList.contains("is-rate-limited"), true);
    assert.equal(doc.elements["login-btn"].getAttribute("href"), "/login");
});

test("solveChallenge updates progress UI via main-thread fallback", async () => {
    const doc = makeFakeDocument("challenge");
    const challengeHex = crypto.randomBytes(32).toString("hex");
    const solved = await solveChallenge(
        { challenge: challengeHex, difficulty: 10 },
        { doc, WorkerCtor: undefined }
    );
    assert.ok(solved.result.startsWith(challengeHex));
    assert.equal(doc.elements["pow-bar"].style.width, "100%");
    assert.match(doc.elements["pow-stats"].textContent, /checked/);
});

test("collectHeadlessSignals extracts browser signals and submits them with PoW verify + handles 409 retry_challenge", async () => {
    const sigs = collectHeadlessSignals({
        windowObj: { chrome: {}, outerWidth: 800, outerHeight: 600, screen: { width: 800, height: 600 } },
        navigatorObj: { webdriver: true, languages: [], plugins: { length: 0 }, hardwareConcurrency: 2 },
        doc: {
            createElement: () => ({
                getContext: () => ({
                    getExtension: () => ({ UNMASKED_RENDERER_WEBGL: 0x9246 }),
                    getParameter: () => "Google SwiftShader",
                }),
            }),
        },
        solveMs: 85,
        hashRate: 120000,
    });
    assert.equal(sigs.webdriver, true);
    assert.equal(sigs.webglRenderer, "Google SwiftShader");
    assert.equal(sigs.hasChrome, true);
    assert.equal(sigs.langCount, 0);
    assert.equal(sigs.pluginCount, 0);
    assert.equal(sigs.outerWidth, 800);
    assert.equal(sigs.screenMatch, true);
    assert.equal(sigs.cores, 2);
    assert.equal(sigs.solveMs, 85);
    assert.equal(sigs.hashRate, 120000);

    // Test runChallengeFlow submits signals and retries once on 409 retry_challenge.
    const doc = makeFakeDocument("challenge");
    const c1 = crypto.randomBytes(32).toString("hex");
    const c2 = crypto.randomBytes(32).toString("hex");
    let verifyAttempts = 0;
    let reloaded = false;

    const fetchImpl = async (url, init) => {
        if (url === "/_edge/shield/make-challenge") {
            return {
                ok: true,
                status: 200,
                json: async () => ({ challenge: c1, difficulty: 8, challenge_token: "tok-1" }),
            };
        }
        if (url === "/_edge/shield/verify") {
            verifyAttempts++;
            const body = JSON.parse(init.body);
            assert.ok(body.signals && typeof body.signals.webdriver === "boolean");
            assert.ok(body.signals.solveMs >= 1);
            if (verifyAttempts === 1) {
                return {
                    ok: false,
                    status: 409,
                    json: async () => ({
                        error: "higher_difficulty_required",
                        retry_challenge: { challenge: c2, difficulty: 8, challenge_token: "tok-2" },
                    }),
                };
            }
            assert.equal(body.challenge_token, "tok-2");
            return { ok: true, status: 200, json: async () => ({ verified: true }) };
        }
        throw new Error("unexpected url: " + url);
    };

    const res = await runChallengeFlow({
        doc,
        storage: makeFakeStorage(),
        config: {
            verifyEndpoint: "/_edge/verify-session",
            makeChallengeEndpoint: "/_edge/shield/make-challenge",
            verifyChallengeEndpoint: "/_edge/shield/verify",
        },
        fetchImpl,
        WorkerCtor: undefined,
        reload: () => {
            reloaded = true;
        },
    });
    assert.equal(res.method, "pow");
    assert.equal(verifyAttempts, 2);
    assert.equal(reloaded, true);
});

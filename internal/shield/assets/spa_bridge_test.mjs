import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bridgeSource = fs.readFileSync(path.join(__dirname, "spa-bridge.js"), "utf8");

function makeHeaders(map = {}) {
    const lower = new Map();
    for (const [k, v] of Object.entries(map)) {
        lower.set(k.toLowerCase(), String(v));
    }
    return {
        get(name) {
            return lower.has(name.toLowerCase()) ? lower.get(name.toLowerCase()) : null;
        },
    };
}

function makeFakeXHR(responseFactory) {
    return class FakeXHR {
        constructor() {
            this.status = 0;
            this.responseURL = "";
            this._headers = {};
            this._listeners = new Map();
            this._method = "";
            this._url = "";
        }
        addEventListener(type, fn) {
            let list = this._listeners.get(type);
            if (!list) {
                list = [];
                this._listeners.set(type, list);
            }
            list.push(fn);
        }
        getResponseHeader(name) {
            const target = name.toLowerCase();
            for (const [k, v] of Object.entries(this._headers)) {
                if (k.toLowerCase() === target) return v;
            }
            return null;
        }
        open(method, url) {
            this._method = method;
            this._url = url;
        }
        send() {
            const res = responseFactory(this._method, this._url);
            this.status = res.status;
            this.responseURL = res.responseURL || "";
            this._headers = res.headers || {};
            const list = this._listeners.get("loadend") || [];
            for (const fn of list) fn();
        }
    };
}

function makeFakeDocument() {
    const listeners = new Map();
    return {
        visibilityState: "visible",
        createElement() {
            return { getContext: () => null };
        },
        addEventListener(type, fn) {
            let list = listeners.get(type);
            if (!list) {
                list = [];
                listeners.set(type, list);
            }
            list.push(fn);
        },
        dispatch(type) {
            for (const fn of listeners.get(type) || []) fn();
        },
    };
}

function createEnv({
    origin = "https://app.example.com",
    href = "https://app.example.com/",
    fetchImpl,
    xhrFactory,
    throwingStorage = false,
    initialNow = 100000,
} = {}) {
    let nowMs = initialNow;
    let reloads = 0;
    const sessionStore = new Map();
    const localStore = new Map();
    const makeStore = (m) =>
        throwingStorage
            ? {
                  getItem() {
                      throw new Error("storage_blocked");
                  },
                  setItem() {
                      throw new Error("storage_blocked");
                  },
              }
            : {
                  getItem: (k) => (m.has(k) ? m.get(k) : null),
                  setItem: (k, v) => m.set(k, String(v)),
              };

    const doc = makeFakeDocument();
    const win = {
        location: {
            origin,
            href,
            reload() {
                reloads++;
            },
        },
        sessionStorage: makeStore(sessionStore),
        localStorage: makeStore(localStore),
        fetch: fetchImpl || (async () => ({ ok: true, status: 200, url: href, headers: makeHeaders(), json: async () => ({}) })),
        XMLHttpRequest: makeFakeXHR(xhrFactory || (() => ({ status: 200, headers: {} }))),
    };

    const mod = { exports: {} };
    const sandbox = {
        window: win,
        document: doc,
        navigator: { webdriver: false, languages: ["en-US"], plugins: [1], hardwareConcurrency: 4 },
        screen: { width: 1280, height: 800 },
        performance: globalThis.performance,
        MessageChannel: globalThis.MessageChannel,
        ReadableStream: globalThis.ReadableStream,
        Request: globalThis.Request,
        XMLHttpRequest: win.XMLHttpRequest,
        URL,
        Date: { now: () => nowMs },
        WeakMap,
        setTimeout: globalThis.setTimeout,
        clearTimeout: globalThis.clearTimeout,
        setInterval: globalThis.setInterval,
        clearInterval: globalThis.clearInterval,
        module: mod,
        console,
    };
    vm.createContext(sandbox);
    vm.runInContext(bridgeSource, sandbox, { filename: "spa-bridge.js" });

    return {
        win,
        doc,
        exports: mod.exports,
        reloads: () => reloads,
        advance: (ms) => {
            nowMs += ms;
        },
        runAgain: () => vm.runInContext(bridgeSource, sandbox, { filename: "spa-bridge.js" }),
        sessionStore,
        localStore,
    };
}

function makeChallengeHandler({ challengeHex = "aa".repeat(32), difficulty = 6, verifyOK = true, retryOnce = false } = {}) {
    let challengeCalls = 0;
    let verifyCalls = 0;
    return {
        stats: () => ({ challengeCalls, verifyCalls }),
        async handle(url, body) {
            if (url === "/.edge/challenge") {
                challengeCalls++;
                return {
                    ok: true,
                    status: 200,
                    url: "https://app.example.com/.edge/challenge",
                    headers: makeHeaders(),
                    json: async () => ({
                        challenge: challengeHex,
                        challenge_token: "ctok_1",
                        difficulty,
                    }),
                };
            }
            if (url === "/.edge/verify-challenge") {
                verifyCalls++;
                const parsed = JSON.parse(body);
                const digest = crypto.createHash("sha256").update(Buffer.from(parsed.token, "hex")).digest();
                assert.ok(digest[0] === 0 || (difficulty <= 8 && (digest[0] >> (8 - difficulty)) === 0), "invalid PoW solution submitted");
                if (retryOnce && verifyCalls === 1) {
                    return {
                        ok: false,
                        status: 409,
                        url: "https://app.example.com/.edge/verify-challenge",
                        headers: makeHeaders(),
                        json: async () => ({
                            retry_challenge: {
                                challenge: "bb".repeat(32),
                                challenge_token: "ctok_2",
                                difficulty,
                            },
                        }),
                    };
                }
                return {
                    ok: verifyOK,
                    status: verifyOK ? 200 : 403,
                    url: "https://app.example.com/.edge/verify-challenge",
                    headers: makeHeaders(),
                    json: async () => ({ verified: verifyOK }),
                };
            }
            return null;
        },
    };
}

test("transparent fetch GET, POST JSON, and Request replay on 418 without reloading", async () => {
    const ch = makeChallengeHandler({ difficulty: 6 });
    let cleared = false;
    const seen = [];
    const env = createEnv({
        fetchImpl: async (input, init) => {
            const url = typeof input === "string" ? input : input.url;
            const edge = await ch.handle(url, init && init.body);
            if (edge) {
                if (url === "/.edge/verify-challenge" && edge.ok) cleared = true;
                return edge;
            }
            let bodyText = "";
            if (init && typeof init.body === "string") {
                bodyText = init.body;
            } else if (typeof Request === "function" && input instanceof Request) {
                bodyText = await input.text();
            }
            seen.push({ url, bodyText, cleared });
            if (!cleared) {
                return {
                    ok: false,
                    status: 418,
                    url: "https://app.example.com" + new URL(url, "https://app.example.com").pathname,
                    headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
                    json: async () => ({ error: "verification_required" }),
                };
            }
            return {
                ok: true,
                status: 200,
                url: "https://app.example.com" + new URL(url, "https://app.example.com").pathname,
                headers: makeHeaders(),
                json: async () => ({ ok: true, echo: bodyText }),
            };
        },
    });

    // GET
    const rGet = await env.win.fetch("/api/me");
    assert.equal(rGet.status, 200);
    assert.equal(env.reloads(), 0);

    // POST JSON
    cleared = false;
    const rPost = await env.win.fetch("/api/post", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hello: "world" }),
    });
    assert.equal(rPost.status, 200);
    assert.equal((await rPost.json()).echo, '{"hello":"world"}');

    // Request object replay
    cleared = false;
    const reqObj = new Request("https://app.example.com/api/req", {
        method: "POST",
        body: "payload-123",
    });
    const rReq = await env.win.fetch(reqObj);
    assert.equal(rReq.status, 200);
    assert.equal((await rReq.json()).echo, "payload-123");
    assert.equal(env.reloads(), 0);
});

test("concurrent 418 responses share singleflight solve and both replay", async () => {
    const ch = makeChallengeHandler({ difficulty: 6 });
    let cleared = false;
    const env = createEnv({
        fetchImpl: async (input, init) => {
            const url = typeof input === "string" ? input : input.url;
            const edge = await ch.handle(url, init && init.body);
            if (edge) {
                if (url === "/.edge/verify-challenge" && edge.ok) cleared = true;
                return edge;
            }
            if (!cleared) {
                return {
                    ok: false,
                    status: 418,
                    url: "https://app.example.com" + url,
                    headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
                };
            }
            return { ok: true, status: 200, url: "https://app.example.com" + url, headers: makeHeaders() };
        },
    });

    const [r1, r2] = await Promise.all([env.win.fetch("/api/a"), env.win.fetch("/api/b")]);
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(ch.stats().challengeCalls, 1);
    assert.equal(ch.stats().verifyCalls, 1);
    assert.equal(env.reloads(), 0);
});

test("non-replayable ReadableStream solves silently without reloading", async () => {
    const ch = makeChallengeHandler({ difficulty: 6 });
    const env = createEnv({
        fetchImpl: async (input, init) => {
            const url = typeof input === "string" ? input : input.url;
            const edge = await ch.handle(url, init && init.body);
            if (edge) return edge;
            return {
                ok: false,
                status: 418,
                url: "https://app.example.com/upload",
                headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
            };
        },
    });

    const stream = new ReadableStream({ start(c) { c.close(); } });
    const res = await env.win.fetch("/upload", { method: "POST", body: stream });
    assert.equal(res.status, 418);
    assert.equal(ch.stats().verifyCalls, 1);
    assert.equal(env.reloads(), 0);
});

test("409 retry_challenge retries solve once and replays fetch", async () => {
    const ch = makeChallengeHandler({ difficulty: 6, retryOnce: true });
    let cleared = false;
    const env = createEnv({
        fetchImpl: async (input, init) => {
            const url = typeof input === "string" ? input : input.url;
            const edge = await ch.handle(url, init && init.body);
            if (edge) {
                if (url === "/.edge/verify-challenge" && edge.ok) cleared = true;
                return edge;
            }
            if (!cleared) {
                return {
                    ok: false,
                    status: 418,
                    url: "https://app.example.com/api/retry",
                    headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
                };
            }
            return { ok: true, status: 200, url: "https://app.example.com/api/retry", headers: makeHeaders() };
        },
    });

    const res = await env.win.fetch("/api/retry");
    assert.equal(res.status, 200);
    assert.equal(ch.stats().verifyCalls, 2);
    assert.equal(env.reloads(), 0);
});

test("solve failure falls back to guarded reload with 30s cooldown", async () => {
    const ch = makeChallengeHandler({ difficulty: 6, verifyOK: false });
    const env = createEnv({
        fetchImpl: async (input, init) => {
            const url = typeof input === "string" ? input : input.url;
            const edge = await ch.handle(url, init && init.body);
            if (edge) return edge;
            return {
                ok: false,
                status: 418,
                url: "https://app.example.com/fail",
                headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
            };
        },
    });

    const r1 = await env.win.fetch("/fail");
    assert.equal(r1.status, 418);
    assert.equal(env.reloads(), 1);

    env.advance(10000);
    await env.win.fetch("/fail");
    assert.equal(env.reloads(), 1);

    env.advance(20000);
    await env.win.fetch("/fail");
    assert.equal(env.reloads(), 2);
});

test("AbortSignal skips solve and reload, and /.edge/* is never intercepted", async () => {
    const ch = makeChallengeHandler({ difficulty: 6 });
    const env = createEnv({
        fetchImpl: async (input, init) => {
            const url = typeof input === "string" ? input : input.url;
            const edge = await ch.handle(url, init && init.body);
            if (edge) return edge;
            return {
                ok: false,
                status: 418,
                url: "https://app.example.com" + url,
                headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
            };
        },
    });

    const controller = new AbortController();
    controller.abort();
    const rAborted = await env.win.fetch("/api/abort", { signal: controller.signal });
    assert.equal(rAborted.status, 418);
    assert.equal(ch.stats().challengeCalls, 0);
    assert.equal(env.reloads(), 0);

    const rEdge = await env.win.fetch("/.edge/verify-session");
    assert.equal(rEdge.status, 418);
    assert.equal(ch.stats().challengeCalls, 0);
    assert.equal(env.reloads(), 0);
});

test("visibilitychange proactively checks clearance-status (debounced) without reload", async () => {
    const ch = makeChallengeHandler({ difficulty: 6 });
    let statusCalls = 0;
    let statusValid = false;
    const env = createEnv({
        fetchImpl: async (input, init) => {
            const url = typeof input === "string" ? input : input.url;
            const edge = await ch.handle(url, init && init.body);
            if (edge) return edge;
            if (url === "/.edge/clearance-status") {
                statusCalls++;
                return {
                    ok: true,
                    status: 200,
                    url: "https://app.example.com/.edge/clearance-status",
                    headers: makeHeaders(),
                    json: async () => ({
                        valid: statusValid,
                        remaining_seconds: statusValid ? 3600 : 0,
                        ttl_seconds: 7200,
                        renewed: false,
                    }),
                };
            }
            return { ok: true, status: 200, url: "https://app.example.com" + url, headers: makeHeaders() };
        },
    });

    // No initial check at t=0.
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(statusCalls, 0);

    // Tab becomes visible with invalid clearance -> silent solve, zero reload.
    env.doc.visibilityState = "visible";
    env.doc.dispatch("visibilitychange");
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(statusCalls, 1);
    assert.equal(ch.stats().verifyCalls, 1);
    assert.equal(env.reloads(), 0);

    // Immediate second visibilitychange is debounced (<60s).
    env.advance(10000);
    env.doc.dispatch("visibilitychange");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(statusCalls, 1);

    // After 60s with valid:true -> checks status, skips solve.
    statusValid = true;
    env.advance(55000);
    env.doc.dispatch("visibilitychange");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(statusCalls, 2);
    assert.equal(ch.stats().verifyCalls, 1);
    assert.equal(env.reloads(), 0);
});

test("XHR 418 triggers silent solve without reloading on success", async () => {
    const ch = makeChallengeHandler({ difficulty: 6 });
    const env = createEnv({
        fetchImpl: async (input, init) => {
            const url = typeof input === "string" ? input : input.url;
            const edge = await ch.handle(url, init && init.body);
            if (edge) return edge;
            return { ok: true, status: 200, headers: makeHeaders() };
        },
        xhrFactory: (_method, url) => {
            if (url === "/ok") {
                return { status: 418, headers: { "x-flaron-shield-challenge": "1" } };
            }
            return { status: 418, headers: {} };
        },
    });

    const x1 = new env.win.XMLHttpRequest();
    x1.open("GET", "/no-hdr");
    x1.send();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(ch.stats().verifyCalls, 0);

    const x2 = new env.win.XMLHttpRequest();
    x2.open("GET", "/ok");
    x2.send();
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(ch.stats().verifyCalls, 1);
    assert.equal(env.reloads(), 0);
});

test("sessionStorage throwing fallback and double-install guard", async () => {
    const ch = makeChallengeHandler({ difficulty: 6, verifyOK: false });
    const env = createEnv({
        throwingStorage: true,
        fetchImpl: async (input, init) => {
            const url = typeof input === "string" ? input : input.url;
            const edge = await ch.handle(url, init && init.body);
            if (edge) return edge;
            return {
                ok: false,
                status: 418,
                url: "https://app.example.com/a",
                headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
            };
        },
    });

    const wrappedFetch = env.win.fetch;
    env.runAgain();
    assert.equal(env.win.fetch, wrappedFetch);

    await env.win.fetch("/a");
    assert.equal(env.reloads(), 1);
    env.advance(60000);
    await env.win.fetch("/a");
    assert.equal(env.reloads(), 1);
});

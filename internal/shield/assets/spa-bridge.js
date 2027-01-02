// Flaron Shield Silent SPA Bridge (/.edge/spa-bridge.js).
// Zero external dependencies; strict CSP (script-src 'self') safe; zero inline
// styles; Tor Browser / RFP safe; HTTP .onion compatible via pure-JS FIPS 180-4
// SHA-256 with MessageChannel time-slicing.
// Silently refreshes Shield PoW clearances on same-origin 418 challenges (and
// proactively on tab return via /.edge/clearance-status), replaying fetch calls
// seamlessly once and falling back to a 30s-guarded reload only if solving fails.
(function () {
    "use strict";

    if (typeof window === "undefined") {
        return;
    }
    if (window.__flaronSPABridgeInstalled) {
        return;
    }
    window.__flaronSPABridgeInstalled = true;

    const CHALLENGE_URL = "/.edge/challenge";
    const VERIFY_URL = "/.edge/verify-challenge";
    const STATUS_URL = "/.edge/clearance-status";
    const EDGE_PREFIX = "/.edge/";
    const SHIELD_CHALLENGE_HEADER = "X-Flaron-Shield-Challenge";
    const RELOAD_TS_KEY = "__flaron_shield_reload_ts";
    const RELOAD_COOLDOWN_MS = 30000;
    const SOLVE_STATE_KEY = "__flaron_shield_solve_state";
    const SOLVE_LOCK_STALE_MS = 25000;
    const BROADCAST_CHANNEL_NAME = "flaron-shield-bridge";
    const MIN_STATUS_CHECK_INTERVAL_MS = 60000;
    const MAX_STATUS_CHECK_INTERVAL_MS = 3600000;
    const POW_BATCH_SIZE = 2048;
    const POW_SLICE_MS = 12;
    const MAX_SOLVE_MS = 20000;
    const MIN_DIFFICULTY = 1;
    const MAX_DIFFICULTY = 28;
    const TAB_ID = String(Date.now()) + "-" + Math.random().toString(36).slice(2);

    const origFetch = typeof window.fetch === "function" ? window.fetch : null;
    let memReloaded = false;
    let inflightSolve = null;
    let crossTabWaiters = [];
    let lastStatusCheckTs = 0;
    let hiddenAtTs = 0;
    let statusTimer = null;
    let statusCheckInFlight = false;

    const SHA256_K = new Int32Array([
        0x428a2f98 | 0, 0x71374491 | 0, 0xb5c0fbcf | 0, 0xe9b5dba5 | 0,
        0x3956c25b | 0, 0x59f111f1 | 0, 0x923f82a4 | 0, 0xab1c5ed5 | 0,
        0xd807aa98 | 0, 0x12835b01 | 0, 0x243185be | 0, 0x550c7dc3 | 0,
        0x72be5d74 | 0, 0x80deb1fe | 0, 0x9bdc06a7 | 0, 0xc19bf174 | 0,
        0xe49b69c1 | 0, 0xefbe4786 | 0, 0x0fc19dc6 | 0, 0x240ca1cc | 0,
        0x2de92c6f | 0, 0x4a7484aa | 0, 0x5cb0a9dc | 0, 0x76f988da | 0,
        0x983e5152 | 0, 0xa831c66d | 0, 0xb00327c8 | 0, 0xbf597fc7 | 0,
        0xc6e00bf3 | 0, 0xd5a79147 | 0, 0x06ca6351 | 0, 0x14292967 | 0,
        0x27b70a85 | 0, 0x2e1b2138 | 0, 0x4d2c6dfc | 0, 0x53380d13 | 0,
        0x650a7354 | 0, 0x766a0abb | 0, 0x81c2c92e | 0, 0x92722c85 | 0,
        0xa2bfe8a1 | 0, 0xa81a664b | 0, 0xc24b8b70 | 0, 0xc76c51a3 | 0,
        0xd192e819 | 0, 0xd6990624 | 0, 0xf40e3585 | 0, 0x106aa070 | 0,
        0x19a4c116 | 0, 0x1e376c08 | 0, 0x2748774c | 0, 0x34b0bcb5 | 0,
        0x391c0cb3 | 0, 0x4ed8aa4a | 0, 0x5b9cca4f | 0, 0x682e6ff3 | 0,
        0x748f82ee | 0, 0x78a5636f | 0, 0x84c87814 | 0, 0x8cc70208 | 0,
        0x90befffa | 0, 0xa4506ceb | 0, 0xbef9a3f7 | 0, 0xc67178f2 | 0,
    ]);
    const SHA256_W = new Int32Array(64);
    const SHA256_BLOCK = new Uint8Array(64);
    const SHA256_STATE = new Int32Array(8);
    const SHA256_OUT = new Uint8Array(32);

    function sha256Compress(hState, block, offset) {
        for (let i = 0; i < 16; i++) {
            const j = offset + (i << 2);
            SHA256_W[i] =
                ((block[j] << 24) |
                    (block[j + 1] << 16) |
                    (block[j + 2] << 8) |
                    block[j + 3]) |
                0;
        }
        for (let i = 16; i < 64; i++) {
            const w15 = SHA256_W[i - 15];
            const w2 = SHA256_W[i - 2];
            const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
            const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
            SHA256_W[i] = (SHA256_W[i - 16] + s0 + SHA256_W[i - 7] + s1) | 0;
        }

        let a = hState[0];
        let b = hState[1];
        let c = hState[2];
        let d = hState[3];
        let e = hState[4];
        let f = hState[5];
        let g = hState[6];
        let h = hState[7];

        for (let i = 0; i < 64; i++) {
            const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
            const ch = (e & f) ^ (~e & g);
            const temp1 = (h + S1 + ch + SHA256_K[i] + SHA256_W[i]) | 0;
            const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = (S0 + maj) | 0;

            h = g;
            g = f;
            f = e;
            e = (d + temp1) | 0;
            d = c;
            c = b;
            b = a;
            a = (temp1 + temp2) | 0;
        }

        hState[0] = (hState[0] + a) | 0;
        hState[1] = (hState[1] + b) | 0;
        hState[2] = (hState[2] + c) | 0;
        hState[3] = (hState[3] + d) | 0;
        hState[4] = (hState[4] + e) | 0;
        hState[5] = (hState[5] + f) | 0;
        hState[6] = (hState[6] + g) | 0;
        hState[7] = (hState[7] + h) | 0;
    }

    function sha256(bytes) {
        SHA256_STATE[0] = 0x6a09e667 | 0;
        SHA256_STATE[1] = 0xbb67ae85 | 0;
        SHA256_STATE[2] = 0x3c6ef372 | 0;
        SHA256_STATE[3] = 0xa54ff53a | 0;
        SHA256_STATE[4] = 0x510e527f | 0;
        SHA256_STATE[5] = 0x9b05688c | 0;
        SHA256_STATE[6] = 0x1f83d9ab | 0;
        SHA256_STATE[7] = 0x5be0cd19 | 0;

        const len = bytes.length;
        let offset = 0;
        while (offset + 64 <= len) {
            sha256Compress(SHA256_STATE, bytes, offset);
            offset += 64;
        }

        const rem = len - offset;
        SHA256_BLOCK.fill(0);
        if (rem > 0) {
            SHA256_BLOCK.set(bytes.subarray(offset, len), 0);
        }
        SHA256_BLOCK[rem] = 0x80;

        if (rem >= 56) {
            sha256Compress(SHA256_STATE, SHA256_BLOCK, 0);
            SHA256_BLOCK.fill(0);
        }

        const bitLenHi = (len >>> 29) >>> 0;
        const bitLenLo = (len << 3) >>> 0;
        SHA256_BLOCK[56] = (bitLenHi >>> 24) & 0xff;
        SHA256_BLOCK[57] = (bitLenHi >>> 16) & 0xff;
        SHA256_BLOCK[58] = (bitLenHi >>> 8) & 0xff;
        SHA256_BLOCK[59] = bitLenHi & 0xff;
        SHA256_BLOCK[60] = (bitLenLo >>> 24) & 0xff;
        SHA256_BLOCK[61] = (bitLenLo >>> 16) & 0xff;
        SHA256_BLOCK[62] = (bitLenLo >>> 8) & 0xff;
        SHA256_BLOCK[63] = bitLenLo & 0xff;
        sha256Compress(SHA256_STATE, SHA256_BLOCK, 0);

        for (let i = 0; i < 8; i++) {
            const w = SHA256_STATE[i];
            const j = i << 2;
            SHA256_OUT[j] = (w >>> 24) & 0xff;
            SHA256_OUT[j + 1] = (w >>> 16) & 0xff;
            SHA256_OUT[j + 2] = (w >>> 8) & 0xff;
            SHA256_OUT[j + 3] = w & 0xff;
        }
        return SHA256_OUT;
    }

    const yieldQueue = [];
    let yieldChannel = null;
    if (typeof MessageChannel === "function") {
        try {
            yieldChannel = new MessageChannel();
            yieldChannel.port1.onmessage = () => {
                const fn = yieldQueue.shift();
                if (yieldQueue.length === 0 && typeof yieldChannel.port1.unref === "function") {
                    yieldChannel.port1.unref();
                }
                if (fn) fn();
            };
            if (typeof yieldChannel.port1.unref === "function") {
                yieldChannel.port1.unref();
            }
            if (typeof yieldChannel.port2.unref === "function") {
                yieldChannel.port2.unref();
            }
        } catch (_) {
            yieldChannel = null;
        }
    }

    function yieldToEventLoop() {
        if (yieldChannel) {
            return new Promise((resolve) => {
                yieldQueue.push(resolve);
                if (typeof yieldChannel.port1.ref === "function") {
                    yieldChannel.port1.ref();
                }
                yieldChannel.port2.postMessage(null);
            });
        }
        return new Promise((resolve) => setTimeout(resolve, 0));
    }

    function nowPerf() {
        if (typeof performance !== "undefined" && typeof performance.now === "function") {
            return performance.now();
        }
        return Date.now();
    }

    function hexToBytes(hex) {
        if (typeof hex !== "string" || hex.length === 0 || (hex.length & 1) !== 0) {
            return null;
        }
        const out = new Uint8Array(hex.length / 2);
        for (let i = 0; i < out.length; i++) {
            const v = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
            if (Number.isNaN(v)) {
                return null;
            }
            out[i] = v;
        }
        return out;
    }

    function bytesToHex(bytes) {
        let s = "";
        for (let i = 0; i < bytes.length; i++) {
            s += bytes[i].toString(16).padStart(2, "0");
        }
        return s;
    }

    function leadingZeroBits(buf) {
        let total = 0;
        for (let i = 0; i < buf.length; i++) {
            const v = buf[i];
            if (v === 0) {
                total += 8;
                continue;
            }
            total += Math.clz32(v) - 24;
            break;
        }
        return total;
    }

    async function solvePoW(challengeHex, difficulty) {
        const diff = Number(difficulty);
        if (!Number.isFinite(diff) || diff < MIN_DIFFICULTY || diff > MAX_DIFFICULTY) {
            return null;
        }
        const prefix = hexToBytes(challengeHex);
        if (!prefix) {
            return null;
        }
        const buf = new Uint8Array(prefix.length + 8);
        buf.set(prefix, 0);
        const view = new DataView(buf.buffer);
        const start = nowPerf();
        let sliceStart = start;
        let counter = 0;

        for (;;) {
            for (let batch = 0; batch < POW_BATCH_SIZE; batch++) {
                view.setUint32(prefix.length, Math.floor(counter / 0x100000000), false);
                view.setUint32(prefix.length + 4, counter >>> 0, false);
                const digest = sha256(buf);
                counter++;
                if (leadingZeroBits(digest) >= diff) {
                    return {
                        token: bytesToHex(buf),
                        solveMs: nowPerf() - start,
                        iterations: counter,
                    };
                }
            }
            const elapsed = nowPerf() - start;
            if (elapsed >= MAX_SOLVE_MS) {
                return null;
            }
            if (nowPerf() - sliceStart >= POW_SLICE_MS) {
                await yieldToEventLoop();
                sliceStart = nowPerf();
            }
        }
    }

    function collectSignals(solveMs, iterations) {
        const nav = typeof navigator !== "undefined" ? navigator : {};
        const scr = typeof screen !== "undefined" ? screen : {};
        let renderer = "";
        try {
            if (typeof document !== "undefined" && typeof document.createElement === "function") {
                const canvas = document.createElement("canvas");
                const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
                if (gl) {
                    const dbg = gl.getExtension("WEBGL_debug_renderer_info");
                    renderer = dbg ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || "") : "";
                }
            }
        } catch (_) {
            // ignore WebGL restrictions
        }
        return {
            webdriver: Boolean(nav.webdriver),
            webglRenderer: renderer,
            hasChrome: typeof window.chrome !== "undefined",
            langCount: Array.isArray(nav.languages) ? nav.languages.length : 0,
            pluginCount: nav.plugins ? nav.plugins.length : 0,
            outerWidth: typeof window.outerWidth === "number" ? window.outerWidth : 0,
            screenMatch:
                typeof window.innerWidth === "number" &&
                typeof scr.width === "number" &&
                window.innerWidth === scr.width &&
                window.innerHeight === scr.height,
            cores: typeof nav.hardwareConcurrency === "number" ? nav.hardwareConcurrency : 0,
            solveMs: Math.max(0, Math.round(solveMs)),
            hashRate: solveMs > 0 ? Math.round((iterations / solveMs) * 1000) : 0,
        };
    }

    function parseSameOriginURL(raw) {
        if (raw == null || raw === "") {
            return null;
        }
        try {
            const loc = window.location;
            if (!loc || !loc.href || !loc.origin || loc.origin === "null") {
                return null;
            }
            const parsed = new URL(String(raw), loc.href);
            if (parsed.origin !== loc.origin) {
                return null;
            }
            return parsed;
        } catch (_) {
            return null;
        }
    }

    function isSameOriginNonEdgeURL(raw) {
        const parsed = parseSameOriginURL(raw);
        return Boolean(parsed && !parsed.pathname.startsWith(EDGE_PREFIX));
    }

    function extractFetchURL(input) {
        if (typeof input === "string") {
            return input;
        }
        if (input && typeof input.url === "string") {
            return input.url;
        }
        if (input && typeof input.href === "string") {
            return input.href;
        }
        return String(input);
    }

    function isAborted(sig) {
        return Boolean(sig && sig.aborted);
    }

    function triggerGuardedReload() {
        const now = Date.now();
        try {
            const storage = window.sessionStorage;
            if (!storage) {
                throw new Error("no_session_storage");
            }
            const prev = parseInt(storage.getItem(RELOAD_TS_KEY) || "0", 10);
            if (prev > 0 && now - prev < RELOAD_COOLDOWN_MS) {
                return false;
            }
            storage.setItem(RELOAD_TS_KEY, String(now));
        } catch (_) {
            if (memReloaded) {
                return false;
            }
            memReloaded = true;
        }
        if (window.location && typeof window.location.reload === "function") {
            window.location.reload();
        }
        return true;
    }

    // Cross-tab coordination via BroadcastChannel + localStorage (with graceful fallback).
    let bc = null;
    function notifyWaiters(ok) {
        const list = crossTabWaiters;
        crossTabWaiters = [];
        for (let i = 0; i < list.length; i++) {
            list[i](ok);
        }
    }

    if (typeof window.BroadcastChannel === "function" || typeof BroadcastChannel === "function") {
        try {
            const BCtor = window.BroadcastChannel || BroadcastChannel;
            bc = new BCtor(BROADCAST_CHANNEL_NAME);
            bc.onmessage = (ev) => {
                const msg = ev && ev.data;
                if (!msg || msg.tabId === TAB_ID) {
                    return;
                }
                if (msg.type === "solved") {
                    notifyWaiters(true);
                } else if (msg.type === "failed") {
                    notifyWaiters(false);
                }
            };
            if (typeof bc.unref === "function") {
                bc.unref();
            }
        } catch (_) {
            bc = null;
        }
    }

    function readSolveState() {
        try {
            const ls = window.localStorage;
            if (!ls) return null;
            const raw = ls.getItem(SOLVE_STATE_KEY);
            if (!raw) return null;
            const parsed = JSON.parse(raw);
            if (!parsed || typeof parsed !== "object") return null;
            return parsed;
        } catch (_) {
            return null;
        }
    }

    function writeSolveState(state) {
        try {
            const ls = window.localStorage;
            if (!ls) return;
            ls.setItem(
                SOLVE_STATE_KEY,
                JSON.stringify({ state: state, tabId: TAB_ID, ts: Date.now() })
            );
        } catch (_) {
            // ignore storage errors (strict privacy / opaque origin)
        }
        if (bc && (state === "solved" || state === "failed" || state === "solving")) {
            try {
                bc.postMessage({ type: state, tabId: TAB_ID, ts: Date.now() });
            } catch (_) {
                // ignore
            }
        }
    }

    function waitForOtherTabSolve() {
        return new Promise((resolve) => {
            let settled = false;
            const done = (ok) => {
                if (settled) return;
                settled = true;
                if (pollId !== null) clearInterval(pollId);
                if (timeoutId !== null) clearTimeout(timeoutId);
                resolve(ok);
            };
            crossTabWaiters.push(done);
            const pollId = setInterval(() => {
                const st = readSolveState();
                if (!st || st.tabId === TAB_ID) {
                    done(null);
                    return;
                }
                if (st.state === "solved") {
                    done(true);
                } else if (st.state === "failed") {
                    done(false);
                } else if (Date.now() - Number(st.ts || 0) >= SOLVE_LOCK_STALE_MS) {
                    done(null);
                }
            }, 250);
            const timeoutId = setTimeout(() => done(null), MAX_SOLVE_MS);
            if (typeof pollId.unref === "function") pollId.unref();
            if (typeof timeoutId.unref === "function") timeoutId.unref();
        });
    }

    async function runSolveOnce() {
        if (!origFetch) {
            return false;
        }
        try {
            const chRes = await origFetch.call(window, CHALLENGE_URL, {
                method: "POST",
                credentials: "same-origin",
                cache: "no-store",
                headers: { "Content-Type": "application/json" },
                body: "{}",
            });
            if (!chRes || !chRes.ok) {
                return false;
            }
            let challenge = await chRes.json();
            for (let attempt = 0; attempt < 2; attempt++) {
                if (!challenge || !challenge.challenge || !challenge.challenge_token) {
                    return false;
                }
                const diff = Number(challenge.difficulty || 16);
                const solved = await solvePoW(challenge.challenge, diff);
                if (!solved) {
                    return false;
                }
                const signals = collectSignals(solved.solveMs, solved.iterations);
                const verRes = await origFetch.call(window, VERIFY_URL, {
                    method: "POST",
                    credentials: "same-origin",
                    cache: "no-store",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        token: solved.token,
                        challenge_token: challenge.challenge_token,
                        signals: signals,
                    }),
                });
                if (verRes && verRes.ok) {
                    return true;
                }
                if (verRes && verRes.status === 409) {
                    const retryData = await verRes.json().catch(() => null);
                    if (retryData && retryData.retry_challenge) {
                        challenge = retryData.retry_challenge;
                        continue;
                    }
                }
                return false;
            }
            return false;
        } catch (_) {
            return false;
        }
    }

    function solveClearance() {
        if (inflightSolve) {
            return inflightSolve;
        }
        inflightSolve = (async () => {
            const existing = readSolveState();
            if (
                existing &&
                existing.state === "solving" &&
                existing.tabId !== TAB_ID &&
                Date.now() - Number(existing.ts || 0) < SOLVE_LOCK_STALE_MS
            ) {
                const peerResult = await waitForOtherTabSolve();
                if (peerResult === true) {
                    return true;
                }
                if (peerResult === false) {
                    return false;
                }
            }
            writeSolveState("solving");
            const ok = await runSolveOnce();
            writeSolveState(ok ? "solved" : "failed");
            return ok;
        })().finally(() => {
            inflightSolve = null;
        });
        return inflightSolve;
    }

    function isReadableStreamBody(body) {
        return typeof ReadableStream === "function" && body instanceof ReadableStream;
    }

    function prepareReplay(input, init) {
        try {
            if (init && isReadableStreamBody(init.body)) {
                return { replayable: false };
            }
            if (typeof Request === "function" && input instanceof Request) {
                if (input.bodyUsed) {
                    return { replayable: false };
                }
                const cloned = input.clone();
                const clonedInit = init ? Object.assign({}, init) : undefined;
                return {
                    replayable: true,
                    replay() {
                        return clonedInit !== undefined
                            ? origFetch.call(window, cloned, clonedInit)
                            : origFetch.call(window, cloned);
                    },
                };
            }
            if (input && typeof input === "object" && typeof input.clone === "function" && typeof input.url === "string") {
                if (input.bodyUsed) {
                    return { replayable: false };
                }
                const cloned = input.clone();
                const clonedInit = init ? Object.assign({}, init) : undefined;
                return {
                    replayable: true,
                    replay() {
                        return clonedInit !== undefined
                            ? origFetch.call(window, cloned, clonedInit)
                            : origFetch.call(window, cloned);
                    },
                };
            }
            const replayInput = input;
            const replayInit = init ? Object.assign({}, init) : undefined;
            return {
                replayable: true,
                replay() {
                    return replayInit !== undefined
                        ? origFetch.call(window, replayInput, replayInit)
                        : origFetch.call(window, replayInput);
                },
            };
        } catch (_) {
            return { replayable: false };
        }
    }

    if (origFetch) {
        window.fetch = function flaronShieldFetch(input, init) {
            let reqURL = "";
            try {
                reqURL = extractFetchURL(input);
            } catch (_) {
                reqURL = "";
            }
            if (!isSameOriginNonEdgeURL(reqURL)) {
                return origFetch.apply(this, arguments);
            }
            const reqSignal =
                (init && init.signal) ||
                (input && typeof input === "object" && input.signal) ||
                null;
            const replayInfo = prepareReplay(input, init);
            const result = origFetch.apply(this, arguments);
            if (result && typeof result.then === "function") {
                return result.then(async (res) => {
                    try {
                        if (
                            !res ||
                            res.status !== 418 ||
                            !isSameOriginNonEdgeURL(res.url || reqURL) ||
                            !res.headers ||
                            typeof res.headers.get !== "function" ||
                            res.headers.get(SHIELD_CHALLENGE_HEADER) !== "1"
                        ) {
                            return res;
                        }
                        if (isAborted(reqSignal)) {
                            return res;
                        }
                        const ok = await solveClearance();
                        if (isAborted(reqSignal)) {
                            return res;
                        }
                        if (ok) {
                            if (replayInfo.replayable) {
                                return await replayInfo.replay();
                            }
                            return res;
                        }
                        triggerGuardedReload();
                        return res;
                    } catch (_) {
                        return res;
                    }
                });
            }
            return result;
        };
    }

    const XHR = window.XMLHttpRequest || (typeof XMLHttpRequest !== "undefined" ? XMLHttpRequest : undefined);
    if (typeof XHR === "function" && XHR.prototype) {
        const xhrURLs = new WeakMap();
        const origOpen = XHR.prototype.open;
        const origSend = XHR.prototype.send;
        if (typeof origOpen === "function" && typeof origSend === "function") {
            XHR.prototype.open = function flaronShieldXHROpen(_method, url) {
                try {
                    xhrURLs.set(this, url);
                } catch (_) {
                    // ignore
                }
                return origOpen.apply(this, arguments);
            };
            XHR.prototype.send = function flaronShieldXHRSend() {
                const onLoadEnd = () => {
                    try {
                        if (this.status === 418) {
                            const rawURL = this.responseURL || xhrURLs.get(this);
                            if (
                                isSameOriginNonEdgeURL(rawURL) &&
                                typeof this.getResponseHeader === "function" &&
                                this.getResponseHeader(SHIELD_CHALLENGE_HEADER) === "1"
                            ) {
                                solveClearance().then((ok) => {
                                    if (!ok) {
                                        triggerGuardedReload();
                                    }
                                });
                            }
                        }
                    } catch (_) {
                        // Never break caller XHR callbacks.
                    }
                };
                if (typeof this.addEventListener === "function") {
                    this.addEventListener("loadend", onLoadEnd, { once: true });
                }
                return origSend.apply(this, arguments);
            };
        }
    }

    // Proactive background refresh via /.edge/clearance-status.
    function clampStatusInterval(ms) {
        if (!Number.isFinite(ms) || ms < MIN_STATUS_CHECK_INTERVAL_MS) {
            return MIN_STATUS_CHECK_INTERVAL_MS;
        }
        if (ms > MAX_STATUS_CHECK_INTERVAL_MS) {
            return MAX_STATUS_CHECK_INTERVAL_MS;
        }
        return Math.round(ms);
    }

    function scheduleStatusCheck(delayMs) {
        if (statusTimer !== null) {
            clearTimeout(statusTimer);
            statusTimer = null;
        }
        const wait = clampStatusInterval(delayMs);
        statusTimer = setTimeout(() => {
            statusTimer = null;
            if (typeof document !== "undefined" && document.visibilityState === "hidden") {
                return;
            }
            void checkAndRefreshClearance();
        }, wait);
        if (statusTimer && typeof statusTimer.unref === "function") {
            statusTimer.unref();
        }
    }

    async function checkAndRefreshClearance() {
        if (statusCheckInFlight || !origFetch) {
            return;
        }
        statusCheckInFlight = true;
        lastStatusCheckTs = Date.now();
        try {
            const res = await origFetch.call(window, STATUS_URL, {
                method: "GET",
                credentials: "same-origin",
                cache: "no-store",
            });
            if (!res || !res.ok) {
                return;
            }
            const data = await res.json();
            if (!data || typeof data !== "object") {
                return;
            }
            if (data.valid === false) {
                await solveClearance();
                const ttlMs = Number(data.ttl_seconds || 0) * 1000;
                if (ttlMs > 0) {
                    scheduleStatusCheck(ttlMs * 0.4);
                }
                return;
            }
            if (data.valid === true) {
                const remMs = Number(data.remaining_seconds || 0) * 1000;
                const ttlMs = Number(data.ttl_seconds || 0) * 1000;
                scheduleStatusCheck(remMs > 0 ? remMs * 0.4 : ttlMs * 0.4);
            }
        } catch (_) {
            // Proactive checks never disrupt browsing or reload on error.
        } finally {
            statusCheckInFlight = false;
        }
    }

    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
        document.addEventListener("visibilitychange", () => {
            if (document.visibilityState === "hidden") {
                hiddenAtTs = Date.now();
                return;
            }
            if (document.visibilityState !== "visible") {
                return;
            }
            const now = Date.now();
            const sinceLast = lastStatusCheckTs > 0 ? now - lastStatusCheckTs : Infinity;
            const hiddenLongEnough = hiddenAtTs > 0 && now - hiddenAtTs >= MIN_STATUS_CHECK_INTERVAL_MS;
            if (sinceLast < MIN_STATUS_CHECK_INTERVAL_MS) {
                return;
            }
            if (lastStatusCheckTs === 0 || sinceLast >= MIN_STATUS_CHECK_INTERVAL_MS || hiddenLongEnough) {
                void checkAndRefreshClearance();
            }
        });
    }

    if (typeof module === "object" && module && module.exports) {
        module.exports = { sha256, solvePoW, solveClearance, checkAndRefreshClearance };
    }
})();

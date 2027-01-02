import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const probeSource = fs.readFileSync(path.join(__dirname, "probe.js"), "utf8");

function runProbeEnv({
    readyState = "complete",
    navEntry = { startTime: 0, requestStart: 10, responseStart: 52.34, domContentLoadedEventEnd: 180.7, loadEventEnd: 412.2 },
    pingOK = true,
    pingStatus = 204,
    pingDelayMs = 15,
    beaconOK = true,
    hasBeacon = true,
    initialNow = 1000000,
    initialSessionStore = null,
    throwingStorage = false,
} = {}) {
    const fetchCalls = [];
    const beaconCalls = [];
    let perfNow = 100;
    let nowMs = initialNow;
    const loadListeners = [];
    const store = initialSessionStore || new Map();

    const win = {
        sessionStorage: throwingStorage
            ? {
                  getItem() {
                      throw new Error("storage_blocked");
                  },
                  setItem() {
                      throw new Error("storage_blocked");
                  },
              }
            : {
                  getItem: (k) => (store.has(k) ? store.get(k) : null),
                  setItem: (k, v) => store.set(k, String(v)),
              },
        addEventListener(type, fn) {
            if (type === "load") loadListeners.push(fn);
        },
        requestIdleCallback(fn) {
            fn();
        },
    };
    const doc = { readyState };
    const nav = hasBeacon
        ? {
              sendBeacon(url, blob) {
                  beaconCalls.push({ url, blob });
                  return beaconOK;
              },
          }
        : {};

    const sandbox = {
        window: win,
        document: doc,
        navigator: nav,
        Blob: globalThis.Blob,
        Date: { now: () => nowMs },
        performance: {
            now: () => perfNow,
            getEntriesByType: (t) => (t === "navigation" && navEntry ? [navEntry] : []),
        },
        fetch: async (url, init) => {
            fetchCalls.push({ url, init });
            if (url === "/.edge/ping") {
                perfNow += pingDelayMs;
                return { ok: pingOK, status: pingStatus };
            }
            return { ok: true, status: 204 };
        },
        setTimeout: (fn) => fn(),
        console,
    };

    vm.createContext(sandbox);
    vm.runInContext(probeSource, sandbox, { filename: "probe.js" });

    return {
        win,
        sandbox,
        fetchCalls,
        beaconCalls,
        store,
        fireLoad: () => {
            for (const fn of loadListeners) fn();
        },
        runAgain: () => vm.runInContext(probeSource, sandbox, { filename: "probe.js" }),
    };
}

test("probe.js pings /.edge/ping and sends compact nav+rtt JSON via sendBeacon", async () => {
    const env = runProbeEnv({ pingDelayMs: 23.46 });
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(env.fetchCalls.length, 1);
    assert.equal(env.fetchCalls[0].url, "/.edge/ping");
    assert.equal(env.fetchCalls[0].init.method, "HEAD");
    assert.equal(env.fetchCalls[0].init.cache, "no-store");
    assert.equal(env.fetchCalls[0].init.credentials, "omit");

    assert.equal(env.beaconCalls.length, 1);
    assert.equal(env.beaconCalls[0].url, "/.edge/probe-report");
    assert.equal(env.beaconCalls[0].blob.type, "application/json");
    const parsed = JSON.parse(await env.beaconCalls[0].blob.text());
    assert.deepEqual(parsed, {
        ttfb_ms: 42.3,
        dom_load_ms: 180.7,
        page_load_ms: 412.2,
        rtt_ms: 23.5,
    });
});

test("probe.js falls back to fetch POST keepalive when sendBeacon fails or is absent", async () => {
    const env = runProbeEnv({ hasBeacon: true, beaconOK: false, pingDelayMs: 12 });
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(env.beaconCalls.length, 1);
    assert.equal(env.fetchCalls.length, 2);
    const reportCall = env.fetchCalls[1];
    assert.equal(reportCall.url, "/.edge/probe-report");
    assert.equal(reportCall.init.method, "POST");
    assert.equal(reportCall.init.keepalive, true);
    assert.equal(reportCall.init.credentials, "omit");
    assert.equal(reportCall.init.headers["Content-Type"], "application/json");
    const parsed = JSON.parse(reportCall.init.body);
    assert.equal(parsed.rtt_ms, 12);
});

test("probe.js waits for load event, clamps outliers, and respects double-install guard", async () => {
    const env = runProbeEnv({
        readyState: "interactive",
        navEntry: { startTime: 0, requestStart: 10, responseStart: 999999, domContentLoadedEventEnd: 250000, loadEventEnd: -5 },
        pingDelayMs: 90000,
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(env.fetchCalls.length, 0);

    env.runAgain();
    env.fireLoad();
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(env.fetchCalls.length, 1);
    assert.equal(env.beaconCalls.length, 1);
    const parsed = JSON.parse(await env.beaconCalls[0].blob.text());
    assert.deepEqual(parsed, {
        ttfb_ms: 60000,
        dom_load_ms: 120000,
        rtt_ms: 60000,
    });
});

test("probe.js skips sending when no valid positive metrics are available", async () => {
    const env = runProbeEnv({ navEntry: null, pingOK: false, pingStatus: 500 });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(env.beaconCalls.length, 0);
    assert.equal(env.fetchCalls.length, 1);
});

test("probe.js respects 5-minute sessionStorage cooldown and tolerates throwing storage", async () => {
    const shared = new Map();

    // First page load records timestamp and sends beacon.
    const env1 = runProbeEnv({ initialNow: 1000000, initialSessionStore: shared });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(env1.beaconCalls.length, 1);
    assert.equal(shared.get("__flaron_probe_ts"), "1000000");

    // Second page load within 5 minutes skips ping and beacon.
    const env2 = runProbeEnv({ initialNow: 1000000 + 299999, initialSessionStore: shared });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(env2.fetchCalls.length, 0);
    assert.equal(env2.beaconCalls.length, 0);

    // Third page load at 5 minutes sends again and updates timestamp.
    const env3 = runProbeEnv({ initialNow: 1000000 + 300000, initialSessionStore: shared });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(env3.beaconCalls.length, 1);
    assert.equal(shared.get("__flaron_probe_ts"), String(1000000 + 300000));

    // Throwing sessionStorage falls back cleanly and still sends beacon.
    const envThrow = runProbeEnv({ throwingStorage: true, initialNow: 2000000 });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(envThrow.fetchCalls.length, 1);
    assert.equal(envThrow.beaconCalls.length, 1);
});

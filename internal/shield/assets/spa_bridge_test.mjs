import test from "node:test";
import assert from "node:assert/strict";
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
    const store = new Map();
    const storage = throwingStorage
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
          };

    const win = {
        location: {
            origin,
            href,
            reload() {
                reloads++;
            },
        },
        sessionStorage: storage,
        fetch: fetchImpl || (async () => ({ status: 200, url: href, headers: makeHeaders() })),
        XMLHttpRequest: makeFakeXHR(xhrFactory || (() => ({ status: 200, headers: {} }))),
    };

    const sandbox = {
        window: win,
        XMLHttpRequest: win.XMLHttpRequest,
        URL,
        Date: { now: () => nowMs },
        WeakMap,
        console,
    };
    vm.createContext(sandbox);
    vm.runInContext(bridgeSource, sandbox, { filename: "spa-bridge.js" });

    return {
        win,
        sandbox,
        reloads: () => reloads,
        advance: (ms) => {
            nowMs += ms;
        },
        runAgain: () => vm.runInContext(bridgeSource, sandbox, { filename: "spa-bridge.js" }),
        store,
    };
}

test("fetch same-origin 418 with challenge header triggers reload (string, URL, Request)", async () => {
    const calls = [];
    const env = createEnv({
        fetchImpl: async (input, init) => {
            calls.push({ input, init });
            return {
                status: 418,
                url: "",
                headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
            };
        },
    });

    const res1 = await env.win.fetch("/api/me", { method: "GET" });
    assert.equal(res1.status, 418);
    assert.equal(env.reloads(), 1);
    assert.equal(calls[0].init.method, "GET");

    env.advance(31000);
    await env.win.fetch(new URL("https://app.example.com/api/items"));
    assert.equal(env.reloads(), 2);

    env.advance(31000);
    await env.win.fetch({ url: "https://app.example.com/api/req" });
    assert.equal(env.reloads(), 3);
});

test("fetch ignores 418 without header, cross-origin, cross-origin redirect, malformed URL, and propagates errors", async () => {
    const env = createEnv({
        fetchImpl: async (input) => {
            const url = typeof input === "string" ? input : input.url;
            if (url === "/no-header") {
                return { status: 418, url: "", headers: makeHeaders({}) };
            }
            if (url === "/fail") {
                throw new Error("network_down");
            }
            if (url === "/redir-cross") {
                return {
                    status: 418,
                    url: "https://other.example.net/challenge",
                    headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
                };
            }
            return {
                status: 418,
                url: "",
                headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
            };
        },
    });

    await env.win.fetch("/no-header");
    await env.win.fetch("https://other.example.net/api");
    await env.win.fetch("/redir-cross");
    await env.win.fetch("http://[invalid-url");
    await assert.rejects(() => env.win.fetch("/fail"), /network_down/);
    assert.equal(env.reloads(), 0);
});

test("XHR reloads on same-origin 418 with header and ignores missing header or cross-origin", () => {
    const env = createEnv({
        xhrFactory: (_method, url) => {
            if (url === "/ok") {
                return { status: 418, headers: { "x-flaron-shield-challenge": "1" } };
            }
            if (url === "/no-hdr") {
                return { status: 418, headers: {} };
            }
            return { status: 418, headers: { "X-Flaron-Shield-Challenge": "1" } };
        },
    });

    const x1 = new env.win.XMLHttpRequest();
    x1.open("GET", "/no-hdr");
    x1.send();
    const x2 = new env.win.XMLHttpRequest();
    x2.open("GET", "https://other.example.net/data");
    x2.send();
    assert.equal(env.reloads(), 0);

    const x3 = new env.win.XMLHttpRequest();
    x3.open("GET", "/ok");
    x3.send();
    assert.equal(env.reloads(), 1);
});

test("30s cooldown via sessionStorage prevents reload loop and resets after 30s", async () => {
    const env = createEnv({
        fetchImpl: async () => ({
            status: 418,
            headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
        }),
    });

    await env.win.fetch("/a");
    assert.equal(env.reloads(), 1);
    assert.equal(env.store.get("__flaron_shield_reload_ts"), "100000");

    env.advance(15000);
    await env.win.fetch("/b");
    assert.equal(env.reloads(), 1);

    env.advance(15000); // total 30000ms
    await env.win.fetch("/c");
    assert.equal(env.reloads(), 2);
});

test("sessionStorage throwing falls back to single in-memory reload", async () => {
    const env = createEnv({
        throwingStorage: true,
        fetchImpl: async () => ({
            status: 418,
            headers: makeHeaders({ "X-Flaron-Shield-Challenge": "1" }),
        }),
    });

    await env.win.fetch("/a");
    assert.equal(env.reloads(), 1);

    env.advance(60000);
    await env.win.fetch("/b");
    assert.equal(env.reloads(), 1);
});

test("double-install guard prevents double wrapping fetch and XHR", () => {
    const env = createEnv();
    const wrappedFetch = env.win.fetch;
    const wrappedOpen = env.win.XMLHttpRequest.prototype.open;
    const wrappedSend = env.win.XMLHttpRequest.prototype.send;

    assert.equal(env.win.__flaronSPABridgeInstalled, true);
    env.runAgain();

    assert.equal(env.win.fetch, wrappedFetch);
    assert.equal(env.win.XMLHttpRequest.prototype.open, wrappedOpen);
    assert.equal(env.win.XMLHttpRequest.prototype.send, wrappedSend);
});

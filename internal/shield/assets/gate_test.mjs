import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const gateSource = fs.readFileSync(path.join(__dirname, "gate.js"), "utf8");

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

class FakeEventTarget {
    constructor() {
        this._listeners = new Map();
    }
    addEventListener(type, fn) {
        let list = this._listeners.get(type);
        if (!list) {
            list = [];
            this._listeners.set(type, list);
        }
        list.push(fn);
    }
    removeEventListener(type, fn) {
        const list = this._listeners.get(type);
        if (!list) return;
        const idx = list.indexOf(fn);
        if (idx >= 0) list.splice(idx, 1);
    }
    dispatchEvent(ev) {
        const list = this._listeners.get(ev.type);
        if (!list) return true;
        for (const fn of [...list]) {
            fn(ev);
        }
        return !ev.defaultPrevented;
    }
}

function makeFakeElement(tagName, attrs = {}) {
    const el = new FakeEventTarget();
    el.tagName = tagName.toUpperCase();
    el._attrs = new Map(Object.entries(attrs));
    el.children = [];
    el.style = {};
    el.value = "";
    el.disabled = false;
    el.parentNode = null;
    el.getAttribute = (k) => (el._attrs.has(k) ? el._attrs.get(k) : null);
    el.setAttribute = (k, v) => el._attrs.set(k, String(v));
    el.removeAttribute = (k) => el._attrs.delete(k);
    el.appendChild = (child) => {
        child.parentNode = el;
        el.children.push(child);
        return child;
    };
    el.removeChild = (child) => {
        const idx = el.children.indexOf(child);
        if (idx >= 0) el.children.splice(idx, 1);
        child.parentNode = null;
        return child;
    };
    el.querySelector = (selector) => {
        if (selector.startsWith('input[type="hidden"][name="')) {
            const name = selector.slice('input[type="hidden"][name="'.length, -2);
            return el.children.find((c) => c.type === "hidden" && c.name === name) || null;
        }
        if (selector === 'input[data-flaron-hp="1"]') {
            return el.children.find((c) => c.getAttribute("data-flaron-hp") === "1") || null;
        }
        return null;
    };
    return el;
}

function makeFakeCSSStyleSheet() {
    return class FakeCSSStyleSheet {
        constructor() {
            this.cssText = "";
        }
        replaceSync(text) {
            this.cssText = String(text);
        }
    };
}

function loadGateEnv({ fetchImpl, formEl = null, hostEl = null, withAdoptedSheets = true, nonce = "" } = {}) {
    const doc = new FakeEventTarget();
    doc.readyState = "complete";
    doc.currentScript = nonce ? { nonce } : null;
    doc.createElement = (tag) => makeFakeElement(tag);
    doc.querySelectorAll = () => [];

    const win = new FakeEventTarget();
    win.chrome = undefined;
    win.innerWidth = 1280;
    win.innerHeight = 800;
    win.outerWidth = 1280;

    const mod = { exports: {} };
    const sandbox = {
        window: win,
        document: doc,
        navigator: { webdriver: false, languages: ["en-US"], plugins: [1], hardwareConcurrency: 4 },
        screen: { width: 1280, height: 800 },
        performance: globalThis.performance,
        MessageChannel: globalThis.MessageChannel,
        CustomEvent: class FakeCustomEvent {
            constructor(type, init = {}) {
                this.type = type;
                this.detail = init.detail;
                this.bubbles = Boolean(init.bubbles);
            }
        },
        fetch: fetchImpl || (async () => ({ ok: true, status: 200, json: async () => ({}) })),
        setTimeout: globalThis.setTimeout,
        clearTimeout: globalThis.clearTimeout,
        Date: globalThis.Date,
        CSSStyleSheet: withAdoptedSheets ? makeFakeCSSStyleSheet() : undefined,
        module: mod,
        console,
    };

    vm.createContext(sandbox);
    vm.runInContext(gateSource, sandbox, { filename: "gate.js" });

    return {
        window: win,
        document: doc,
        exports: mod.exports,
        formEl,
        hostEl,
    };
}

function createWidgetHarness({ minDwellMs = 200, mode = "managed", verifyDelayMs = 0, withAdoptedSheets = true, nonce = "" } = {}) {
    const calls = [];
    const challengeHex = "aa".repeat(32);

    const formEl = makeFakeElement("form");
    const submitter = makeFakeElement("button");
    let submittedWith = [];
    formEl.requestSubmit = (btn) => {
        const ev = {
            type: "submit",
            submitter: btn || null,
            defaultPrevented: false,
            preventDefault() {
                this.defaultPrevented = true;
            },
        };
        const allowed = formEl.dispatchEvent(ev);
        if (allowed) {
            submittedWith.push(ev.submitter);
        }
    };

    const hostEl = makeFakeElement("div", { "data-sitekey": "sk_test", "data-mode": mode });
    hostEl.closest = (sel) => (sel === "form" ? formEl : null);
    const shadow = {
        innerHTML: "",
        adoptedStyleSheets: withAdoptedSheets ? [] : undefined,
        querySelector: () => null,
    };
    if (!withAdoptedSheets) {
        delete shadow.adoptedStyleSheets;
    }
    hostEl.attachShadow = () => shadow;

    const env = loadGateEnv({
        withAdoptedSheets,
        nonce,
        fetchImpl: async (url, init) => {
            calls.push({ url, body: init && init.body ? JSON.parse(init.body) : null, ts: Date.now() });
            if (url === "/.edge/gate-challenge") {
                return {
                    ok: true,
                    status: 200,
                    json: async () => ({
                        challenge: challengeHex,
                        challenge_token: "ctok_1",
                        difficulty: 8,
                        mode,
                        min_dwell_ms: minDwellMs,
                        honeypot_field: "hp_decoy",
                        honeypot_token: "hp_tok_1",
                    }),
                };
            }
            if (url === "/.edge/gate-verify") {
                if (verifyDelayMs > 0) {
                    await new Promise((r) => setTimeout(r, verifyDelayMs));
                }
                return {
                    ok: true,
                    status: 200,
                    json: async () => ({ verified: true, token: "fg1_verified_token" }),
                };
            }
            throw new Error("unexpected fetch url: " + url);
        },
    });

    return { env, formEl, hostEl, shadow, submitter, calls, submittedWith };
}

test("pure-JS sha256 matches Node crypto across block boundaries", () => {
    const { exports } = loadGateEnv();
    const lengths = [0, 3, 40, 55, 56, 64, 200];
    for (const len of lengths) {
        const input = new Uint8Array(len);
        for (let i = 0; i < len; i++) {
            input[i] = (i * 37 + 13) & 0xff;
        }
        const gotHex = Buffer.from(exports.sha256(input)).toString("hex");
        const wantHex = crypto.createHash("sha256").update(input).digest("hex");
        assert.equal(gotHex, wantHex, `sha256 mismatch at length ${len}`);
    }
});

test("solvePoW satisfies difficulty 16 under Node crypto sha256", async () => {
    const { exports } = loadGateEnv();
    const challengeHex = "0123456789abcdef".repeat(4);
    const solved = await exports.solvePoW(challengeHex, 16);
    assert.ok(solved.token.startsWith(challengeHex), "token must preserve challenge prefix");
    assert.equal(solved.token.length, challengeHex.length + 16, "token must append 8-byte nonce");
    const digest = crypto.createHash("sha256").update(Buffer.from(solved.token, "hex")).digest();
    assert.ok(leadingZeroBits(digest) >= 16, `expected >= 16 leading zero bits, got ${leadingZeroBits(digest)}`);
    assert.ok(solved.iterations >= 1);
});

test("adoptedStyleSheets prevents style tag injection under strict CSP", async () => {
    const { env, hostEl, shadow } = createWidgetHarness({ minDwellMs: 0, mode: "interactive" });
    const api = env.window.FlaronGate.render(hostEl);
    await new Promise((r) => setTimeout(r, 30));

    assert.equal(shadow.adoptedStyleSheets.length, 1, "expected shared adoptedStyleSheet");
    assert.ok(!shadow.innerHTML.includes("<style"), `expected zero <style> tags, got: ${shadow.innerHTML}`);
    assert.ok(shadow.innerHTML.includes('width="18" height="18"'), "expected explicit SVG dimensions");
    api.destroy();
});

test("init defers auto-verify until interaction and min_dwell_ms elapse", async () => {
    const { env, formEl, hostEl, calls } = createWidgetHarness({ minDwellMs: 200, mode: "managed" });
    const api = env.window.FlaronGate.render(hostEl);

    await new Promise((r) => setTimeout(r, 50));
    assert.equal(
        calls.filter((c) => c.url === "/.edge/gate-challenge").length,
        1,
        "expected immediate challenge fetch"
    );
    assert.equal(
        calls.filter((c) => c.url === "/.edge/gate-verify").length,
        0,
        "must not auto-verify before interaction"
    );

    // Wait past min_dwell_ms + margin without interaction — still must not verify.
    await new Promise((r) => setTimeout(r, 360));
    assert.equal(
        calls.filter((c) => c.url === "/.edge/gate-verify").length,
        0,
        "must not auto-verify without interaction"
    );

    // Trigger interaction; dwell already elapsed so verify runs promptly once.
    formEl.dispatchEvent({ type: "focusin" });
    await new Promise((r) => setTimeout(r, 80));

    assert.equal(
        calls.filter((c) => c.url === "/.edge/gate-verify").length,
        1,
        "expected single verify call after interaction and dwell"
    );
    const tokenInput = formEl.querySelector('input[type="hidden"][name="_flaron_gate"]');
    assert.equal(tokenInput.value, "fg1_verified_token");
    api.destroy();
});

test("form submit while unsolved waits for verify and re-submits with original submitter", async () => {
    const { env, formEl, hostEl, submitter, calls, submittedWith } = createWidgetHarness({
        minDwellMs: 0,
        mode: "managed",
        verifyDelayMs: 40,
    });
    const api = env.window.FlaronGate.render(hostEl);
    await new Promise((r) => setTimeout(r, 20));

    let prevented = false;
    const ev = {
        type: "submit",
        submitter,
        defaultPrevented: false,
        preventDefault() {
            prevented = true;
            this.defaultPrevented = true;
        },
    };
    formEl.dispatchEvent(ev);
    assert.equal(prevented, true, "submit must be prevented while unsolved");

    await new Promise((r) => setTimeout(r, 120));

    const tokenInput = formEl.querySelector('input[type="hidden"][name="_flaron_gate"]');
    assert.equal(tokenInput.value, "fg1_verified_token");
    assert.equal(calls.filter((c) => c.url === "/.edge/gate-verify").length, 1);
    assert.equal(submittedWith.length, 1, "expected form to re-submit once after verify");
    assert.equal(submittedWith[0], submitter, "expected original submitter to be preserved");
    api.destroy();
});

test("concurrent verify() calls share the single in-flight promise", async () => {
    const { env, hostEl, calls } = createWidgetHarness({
        minDwellMs: 0,
        mode: "interactive",
        verifyDelayMs: 50,
    });
    const api = env.window.FlaronGate.render(hostEl);
    await new Promise((r) => setTimeout(r, 20));

    const p1 = api.execute();
    const p2 = api.execute();
    assert.equal(p1, p2, "concurrent execute() calls must return the same promise");

    const [t1, t2] = await Promise.all([p1, p2]);
    assert.equal(t1, "fg1_verified_token");
    assert.equal(t2, "fg1_verified_token");
    assert.equal(calls.filter((c) => c.url === "/.edge/gate-verify").length, 1);
    api.destroy();
});

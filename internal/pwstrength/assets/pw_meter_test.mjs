import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import vm from "node:vm";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const meterSource = fs.readFileSync(path.join(__dirname, "pw-meter.js"), "utf8");

function makeElement(tag, attrs = {}) {
  const listeners = new Map();
  const children = [];
  const attrMap = new Map(Object.entries(attrs));
  return {
    tagName: tag.toUpperCase(),
    className: "",
    textContent: "",
    hidden: false,
    value: "",
    children,
    appendChild(child) {
      children.push(child);
      return child;
    },
    getAttribute(k) {
      return attrMap.has(k) ? attrMap.get(k) : null;
    },
    setAttribute(k, v) {
      attrMap.set(k, String(v));
    },
    addEventListener(ev, fn) {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    dispatchEvent(ev) {
      const fns = listeners.get(ev.type) || [];
      for (const fn of fns) fn(ev);
      return true;
    },
    fire(type) {
      this.dispatchEvent({ type });
    },
  };
}

function loadMeter({ fetchImpl, hasSubtle = true } = {}) {
  const elements = new Map();
  const events = [];
  const container = makeElement("div", {
    "data-pw-meter": "",
    "data-input": "password",
  });
  const origDispatch = container.dispatchEvent.bind(container);
  container.dispatchEvent = (ev) => {
    events.push(ev);
    return origDispatch(ev);
  };
  const input = makeElement("input", { id: "password", type: "password" });
  elements.set("password", input);

  const windowObj = {};
  const sandbox = {
    window: windowObj,
    document: {
      getElementById: (id) => elements.get(id) || null,
      createElement: (tag) => makeElement(tag),
      querySelectorAll: (sel) => (sel === "[data-pw-meter]" ? [container] : []),
    },
    CustomEvent: class CustomEvent {
      constructor(type, init = {}) {
        this.type = type;
        this.bubbles = !!init.bubbles;
        this.detail = init.detail;
      }
    },
    fetch: fetchImpl,
    AbortController: class AbortController {
      constructor() {
        this.signal = { aborted: false };
      }
      abort() {
        this.signal.aborted = true;
      }
    },
    crypto: hasSubtle
      ? {
          subtle: {
            digest: async (_alg, data) => {
              const h = crypto.createHash("sha1").update(Buffer.from(data)).digest();
              return h.buffer.slice(h.byteOffset, h.byteOffset + h.byteLength);
            },
          },
        }
      : undefined,
    TextEncoder,
    setTimeout,
    clearTimeout,
    console,
  };
  vm.runInNewContext(meterSource, sandbox);
  return { windowObj, container, input, events };
}

test("pure-JS SHA-1 fallback matches Node crypto across edge lengths and UTF-8", async () => {
  const samples = ["abc", "café-password", "a".repeat(55), "a".repeat(56), "b".repeat(64), "c".repeat(200)];
  // Verify exact parity including empty input by extracting sha1HexPure directly in vm.
  const emptySandbox = { Uint8Array, Uint32Array, DataView, Math, console };
  const fnMatch = meterSource.match(/function rotl[\s\S]*?\n  function sha1HexPure[\s\S]*?\n  \}\n/);
  assert.ok(fnMatch, "expected sha1HexPure function in pw-meter.js");
  vm.runInNewContext(fnMatch[0], emptySandbox);
  for (const s of ["", ...samples]) {
    const want = crypto.createHash("sha1").update(Buffer.from(s, "utf8")).digest("hex").toUpperCase();
    const got = emptySandbox.sha1HexPure(Buffer.from(s, "utf8"));
    assert.equal(got, want, `sha1HexPure full digest mismatch for len=${s.length}`);
  }
  // Also verify exact parity end-to-end through HIBP range prefix checks when crypto.subtle is absent.
  const seenPrefixes = [];
  for (const s of samples) {
    const want = crypto.createHash("sha1").update(Buffer.from(s, "utf8")).digest("hex").toUpperCase();
    const { container, input } = loadMeter({
      hasSubtle: false,
      fetchImpl: async (url) => {
        if (url === "/.edge/pw-policy") {
          return {
            ok: true,
            json: async () => ({
              policy: { min_length: 1, check_hibp: true, hibp_min_count: 1 },
              hibp_range_url: "/.edge/hibp-range/",
            }),
          };
        }
        seenPrefixes.push(url.split("/").pop());
        return { ok: true, text: async () => `${want.slice(5)}:0\n` };
      },
    });
    await new Promise((r) => setTimeout(r, 15));
    input.value = s;
    input.fire("blur");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(container.getAttribute("data-pw-breached"), "false");
    assert.equal(seenPrefixes[seenPrefixes.length - 1], want.slice(0, 5), `prefix mismatch for len=${s.length}`);
  }
});

test("zero inline styles in pw-meter.js", () => {
  assert.ok(!/\.style\b/.test(meterSource), "pw-meter.js must not touch .style");
  assert.ok(!/style=/.test(meterSource), "pw-meter.js must not emit style=");
});

test("auto-fetches /.edge/pw-policy, ignores :0 padding, detects HIBP hit, fails open on 500, drops stale responses", async () => {
  const breachedPW = "cobalt-pwned-pw-8821";
  const breachedHash = crypto.createHash("sha1").update(breachedPW).digest("hex").toUpperCase();
  const cleanPW = "timber-quartz-meadow-7744";
  const cleanHash = crypto.createHash("sha1").update(cleanPW).digest("hex").toUpperCase();

  let failHIBP = false;
  let delayFirst = null;
  const hibpCalls = [];

  const { container, input, events } = loadMeter({
    hasSubtle: true,
    fetchImpl: async (url) => {
      if (url === "/.edge/pw-policy") {
        return {
          ok: true,
          json: async () => ({
            policy: {
              min_length: 12,
              min_strength: 3,
              check_breached_offline: true,
              check_hibp: true,
              hibp_min_count: 1,
            },
            hibp_range_url: "/.edge/hibp-range/",
          }),
        };
      }
      const pfx = url.split("/").pop();
      hibpCalls.push(pfx);
      if (failHIBP) return { ok: false, status: 500, text: async () => "boom" };
      if (delayFirst && pfx === "STALE") {
        return delayFirst;
      }
      if (pfx === breachedHash.slice(0, 5)) {
        return { ok: true, text: async () => `${breachedHash.slice(5)}:12\n` };
      }
      if (pfx === cleanHash.slice(0, 5)) {
        return { ok: true, text: async () => `${cleanHash.slice(5)}:0\n` };
      }
      return { ok: true, text: async () => "00000000000000000000000000000000000:0\n" };
    },
  });

  // Wait for policy auto-fetch.
  await new Promise((r) => setTimeout(r, 20));

  // Typing does NOT fire HIBP immediately (debounced).
  input.value = breachedPW;
  input.fire("input");
  assert.equal(hibpCalls.length, 0);

  // Blur triggers HIBP immediately and marks breached + invalid.
  input.fire("blur");
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(container.getAttribute("data-pw-breached"), "true");
  assert.equal(container.getAttribute("data-pw-valid"), "false");
  const lastEv = events[events.length - 1];
  assert.equal(lastEv.type, "flaron:pw-change");
  assert.equal(lastEv.detail.breached, true);
  assert.equal(lastEv.detail.hibpCount, 12);

  // Clean password with :0 padding is accepted as not breached.
  input.value = cleanPW;
  input.fire("blur");
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(container.getAttribute("data-pw-breached"), "false");
  assert.equal(container.getAttribute("data-pw-valid"), "true");

  // Upstream 500 fails open cleanly.
  failHIBP = true;
  input.value = "quartz-river-lantern-9933";
  input.fire("blur");
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(container.getAttribute("data-pw-breached"), "false");
  assert.equal(container.getAttribute("data-pw-valid"), "true");

  // Stale response after a newer blur is dropped.
  failHIBP = false;
  let resolveStale;
  const stalePW = "old-stale-password-1111";
  const staleHash = crypto.createHash("sha1").update(stalePW).digest("hex").toUpperCase();
  const { container: c2, input: i2 } = loadMeter({
    hasSubtle: true,
    fetchImpl: async (url) => {
      if (url === "/.edge/pw-policy") {
        return {
          ok: true,
          json: async () => ({
            policy: { min_length: 12, check_hibp: true, hibp_min_count: 1 },
            hibp_range_url: "/.edge/hibp-range/",
          }),
        };
      }
      const pfx = url.split("/").pop();
      if (pfx === staleHash.slice(0, 5)) {
        return new Promise((res) => {
          resolveStale = () => res({ ok: true, text: async () => `${staleHash.slice(5)}:99\n` });
        });
      }
      return { ok: true, text: async () => "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\n" };
    },
  });
  await new Promise((r) => setTimeout(r, 20));
  i2.value = stalePW;
  i2.fire("blur");
  i2.value = "brand-new-clean-pass-4422";
  i2.fire("blur");
  await new Promise((r) => setTimeout(r, 20));
  if (resolveStale) resolveStale();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(c2.getAttribute("data-pw-breached"), "false");
});

test("cross-origin, scheme-relative, and backslash data-policy-url / data-hibp-url fall back to same-origin", async () => {
  for (const badURL of ["https://evil.example.net/x", "//evil.example.net/x", "/\\evil.example.net/x"]) {
    const called = [];
    const elements = new Map();
    const container = makeElement("div", {
      "data-pw-meter": "",
      "data-input": "password",
      "data-policy-url": badURL,
      "data-hibp-url": badURL,
      "data-hibp": "true",
    });
    const input = makeElement("input", { id: "password", type: "password" });
    elements.set("password", input);
    const sandbox = {
      window: {},
      document: {
        getElementById: (id) => elements.get(id) || null,
        createElement: (tag) => makeElement(tag),
        querySelectorAll: (sel) => (sel === "[data-pw-meter]" ? [container] : []),
      },
      CustomEvent: class CustomEvent {
        constructor(type, init = {}) { this.type = type; this.bubbles = !!init.bubbles; this.detail = init.detail; }
      },
      fetch: async (url) => {
        called.push(url);
        if (url === "/.edge/pw-policy") {
          return { ok: true, json: async () => ({ policy: { min_length: 8, check_hibp: true } }) };
        }
        return { ok: true, text: async () => "00000000000000000000000000000000000:0\n" };
      },
      AbortController: class AbortController { constructor() { this.signal = {}; } abort() {} },
      crypto: undefined,
      TextEncoder,
      setTimeout,
      clearTimeout,
      console,
    };
    vm.runInNewContext(meterSource, sandbox);
    await new Promise((r) => setTimeout(r, 15));
    input.value = "timber-quartz-99";
    input.fire("blur");
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(called[0], "/.edge/pw-policy", `bad policy URL ${badURL} must fall back`);
    assert.ok(called[1] && called[1].startsWith("/.edge/hibp-range/"), `bad hibp URL ${badURL} must fall back, got ${called[1]}`);
  }
});

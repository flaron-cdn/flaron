// Flaron Shield embeddable Form-Gate widget (/.edge/gate.js).
// Zero external dependencies; Shadow-DOM isolated; supports invisible, managed,
// and interactive modes with privacy-preserving behavioural signals, rotated
// honeypot decoy field, adoptedStyleSheets CSP compatibility, and a pure-JS
// FIPS 180-4 SHA-256 PoW solver with MessageChannel time-slicing.
(function () {
    "use strict";

    if (typeof window === "undefined") {
        return;
    }

    const CHALLENGE_URL = "/.edge/gate-challenge";
    const VERIFY_URL = "/.edge/gate-verify";
    const DEFAULT_INPUT_NAME = "_flaron_gate";
    const DEFAULT_MIN_DWELL_MS = 1200;
    const DWELL_SAFETY_MARGIN_MS = 150;
    const MAX_SUBMIT_DWELL_WAIT_MS = 2000;
    const POW_BATCH_SIZE = 2048;
    const POW_SLICE_MS = 12;
    const INTERACTION_EVENTS = [
        "pointerdown",
        "pointermove",
        "touchstart",
        "keydown",
        "focusin",
        "input",
        "scroll",
    ];
    const SCRIPT_NONCE =
        (typeof document !== "undefined" && document.currentScript && document.currentScript.nonce) || "";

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

    const SHA256_STATE = new Int32Array(8);

    // Pure-JS FIPS 180-4 SHA-256 reusing scratch W-schedule and output Uint8Array(32).
    // Works over HTTP (.onion) without SubtleCrypto or blob: Workers.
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

    function hexToBytes(hex) {
        const out = new Uint8Array(hex.length / 2);
        for (let i = 0; i < out.length; i++) {
            out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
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
        const prefix = hexToBytes(challengeHex);
        const buf = new Uint8Array(prefix.length + 8);
        buf.set(prefix, 0);
        const view = new DataView(buf.buffer);
        const start = performance.now();
        let sliceStart = start;
        let counter = 0;

        for (;;) {
            for (let batch = 0; batch < POW_BATCH_SIZE; batch++) {
                view.setUint32(prefix.length, Math.floor(counter / 0x100000000), false);
                view.setUint32(prefix.length + 4, counter >>> 0, false);
                const digest = sha256(buf);
                counter++;
                if (leadingZeroBits(digest) >= difficulty) {
                    return {
                        token: bytesToHex(buf),
                        solveMs: performance.now() - start,
                        iterations: counter,
                    };
                }
            }
            if (performance.now() - sliceStart >= POW_SLICE_MS) {
                await yieldToEventLoop();
                sliceStart = performance.now();
            }
        }
    }

    function collectEnvSignals(solveMs, iterations) {
        const nav = typeof navigator !== "undefined" ? navigator : {};
        const scr = typeof screen !== "undefined" ? screen : {};
        return {
            webdriver: Boolean(nav.webdriver),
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

    // Privacy-preserving ephemeral behavioural collector: records ONLY counts and
    // quantized timing variance buckets — never raw keystrokes, coordinates, or PII.
    function createBehaviouralCollector(formEl) {
        const startTs = Date.now();
        let pointerEvents = 0;
        let lastPointerTs = 0;
        let pointerDeltas = [];
        let touchEvents = 0;
        let scrollEvents = 0;
        let focusEvents = 0;
        let keyEvents = 0;
        let lastKeyTs = 0;
        let keyDeltas = [];
        let autofillDetected = false;
        let inputBurstCount = 0;
        let lastInputTs = 0;

        const target = formEl || document;

        function recordDelta(arr, delta) {
            if (delta > 0 && delta < 5000 && arr.length < 32) {
                arr.push(delta);
            }
        }

        function varianceBucket(arr) {
            if (arr.length < 3) {
                return arr.length > 0 ? 1 : 0;
            }
            let sum = 0;
            for (let i = 0; i < arr.length; i++) sum += arr[i];
            const mean = sum / arr.length;
            let sq = 0;
            for (let i = 0; i < arr.length; i++) {
                const d = arr[i] - mean;
                sq += d * d;
            }
            const std = Math.sqrt(sq / arr.length);
            if (std < 2) return 0;
            if (std < 15) return 1;
            if (std < 60) return 2;
            return 3;
        }

        const onPointer = () => {
            pointerEvents++;
            const now = performance.now();
            if (lastPointerTs > 0) recordDelta(pointerDeltas, now - lastPointerTs);
            lastPointerTs = now;
        };
        const onTouch = () => {
            touchEvents++;
        };
        const onScroll = () => {
            scrollEvents++;
        };
        const onFocus = () => {
            focusEvents++;
        };
        const onKeyDown = () => {
            keyEvents++;
            const now = performance.now();
            if (lastKeyTs > 0) recordDelta(keyDeltas, now - lastKeyTs);
            lastKeyTs = now;
        };
        const onInput = (ev) => {
            const now = performance.now();
            if (ev && ev.inputType === "insertReplacementText") {
                autofillDetected = true;
            }
            if (now - lastInputTs < 50) {
                inputBurstCount++;
                if (inputBurstCount >= 2) {
                    autofillDetected = true;
                }
            }
            lastInputTs = now;
        };

        document.addEventListener("pointermove", onPointer, { passive: true });
        document.addEventListener("touchstart", onTouch, { passive: true });
        window.addEventListener("scroll", onScroll, { passive: true });
        target.addEventListener("focusin", onFocus, { passive: true });
        target.addEventListener("keydown", onKeyDown, { passive: true });
        target.addEventListener("input", onInput, { passive: true });

        return {
            snapshot(honeypotField, honeypotInput, honeypotToken) {
                return {
                    pointerEvents: pointerEvents,
                    pointerVarianceBucket: varianceBucket(pointerDeltas),
                    touchEvents: touchEvents,
                    scrollEvents: scrollEvents,
                    focusEvents: focusEvents,
                    keyCadenceBucket: varianceBucket(keyDeltas),
                    keyboardOnly: keyEvents > 0 && pointerEvents === 0 && touchEvents === 0,
                    autofillDetected: autofillDetected,
                    dwellMs: Math.max(0, Date.now() - startTs),
                    honeypotField: honeypotField || "",
                    honeypotValue: honeypotInput ? String(honeypotInput.value || "") : "",
                    honeypotToken: honeypotToken || "",
                };
            },
            destroy() {
                document.removeEventListener("pointermove", onPointer);
                document.removeEventListener("touchstart", onTouch);
                window.removeEventListener("scroll", onScroll);
                target.removeEventListener("focusin", onFocus);
                target.removeEventListener("keydown", onKeyDown);
                target.removeEventListener("input", onInput);
            },
        };
    }

    function ensureHiddenInput(hostEl, formEl, name) {
        const container = formEl || hostEl;
        let input = container.querySelector('input[type="hidden"][name="' + name + '"]');
        if (!input) {
            input = document.createElement("input");
            input.type = "hidden";
            input.name = name;
            container.appendChild(input);
        }
        return input;
    }

    function mountHoneypot(hostEl, formEl, fieldName) {
        if (!fieldName) return null;
        const container = formEl || hostEl;
        let hp = container.querySelector('input[data-flaron-hp="1"]');
        if (hp && hp.name === fieldName) {
            return hp;
        }
        if (hp && hp.parentNode) {
            hp.parentNode.removeChild(hp);
        }
        hp = document.createElement("input");
        hp.type = "text";
        hp.name = fieldName;
        hp.setAttribute("data-flaron-hp", "1");
        hp.setAttribute("aria-hidden", "true");
        hp.tabIndex = -1;
        hp.autocomplete = "off";
        hp.style.position = "absolute";
        hp.style.left = "-9999px";
        hp.style.width = "1px";
        hp.style.height = "1px";
        hp.style.opacity = "0";
        hp.style.pointerEvents = "none";
        container.appendChild(hp);
        return hp;
    }

    const WIDGET_CSS = [
        ":host { display: inline-flex; align-items: center; justify-content: center; width: 36px; height: 36px; vertical-align: middle; line-height: 0; }",
        ".fg-wrap { position: relative; display: inline-flex; align-items: center; justify-content: center; width: 36px; height: 36px; padding: 0; margin: 0; border: 0; background: transparent; color: #94a3b8; vertical-align: middle; box-sizing: border-box; }",
        "@media (prefers-color-scheme: dark) { .fg-wrap { color: #64748b; } }",
        ".fg-ring { position: absolute; inset: 1px; border-radius: 50%; border: 2px solid rgba(148,163,184,0.28); border-top-color: #64748b; box-sizing: border-box; animation: fgspin 0.9s linear infinite; }",
        "@media (prefers-color-scheme: dark) { .fg-ring { border-color: rgba(148,163,184,0.22); border-top-color: #94a3b8; } }",
        ".fg-shield { display: block; width: 18px; height: 18px; transform-origin: center; }",
        ".fg-verifying { animation: fgthrob 1.4s ease-in-out infinite; }",
        ".fg-verified { width: 20px; height: 20px; color: #10b981; animation: fgpop 0.42s cubic-bezier(0.22, 1.4, 0.36, 1) both; }",
        ".fg-btn { cursor: pointer; border-radius: 50%; border: 1px solid #94a3b8; transition: background-color 0.15s ease, border-color 0.15s ease; }",
        ".fg-btn:hover { background: rgba(148,163,184,0.14); border-color: #64748b; }",
        ".fg-btn:focus-visible { outline: 2px solid #2563eb; outline-offset: 2px; }",
        ".fg-interactive .fg-shield { color: #64748b; }",
        "@media (prefers-color-scheme: dark) { .fg-btn { border-color: #64748b; } .fg-btn:hover { background: rgba(148,163,184,0.16); border-color: #94a3b8; } .fg-interactive .fg-shield { color: #94a3b8; } }",
        ".fg-error { border-color: rgba(239,68,68,0.65); color: #ef4444; }",
        ".fg-error:hover { background: rgba(239,68,68,0.1); border-color: #ef4444; }",
        ".fg-sr { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); white-space: nowrap; border: 0; }",
        "@keyframes fgspin { to { transform: rotate(360deg); } }",
        "@keyframes fgthrob { 0%, 100% { transform: scale(0.92); opacity: 0.65; } 50% { transform: scale(1.06); opacity: 1; } }",
        "@keyframes fgpop { 0% { transform: scale(0.85); opacity: 0.7; } 45% { transform: scale(1.28); opacity: 1; } 75% { transform: scale(0.95); } 100% { transform: scale(1); opacity: 1; } }",
        "@media (prefers-reduced-motion: reduce) { .fg-ring { animation-duration: 2.5s; } .fg-verifying, .fg-verified { animation: none; } }",
    ].join("\n");

    let cachedStyleSheet;
    function getSharedStyleSheet() {
        if (cachedStyleSheet !== undefined) {
            return cachedStyleSheet;
        }
        cachedStyleSheet = null;
        if (typeof CSSStyleSheet === "function") {
            try {
                const sheet = new CSSStyleSheet();
                if (typeof sheet.replaceSync === "function") {
                    sheet.replaceSync(WIDGET_CSS);
                    cachedStyleSheet = sheet;
                }
            } catch (_) {
                cachedStyleSheet = null;
            }
        }
        return cachedStyleSheet;
    }

    function escapeAttr(val) {
        return String(val).replace(/&/g, "&amp;").replace(/"/g, "&quot;");
    }

    const SHIELD_PATH = "M12 2.5L4.5 5.6v5.5c0 4.9 3.2 9.2 7.5 10.4 4.3-1.2 7.5-5.5 7.5-10.4V5.6L12 2.5z";
    const SHIELD_SVG_GREY =
        '<svg class="fg-shield fg-verifying" width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">' +
        '<path fill="currentColor" d="' + SHIELD_PATH + '"/></svg>';
    const SHIELD_SVG_CHECK =
        '<svg class="fg-shield fg-verified" width="20" height="20" viewBox="0 0 24 24" aria-hidden="true">' +
        '<path fill="currentColor" d="' + SHIELD_PATH + '"/>' +
        '<path fill="none" stroke="#ffffff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" d="M8.5 12.4l2.4 2.4 4.8-5"/></svg>';
    const SHIELD_SVG_ERROR =
        '<svg class="fg-shield" width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">' +
        '<path fill="currentColor" d="' + SHIELD_PATH + '"/>' +
        '<path fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round" d="M12 7.8v5.2M12 16.4v.1"/></svg>';

    const instances = new WeakMap();

    function renderWidget(hostEl, options) {
        if (!hostEl) return null;
        if (instances.has(hostEl)) {
            return instances.get(hostEl);
        }

        const opts = options || {};
        const sitekey = opts.sitekey || hostEl.getAttribute("data-sitekey") || "";
        const initialMode = (opts.mode || hostEl.getAttribute("data-mode") || "managed").toLowerCase();
        const inputName = opts.inputName || hostEl.getAttribute("data-input-name") || DEFAULT_INPUT_NAME;
        const callbackName = opts.callback || hostEl.getAttribute("data-callback") || "";
        const formEl = hostEl.closest ? hostEl.closest("form") : null;
        const interactTarget = formEl || document;

        const shadow = hostEl.shadowRoot || hostEl.attachShadow({ mode: "open" });
        let usesAdoptedSheet = false;
        const sharedSheet = getSharedStyleSheet();
        if (sharedSheet && "adoptedStyleSheets" in shadow) {
            try {
                shadow.adoptedStyleSheets = [sharedSheet];
                usesAdoptedSheet = true;
            } catch (_) {
                usesAdoptedSheet = false;
            }
        }

        const collector = createBehaviouralCollector(formEl);
        const tokenInput = ensureHiddenInput(hostEl, formEl, inputName);

        let state = {
            mode: initialMode,
            status: "idle",
            token: "",
            challenge: null,
            challengeFetchedAt: 0,
            minDwellMs: DEFAULT_MIN_DWELL_MS,
            hasInteracted: false,
            deferTimer: null,
            verifyPromise: null,
            bypassSubmitHold: false,
            stepUpToken: "",
            honeypotInput: null,
            verifying: false,
            destroyed: false,
        };
        let interactionAttached = false;

        function clearDeferTimer() {
            if (state.deferTimer !== null) {
                clearTimeout(state.deferTimer);
                state.deferTimer = null;
            }
        }

        function detachInteractionListeners() {
            if (!interactionAttached) return;
            interactionAttached = false;
            for (let i = 0; i < INTERACTION_EVENTS.length; i++) {
                interactTarget.removeEventListener(INTERACTION_EVENTS[i], onFirstInteraction);
            }
        }

        function attachInteractionListeners() {
            if (interactionAttached || state.destroyed) return;
            interactionAttached = true;
            for (let i = 0; i < INTERACTION_EVENTS.length; i++) {
                interactTarget.addEventListener(INTERACTION_EVENTS[i], onFirstInteraction, { passive: true });
            }
        }

        function scheduleDeferredVerify() {
            if (
                state.destroyed ||
                state.mode === "interactive" ||
                state.verifying ||
                state.token ||
                !state.challenge
            ) {
                return;
            }
            clearDeferTimer();
            const targetWait = state.minDwellMs > 0 ? state.minDwellMs + DWELL_SAFETY_MARGIN_MS : 0;
            const elapsed = state.challengeFetchedAt > 0 ? Date.now() - state.challengeFetchedAt : 0;
            const remaining = Math.max(0, targetWait - elapsed);
            if (remaining === 0) {
                void verify();
                return;
            }
            state.deferTimer = setTimeout(() => {
                state.deferTimer = null;
                if (!state.destroyed && !state.token) {
                    void verify();
                }
            }, remaining);
        }

        function onFirstInteraction() {
            if (state.hasInteracted || state.destroyed) return;
            state.hasInteracted = true;
            detachInteractionListeners();
            scheduleDeferredVerify();
        }

        function emitVerified(token) {
            state.token = token;
            tokenInput.value = token;
            hostEl.setAttribute("data-gate-token", token);
            hostEl.dispatchEvent(new CustomEvent("flaron-gate:verified", { detail: { token }, bubbles: true }));
            if (typeof opts.callback === "function") {
                opts.callback(token);
            } else if (callbackName && typeof window[callbackName] === "function") {
                window[callbackName](token);
            }
        }

        function draw() {
            if (state.mode === "invisible" && state.status !== "interactive" && state.status !== "error") {
                shadow.innerHTML = "";
                return;
            }
            let bodyHTML =
                '<div class="fg-wrap" aria-label="Verifying" title="Verifying\u2026">' +
                '<span class="fg-ring" aria-hidden="true"></span>' +
                SHIELD_SVG_GREY +
                '<span class="fg-sr" role="status" aria-live="polite">Verifying</span></div>';
            if (state.status === "verified") {
                bodyHTML =
                    '<div class="fg-wrap" aria-label="Verified" title="Verified">' +
                    SHIELD_SVG_CHECK +
                    '<span class="fg-sr" role="status" aria-live="polite">Verified</span></div>';
            } else if (state.status === "interactive") {
                bodyHTML =
                    '<button type="button" class="fg-wrap fg-btn fg-interactive" role="checkbox" aria-checked="false" aria-label="Verify you are human" title="Click to verify">' +
                    SHIELD_SVG_GREY +
                    '<span class="fg-sr" role="status" aria-live="polite">Click to verify</span></button>';
            } else if (state.status === "error") {
                bodyHTML =
                    '<button type="button" class="fg-wrap fg-btn fg-error" aria-label="Verification failed, click to retry" title="Verification failed \u2014 click to retry">' +
                    SHIELD_SVG_ERROR +
                    '<span class="fg-sr" role="status" aria-live="polite">Verification failed, click to retry</span></button>';
            }

            if (usesAdoptedSheet) {
                shadow.innerHTML = bodyHTML;
            } else {
                const nonceAttr = SCRIPT_NONCE ? ' nonce="' + escapeAttr(SCRIPT_NONCE) + '"' : "";
                shadow.innerHTML = "<style" + nonceAttr + ">" + WIDGET_CSS + "</style>" + bodyHTML;
            }

            const btn = shadow.querySelector("button.fg-btn");
            if (btn) {
                btn.addEventListener("click", () => {
                    void verify();
                });
            }
        }

        async function fetchChallenge() {
            const res = await fetch(CHALLENGE_URL, {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ sitekey: sitekey, mode: state.mode }),
            });
            if (!res.ok) {
                throw new Error("gate_challenge_failed");
            }
            const data = await res.json();
            state.challenge = data;
            state.challengeFetchedAt = Date.now();
            if (typeof data.min_dwell_ms === "number" && isFinite(data.min_dwell_ms) && data.min_dwell_ms >= 0) {
                state.minDwellMs = data.min_dwell_ms;
            }
            if (data.mode && !hostEl.getAttribute("data-mode") && !opts.mode) {
                state.mode = String(data.mode).toLowerCase();
            }
            if (data.honeypot_field) {
                state.honeypotInput = mountHoneypot(hostEl, formEl, data.honeypot_field);
            }
            return data;
        }

        function verify(verifyOpts) {
            if (state.verifyPromise) {
                return state.verifyPromise;
            }
            clearDeferTimer();
            const fromSubmit = Boolean(verifyOpts && verifyOpts.fromSubmit);
            state.verifying = true;
            state.status = "verifying";
            draw();

            const run = (async () => {
                try {
                    let ch = state.challenge;
                    if (!ch || !ch.challenge) {
                        ch = await fetchChallenge();
                    }
                    if (fromSubmit && state.minDwellMs > 0 && state.challengeFetchedAt > 0) {
                        const remaining =
                            state.minDwellMs + DWELL_SAFETY_MARGIN_MS - (Date.now() - state.challengeFetchedAt);
                        if (remaining > 0 && remaining <= MAX_SUBMIT_DWELL_WAIT_MS) {
                            await new Promise((r) => setTimeout(r, remaining));
                        }
                    }
                    for (let attempt = 0; attempt < 2; attempt++) {
                        const solved = await solvePoW(ch.challenge, Number(ch.difficulty || 16));
                        const signals = collectEnvSignals(solved.solveMs, solved.iterations);
                        const behavioural = collector.snapshot(
                            ch.honeypot_field,
                            state.honeypotInput,
                            ch.honeypot_token
                        );

                        const verRes = await fetch(VERIFY_URL, {
                            method: "POST",
                            credentials: "same-origin",
                            headers: { "Content-Type": "application/json" },
                            body: JSON.stringify({
                                sitekey: sitekey,
                                token: solved.token,
                                challenge_token: ch.challenge_token,
                                step_up_token: state.stepUpToken || "",
                                signals: signals,
                                behavioural: behavioural,
                            }),
                        });
                        const body = await verRes.json().catch(() => ({}));
                        if (verRes.status === 409 && body.retry_challenge) {
                            ch = Object.assign({}, ch, body.retry_challenge);
                            state.challenge = ch;
                            continue;
                        }
                        if (verRes.ok && body.interactive_required) {
                            if (body.retry_challenge) {
                                state.challenge = Object.assign({}, ch, body.retry_challenge);
                            }
                            if (body.step_up_token) {
                                state.stepUpToken = String(body.step_up_token);
                            }
                            state.status = "interactive";
                            draw();
                            return "";
                        }
                        if (verRes.ok && body.verified && body.token) {
                            state.status = "verified";
                            state.stepUpToken = "";
                            emitVerified(body.token);
                            draw();
                            return body.token;
                        }
                        throw new Error(body.error || "gate_verify_failed");
                    }
                } catch (_) {
                    state.status = "error";
                    draw();
                    return "";
                } finally {
                    state.verifying = false;
                    state.verifyPromise = null;
                }
                return state.token;
            })();

            state.verifyPromise = run;
            return run;
        }

        async function onFormSubmit(ev) {
            if (state.destroyed || state.bypassSubmitHold) {
                return;
            }
            if (state.token && tokenInput.value === state.token) {
                return;
            }
            ev.preventDefault();
            clearDeferTimer();
            const submitter = ev.submitter || null;
            const wasDisabled = submitter ? Boolean(submitter.disabled) : false;
            if (submitter && !wasDisabled) {
                submitter.disabled = true;
            }
            try {
                await verify({ fromSubmit: true });
            } finally {
                if (submitter && !wasDisabled) {
                    submitter.disabled = false;
                }
            }
            if (state.destroyed) {
                return;
            }
            if (state.token && tokenInput.value === state.token) {
                state.bypassSubmitHold = true;
                try {
                    if (typeof formEl.requestSubmit === "function") {
                        formEl.requestSubmit(submitter || undefined);
                    } else if (typeof formEl.submit === "function") {
                        formEl.submit();
                    }
                } finally {
                    state.bypassSubmitHold = false;
                }
            }
        }

        if (formEl) {
            formEl.addEventListener("submit", onFormSubmit);
        }

        const api = {
            getResponse() {
                return state.token;
            },
            reset() {
                clearDeferTimer();
                detachInteractionListeners();
                state.token = "";
                state.challenge = null;
                state.challengeFetchedAt = 0;
                state.minDwellMs = DEFAULT_MIN_DWELL_MS;
                state.hasInteracted = false;
                state.stepUpToken = "";
                state.status = "idle";
                tokenInput.value = "";
                hostEl.removeAttribute("data-gate-token");
                attachInteractionListeners();
                draw();
                void init();
            },
            execute: verify,
            destroy() {
                state.destroyed = true;
                clearDeferTimer();
                detachInteractionListeners();
                if (formEl && formEl.removeEventListener) {
                    formEl.removeEventListener("submit", onFormSubmit);
                }
                collector.destroy();
                instances.delete(hostEl);
            },
        };
        instances.set(hostEl, api);

        async function init() {
            try {
                await fetchChallenge();
                if (state.destroyed) {
                    return;
                }
                if (state.mode === "interactive") {
                    detachInteractionListeners();
                    clearDeferTimer();
                    state.status = "interactive";
                    draw();
                } else if (state.hasInteracted) {
                    scheduleDeferredVerify();
                } else {
                    attachInteractionListeners();
                }
            } catch (_) {
                if (!state.destroyed) {
                    state.status = "error";
                    draw();
                }
            }
        }

        attachInteractionListeners();
        draw();
        void init();
        return api;
    }

    function autoMount() {
        const nodes = document.querySelectorAll(".flaron-gate, [data-flaron-gate]");
        for (let i = 0; i < nodes.length; i++) {
            renderWidget(nodes[i]);
        }
    }

    window.FlaronGate = {
        render: renderWidget,
        getResponse(el) {
            const inst = instances.get(el);
            return inst ? inst.getResponse() : "";
        },
        reset(el) {
            const inst = instances.get(el);
            if (inst) inst.reset();
        },
    };

    if (typeof module === "object" && module && module.exports) {
        module.exports = { sha256, solvePoW, leadingZeroBits };
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", autoMount, { once: true });
    } else {
        autoMount();
    }
})();

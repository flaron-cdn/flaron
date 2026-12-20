// Flaron Shield embeddable Form-Gate widget (/.edge/gate.js).
// Zero external dependencies; Shadow-DOM isolated; supports invisible, managed,
// and interactive modes with privacy-preserving behavioural signals, rotated
// honeypot decoy field, and SHA-256 PoW verification.
(function () {
    "use strict";

    if (typeof window === "undefined") {
        return;
    }

    const CHALLENGE_URL = "/.edge/gate-challenge";
    const VERIFY_URL = "/.edge/gate-verify";
    const DEFAULT_INPUT_NAME = "_flaron_gate";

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
        let counter = 0;

        for (;;) {
            for (let batch = 0; batch < 128; batch++) {
                view.setUint32(prefix.length, Math.floor(counter / 0x100000000), false);
                view.setUint32(prefix.length + 4, counter >>> 0, false);
                const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
                counter++;
                if (leadingZeroBits(digest) >= difficulty) {
                    return {
                        token: bytesToHex(buf),
                        solveMs: performance.now() - start,
                        iterations: counter,
                    };
                }
            }
            await new Promise((resolve) => setTimeout(resolve, 0));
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
        ":host { display: inline-block; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; }",
        ".fg-box { display: flex; align-items: center; gap: 10px; padding: 10px 14px; border-radius: 10px; border: 1px solid #cbd5e1; background: #f8fafc; color: #0f172a; font-size: 13px; min-width: 220px; }",
        "@media (prefers-color-scheme: dark) { .fg-box { border-color: #334155; background: #1e293b; color: #f1f5f9; } }",
        ".fg-btn { width: 20px; height: 20px; border-radius: 5px; border: 2px solid #64748b; background: transparent; cursor: pointer; display: inline-flex; align-items: center; justify-content: center; padding: 0; color: #10b981; }",
        ".fg-btn:focus-visible { outline: 2px solid #2563eb; outline-offset: 2px; }",
        ".fg-btn[aria-checked='true'] { border-color: #10b981; background: rgba(16,185,129,0.12); }",
        ".fg-spin { width: 16px; height: 16px; border-radius: 50%; border: 2px solid #cbd5e1; border-top-color: #2563eb; animation: fgspin 0.8s linear infinite; }",
        "@keyframes fgspin { to { transform: rotate(360deg); } }",
        "@media (prefers-reduced-motion: reduce) { .fg-spin { animation-duration: 2.5s; } }",
        ".fg-label { flex: 1; }",
        ".fg-brand { font-size: 10px; opacity: 0.65; }",
    ].join("\n");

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

        const shadow = hostEl.shadowRoot || hostEl.attachShadow({ mode: "open" });
        const collector = createBehaviouralCollector(formEl);
        const tokenInput = ensureHiddenInput(hostEl, formEl, inputName);

        let state = {
            mode: initialMode,
            status: "idle",
            token: "",
            challenge: null,
            stepUpToken: "",
            honeypotInput: null,
            verifying: false,
        };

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
            if (state.mode === "invisible" && state.status !== "interactive") {
                shadow.innerHTML = "";
                return;
            }
            let iconHTML = '<span class="fg-spin" aria-hidden="true"></span>';
            let label = "Verifying browser\u2026";
            if (state.status === "verified") {
                iconHTML = '<span class="fg-btn" role="checkbox" aria-checked="true" aria-label="Verified">\u2713</span>';
                label = "Verified";
            } else if (state.status === "interactive") {
                iconHTML = '<button type="button" class="fg-btn" role="checkbox" aria-checked="false" aria-label="Verify you are human"></button>';
                label = "Verify you are human";
            } else if (state.status === "error") {
                iconHTML = '<button type="button" class="fg-btn" aria-label="Retry verification">!</button>';
                label = "Verification failed \u2014 click to retry";
            }

            shadow.innerHTML =
                "<style>" +
                WIDGET_CSS +
                '</style><div class="fg-box">' +
                iconHTML +
                '<span class="fg-label" role="status" aria-live="polite">' +
                label +
                '</span><span class="fg-brand">Shield</span></div>';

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
            if (data.mode && !hostEl.getAttribute("data-mode") && !opts.mode) {
                state.mode = String(data.mode).toLowerCase();
            }
            if (data.honeypot_field) {
                state.honeypotInput = mountHoneypot(hostEl, formEl, data.honeypot_field);
            }
            return data;
        }

        async function verify() {
            if (state.verifying) return state.token;
            state.verifying = true;
            state.status = "verifying";
            draw();
            try {
                let ch = state.challenge;
                if (!ch || !ch.challenge) {
                    ch = await fetchChallenge();
                }
                for (let attempt = 0; attempt < 2; attempt++) {
                    const solved = await solvePoW(ch.challenge, Number(ch.difficulty || 16));
                    const signals = collectEnvSignals(solved.solveMs, solved.iterations);
                    const behavioural = collector.snapshot(ch.honeypot_field, state.honeypotInput, ch.honeypot_token);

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
                        state.verifying = false;
                        draw();
                        return "";
                    }
                    if (verRes.ok && body.verified && body.token) {
                        state.status = "verified";
                        state.stepUpToken = "";
                        state.verifying = false;
                        emitVerified(body.token);
                        draw();
                        return body.token;
                    }
                    throw new Error(body.error || "gate_verify_failed");
                }
            } catch (_) {
                state.status = "error";
                state.verifying = false;
                draw();
                return "";
            }
            state.verifying = false;
            return state.token;
        }

        const api = {
            getResponse() {
                return state.token;
            },
            reset() {
                state.token = "";
                state.challenge = null;
                state.stepUpToken = "";
                tokenInput.value = "";
                hostEl.removeAttribute("data-gate-token");
                void init();
            },
            execute: verify,
            destroy() {
                collector.destroy();
                instances.delete(hostEl);
            },
        };
        instances.set(hostEl, api);

        async function init() {
            try {
                await fetchChallenge();
                if (state.mode === "interactive") {
                    state.status = "interactive";
                    draw();
                } else {
                    void verify();
                }
            } catch (_) {
                state.status = "error";
                draw();
            }
        }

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

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", autoMount, { once: true });
    } else {
        autoMount();
    }
})();

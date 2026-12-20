// Flaron Shield passive background PoW solver (/.edge/passive.js).
// Zero external dependencies; solves PoW silently in a Web Worker / idle callback
// and acquires the Shield clearance cookie without showing an interstitial.
(function () {
    "use strict";

    if (typeof window === "undefined" || window.__flaronPassiveStarted) {
        return;
    }
    window.__flaronPassiveStarted = true;

    const CHALLENGE_URL = "/.edge/challenge";
    const VERIFY_URL = "/.edge/verify-challenge";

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

    function collectSignals(solveMs, iterations) {
        const nav = typeof navigator !== "undefined" ? navigator : {};
        const scr = typeof screen !== "undefined" ? screen : {};
        let renderer = "";
        try {
            const canvas = document.createElement("canvas");
            const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
            if (gl) {
                const dbg = gl.getExtension("WEBGL_debug_renderer_info");
                renderer = dbg ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || "") : "";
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

    async function solveMainThread(challengeHex, difficulty) {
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

    function solveInWorker(challengeHex, difficulty) {
        if (typeof Worker !== "function" || typeof Blob !== "function" || typeof URL === "undefined" || !URL.createObjectURL) {
            return solveMainThread(challengeHex, difficulty);
        }
        const workerSrc = [
            "self.onmessage = async function(ev) {",
            "  const { challengeHex, difficulty } = ev.data;",
            "  const prefix = new Uint8Array(challengeHex.length / 2);",
            "  for (let i = 0; i < prefix.length; i++) prefix[i] = parseInt(challengeHex.slice(i*2, i*2+2), 16);",
            "  const buf = new Uint8Array(prefix.length + 8);",
            "  buf.set(prefix, 0);",
            "  const view = new DataView(buf.buffer);",
            "  const start = performance.now();",
            "  let counter = 0;",
            "  for (;;) {",
            "    view.setUint32(prefix.length, Math.floor(counter / 0x100000000), false);",
            "    view.setUint32(prefix.length + 4, counter >>> 0, false);",
            "    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', buf));",
            "    counter++;",
            "    let zeros = 0;",
            "    for (let i = 0; i < digest.length; i++) {",
            "      if (digest[i] === 0) { zeros += 8; continue; }",
            "      zeros += Math.clz32(digest[i]) - 24; break;",
            "    }",
            "    if (zeros >= difficulty) {",
            "      let hex = '';",
            "      for (let i = 0; i < buf.length; i++) hex += buf[i].toString(16).padStart(2, '0');",
            "      self.postMessage({ token: hex, solveMs: performance.now() - start, iterations: counter });",
            "      return;",
            "    }",
            "  }",
            "};",
        ].join("\n");

        return new Promise((resolve, reject) => {
            let blobURL = "";
            try {
                blobURL = URL.createObjectURL(new Blob([workerSrc], { type: "application/javascript" }));
                const w = new Worker(blobURL);
                w.onmessage = (ev) => {
                    w.terminate();
                    URL.revokeObjectURL(blobURL);
                    resolve(ev.data);
                };
                w.onerror = () => {
                    w.terminate();
                    URL.revokeObjectURL(blobURL);
                    solveMainThread(challengeHex, difficulty).then(resolve, reject);
                };
                w.postMessage({ challengeHex, difficulty });
            } catch (_) {
                if (blobURL) {
                    URL.revokeObjectURL(blobURL);
                }
                solveMainThread(challengeHex, difficulty).then(resolve, reject);
            }
        });
    }

    async function runPassive() {
        if (typeof fetch !== "function" || typeof crypto === "undefined" || !crypto.subtle) {
            return;
        }
        try {
            const chRes = await fetch(CHALLENGE_URL, {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: "{}",
            });
            if (!chRes.ok) {
                return;
            }
            let challenge = await chRes.json();
            for (let attempt = 0; attempt < 2; attempt++) {
                if (!challenge || !challenge.challenge || !challenge.challenge_token) {
                    return;
                }
                const solved = await solveInWorker(challenge.challenge, Number(challenge.difficulty || 16));
                const signals = collectSignals(solved.solveMs, solved.iterations);
                const verRes = await fetch(VERIFY_URL, {
                    method: "POST",
                    credentials: "same-origin",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        token: solved.token,
                        challenge_token: challenge.challenge_token,
                        signals: signals,
                    }),
                });
                if (verRes.ok) {
                    return;
                }
                if (verRes.status === 409) {
                    const retryData = await verRes.json().catch(() => null);
                    if (retryData && retryData.retry_challenge) {
                        challenge = retryData.retry_challenge;
                        continue;
                    }
                }
                return;
            }
        } catch (_) {
            // Passive mode never disrupts user browsing on network or crypto errors.
        }
    }

    const schedule =
        typeof window.requestIdleCallback === "function"
            ? (fn) => window.requestIdleCallback(fn, { timeout: 1500 })
            : (fn) => setTimeout(fn, 150);

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", () => schedule(runPassive), { once: true });
    } else {
        schedule(runPassive);
    }
})();

// Flaron same-origin Real User Monitoring probe (/.edge/probe.js).
// Zero external dependencies; zero inline styles; strict CSP (script-src 'self'
// and connect-src 'self') safe; Tor Browser / RFP safe; zero cookies, PII, or URL paths.
(function () {
    "use strict";

    if (typeof window === "undefined") {
        return;
    }
    if (window.__flaronProbeSent) {
        return;
    }
    window.__flaronProbeSent = true;

    const PING_URL = "/.edge/ping";
    const REPORT_URL = "/.edge/probe-report";
    const COOLDOWN_KEY = "__flaron_probe_ts";
    const COOLDOWN_MS = 300000;

    function isInCooldown() {
        try {
            const storage = window.sessionStorage;
            if (!storage) {
                return false;
            }
            const prev = parseInt(storage.getItem(COOLDOWN_KEY) || "0", 10);
            if (prev > 0 && Date.now() - prev < COOLDOWN_MS) {
                return true;
            }
        } catch (_) {
            // Strict privacy / opaque origins: proceed without cooldown.
        }
        return false;
    }

    function markProbeSent() {
        try {
            const storage = window.sessionStorage;
            if (storage) {
                storage.setItem(COOLDOWN_KEY, String(Date.now()));
            }
        } catch (_) {
            // Ignore storage errors.
        }
    }

    function clampMetric(value, minVal, maxVal) {
        if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
            return null;
        }
        const clamped = Math.min(maxVal, Math.max(minVal, value));
        return Math.round(clamped * 10) / 10;
    }

    function readNavigationTiming() {
        const out = {};
        try {
            if (typeof performance === "undefined" || typeof performance.getEntriesByType !== "function") {
                return out;
            }
            const entries = performance.getEntriesByType("navigation");
            if (!entries || !entries.length) {
                return out;
            }
            const nav = entries[0];
            const startTime = typeof nav.startTime === "number" && Number.isFinite(nav.startTime) ? nav.startTime : 0;
            if (nav.responseStart > 0 && nav.requestStart > 0 && nav.responseStart >= nav.requestStart) {
                const ttfb = clampMetric(nav.responseStart - nav.requestStart, 0, 60000);
                if (ttfb !== null) out.ttfb_ms = ttfb;
            }
            if (nav.domContentLoadedEventEnd > 0 && nav.domContentLoadedEventEnd >= startTime) {
                const domLoad = clampMetric(nav.domContentLoadedEventEnd - startTime, 0, 120000);
                if (domLoad !== null) out.dom_load_ms = domLoad;
            }
            if (nav.loadEventEnd > 0 && nav.loadEventEnd >= startTime) {
                const pageLoad = clampMetric(nav.loadEventEnd - startTime, 0, 120000);
                if (pageLoad !== null) out.page_load_ms = pageLoad;
            }
        } catch (_) {
            // Ignore restricted or unsupported Navigation Timing APIs.
        }
        return out;
    }

    async function measureRTT() {
        if (typeof fetch !== "function") {
            return null;
        }
        const nowFn =
            typeof performance !== "undefined" && typeof performance.now === "function"
                ? () => performance.now()
                : () => Date.now();
        try {
            const t0 = nowFn();
            const res = await fetch(PING_URL, {
                method: "HEAD",
                cache: "no-store",
                credentials: "omit",
            });
            const t1 = nowFn();
            if (!res || (!res.ok && res.status !== 204)) {
                return null;
            }
            return clampMetric(t1 - t0, 0.1, 60000);
        } catch (_) {
            return null;
        }
    }

    function sendReport(metrics) {
        if (!Object.keys(metrics).length) {
            return;
        }
        const payload = JSON.stringify(metrics);
        try {
            if (
                typeof navigator !== "undefined" &&
                typeof navigator.sendBeacon === "function" &&
                typeof Blob === "function"
            ) {
                const ok = navigator.sendBeacon(REPORT_URL, new Blob([payload], { type: "application/json" }));
                if (ok) {
                    return;
                }
            }
        } catch (_) {
            // Fall through to fetch keepalive.
        }
        try {
            if (typeof fetch === "function") {
                const p = fetch(REPORT_URL, {
                    method: "POST",
                    keepalive: true,
                    credentials: "omit",
                    headers: { "Content-Type": "application/json" },
                    body: payload,
                });
                if (p && typeof p.catch === "function") {
                    p.catch(() => {});
                }
            }
        } catch (_) {
            // Never disrupt host page execution.
        }
    }

    async function runProbe() {
        if (isInCooldown()) {
            return;
        }
        markProbeSent();
        const metrics = readNavigationTiming();
        const rtt = await measureRTT();
        if (rtt !== null) {
            metrics.rtt_ms = rtt;
        }
        sendReport(metrics);
    }

    function scheduleProbe() {
        if (typeof window.requestIdleCallback === "function") {
            window.requestIdleCallback(() => {
                void runProbe();
            }, { timeout: 1500 });
            return;
        }
        setTimeout(() => {
            void runProbe();
        }, 300);
    }

    if (typeof document !== "undefined" && document.readyState === "complete") {
        scheduleProbe();
    } else if (typeof window.addEventListener === "function") {
        window.addEventListener("load", scheduleProbe, { once: true });
    } else {
        scheduleProbe();
    }
})();

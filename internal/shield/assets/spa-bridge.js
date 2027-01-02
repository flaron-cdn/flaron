// Flaron Shield SPA Bridge (/.edge/spa-bridge.js).
// Zero external dependencies; strict CSP (script-src 'self') safe; zero inline
// styles; Tor Browser / RFP safe. Reloads the page once (30s cooldown) when a
// same-origin fetch or XMLHttpRequest receives 418 with X-Flaron-Shield-Challenge: 1.
(function () {
    "use strict";

    if (typeof window === "undefined") {
        return;
    }
    if (window.__flaronSPABridgeInstalled) {
        return;
    }
    window.__flaronSPABridgeInstalled = true;

    const SHIELD_CHALLENGE_HEADER = "X-Flaron-Shield-Challenge";
    const RELOAD_TS_KEY = "__flaron_shield_reload_ts";
    const RELOAD_COOLDOWN_MS = 30000;

    let memReloaded = false;

    function isSameOriginURL(raw) {
        if (raw == null || raw === "") {
            return false;
        }
        try {
            const loc = window.location;
            if (!loc || !loc.href || !loc.origin || loc.origin === "null") {
                return false;
            }
            const parsed = new URL(String(raw), loc.href);
            return parsed.origin === loc.origin;
        } catch (_) {
            return false;
        }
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

    if (typeof window.fetch === "function") {
        const origFetch = window.fetch;
        window.fetch = function flaronShieldFetch(input) {
            let reqURL = "";
            try {
                reqURL = extractFetchURL(input);
            } catch (_) {
                reqURL = "";
            }
            const result = origFetch.apply(this, arguments);
            if (result && typeof result.then === "function") {
                return result.then((res) => {
                    try {
                        if (
                            res &&
                            res.status === 418 &&
                            isSameOriginURL(res.url || reqURL) &&
                            res.headers &&
                            typeof res.headers.get === "function" &&
                            res.headers.get(SHIELD_CHALLENGE_HEADER) === "1"
                        ) {
                            triggerGuardedReload();
                        }
                    } catch (_) {
                        // Never interfere with caller response handling.
                    }
                    return res;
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
                                isSameOriginURL(rawURL) &&
                                typeof this.getResponseHeader === "function" &&
                                this.getResponseHeader(SHIELD_CHALLENGE_HEADER) === "1"
                            ) {
                                triggerGuardedReload();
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
})();

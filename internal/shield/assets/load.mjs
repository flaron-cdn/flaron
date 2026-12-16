export function formatCount(n) {
    if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
    return String(Math.round(n));
}

function splitTopLevel(expr, delimiter) {
    const parts = [];
    let depth = 0;
    let quote = null;
    let start = 0;
    for (let i = 0; i < expr.length; i++) {
        const ch = expr[i];
        if (quote) {
            if (ch === "\\" && i + 1 < expr.length) {
                i++;
                continue;
            }
            if (ch === quote) quote = null;
            continue;
        }
        if (ch === "\"" || ch === "'") {
            quote = ch;
            continue;
        }
        if (ch === "[") {
            depth++;
        } else if (ch === "]" && depth > 0) {
            depth--;
        } else if (ch === delimiter && depth === 0) {
            parts.push(expr.slice(start, i));
            start = i + 1;
        }
    }
    parts.push(expr.slice(start));
    return parts;
}

function parseLiteral(raw) {
    const s = raw.trim();
    if ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'"))) {
        return s.slice(1, -1);
    }
    if (s === "true") return true;
    if (s === "false") return false;
    if (s === "null") return null;
    if (s !== "" && !Number.isNaN(Number(s))) {
        return Number(s);
    }
    return s;
}

function resolveRootRef(root, refExpr) {
    const values = evaluatePathBranch(root, root, refExpr);
    return values.length > 0 ? values[0] : undefined;
}

function applyBracketSelector(root, current, innerRaw) {
    const inner = innerRaw.trim();
    if (current == null || typeof current !== "object") {
        return [];
    }

    // Wildcard: [*]
    if (inner === "*") {
        if (Array.isArray(current)) return current.slice();
        return Object.values(current);
    }

    // Predicate: [key=$.ref] or [key=literal]
    const eqIdx = inner.indexOf("=");
    if (eqIdx > 0) {
        const field = inner.slice(0, eqIdx).trim();
        const rhs = inner.slice(eqIdx + 1).trim();
        const expected = rhs.startsWith("$") ? resolveRootRef(root, rhs) : parseLiteral(rhs);
        if (expected === undefined) return [];

        const list = Array.isArray(current) ? current : [current];
        const matched = [];
        for (const item of list) {
            if (item && typeof item === "object") {
                const val = field.includes(".") ? resolveRootRef(item, field) : item[field];
                if (val === expected) {
                    matched.push(item);
                }
            }
        }
        return matched;
    }

    // Dynamic index/key reference: [$.activeIndex]
    if (inner.startsWith("$")) {
        const idxVal = resolveRootRef(root, inner);
        if (idxVal === undefined || idxVal === null) return [];
        if (Array.isArray(current)) {
            const idx = typeof idxVal === "number" ? idxVal : Number(idxVal);
            if (Number.isInteger(idx) && idx >= 0 && idx < current.length) {
                return [current[idx]];
            }
            return [];
        }
        const key = String(idxVal);
        return Object.prototype.hasOwnProperty.call(current, key) ? [current[key]] : [];
    }

    // Numeric index: [0], [1], ...
    if (/^\d+$/.test(inner)) {
        const idx = Number(inner);
        if (Array.isArray(current)) {
            return idx >= 0 && idx < current.length ? [current[idx]] : [];
        }
        return Object.prototype.hasOwnProperty.call(current, inner) ? [current[inner]] : [];
    }

    // Quoted or bare property name: ["foo"] or ['foo']
    const key = String(parseLiteral(inner));
    return Object.prototype.hasOwnProperty.call(current, key) ? [current[key]] : [];
}

function evaluatePathBranch(root, startNode, branchExpr) {
    let expr = branchExpr.trim();
    if (expr === "" || expr === "$") {
        return startNode === undefined ? [] : [startNode];
    }
    if (expr.startsWith("$.")) {
        expr = expr.slice(2);
    } else if (expr.startsWith("$[")) {
        expr = expr.slice(1);
    }

    const segments = splitTopLevel(expr, ".");
    let nodes = [startNode];

    for (const rawSeg of segments) {
        const seg = rawSeg.trim();
        if (!seg) continue;

        const nextNodes = [];
        // Parse optional leading property name followed by zero or more [...] selectors.
        let pos = 0;
        let propEnd = seg.indexOf("[");
        let propName = propEnd === -1 ? seg : seg.slice(0, propEnd);
        pos = propEnd === -1 ? seg.length : propEnd;

        let stageNodes = nodes;
        if (propName.length > 0) {
            const propResults = [];
            for (const node of stageNodes) {
                if (node != null && typeof node === "object" && Object.prototype.hasOwnProperty.call(node, propName)) {
                    const val = node[propName];
                    if (val !== undefined) propResults.push(val);
                }
            }
            stageNodes = propResults;
        }

        while (pos < seg.length && seg[pos] === "[") {
            let depth = 0;
            let quote = null;
            let closeIdx = -1;
            for (let i = pos; i < seg.length; i++) {
                const ch = seg[i];
                if (quote) {
                    if (ch === "\\" && i + 1 < seg.length) {
                        i++;
                        continue;
                    }
                    if (ch === quote) quote = null;
                    continue;
                }
                if (ch === "\"" || ch === "'") {
                    quote = ch;
                    continue;
                }
                if (ch === "[") depth++;
                else if (ch === "]") {
                    depth--;
                    if (depth === 0) {
                        closeIdx = i;
                        break;
                    }
                }
            }
            if (closeIdx === -1) {
                stageNodes = [];
                break;
            }
            const inner = seg.slice(pos + 1, closeIdx);
            const filtered = [];
            for (const node of stageNodes) {
                const res = applyBracketSelector(root, node, inner);
                for (const r of res) {
                    if (r !== undefined) filtered.push(r);
                }
            }
            stageNodes = filtered;
            pos = closeIdx + 1;
        }

        for (const n of stageNodes) {
            nextNodes.push(n);
        }
        nodes = nextNodes;
        if (nodes.length === 0) break;
    }

    return nodes;
}

/**
 * Evaluates a generic declarative JSON path expression against `root`.
 * Supports:
 *   - Empty / "$" (returns root itself)
 *   - Dot paths: "a.b.c" or "$.a.b.c"
 *   - Fallback alternatives: "a|b|c"
 *   - Array selectors: "arr[0].field", "arr[*].field", "arr[$.idx].field",
 *     "arr[k=$.ref].field", "arr[k=literal].field"
 * Returns an ordered list of matched values (first branch matches first).
 */
export function evaluateJSONPath(root, expr) {
    if (root === undefined || root === null) return [];
    const normalized = typeof expr === "string" ? expr.trim() : "";
    if (normalized === "" || normalized === "$") {
        return [root];
    }
    const branches = splitTopLevel(normalized, "|");
    const results = [];
    for (const branch of branches) {
        const vals = evaluatePathBranch(root, root, branch);
        for (const v of vals) {
            if (v !== undefined && v !== null) {
                results.push(v);
            }
        }
    }
    return results;
}

export function getClientConfig(opts = {}) {
    if (opts.config && typeof opts.config === "object") {
        return opts.config;
    }
    if (
        typeof globalThis !== "undefined" &&
        globalThis.__FLARON_SHIELD_CONFIG__ &&
        typeof globalThis.__FLARON_SHIELD_CONFIG__ === "object"
    ) {
        return globalThis.__FLARON_SHIELD_CONFIG__;
    }
    return {};
}

export function extractLocalStorageTokens(storage, extractors) {
    const candidates = [];
    const seen = new Set();
    if (!storage || typeof storage.getItem !== "function") {
        return candidates;
    }
    if (!Array.isArray(extractors) || extractors.length === 0) {
        return candidates;
    }

    const pushCandidate = (value, minLength, ruleName) => {
        if (typeof value !== "string") return;
        const trimmed = value.trim();
        const minLen = typeof minLength === "number" && minLength > 0 ? minLength : 16;
        if (trimmed.length < minLen || seen.has(trimmed)) return;
        seen.add(trimmed);
        candidates.push({ token: trimmed, ruleName: ruleName || "" });
    };

    for (const ext of extractors) {
        if (!ext || typeof ext.key !== "string" || ext.key.length === 0) continue;
        try {
            const raw = storage.getItem(ext.key);
            if (!raw || typeof raw !== "string") continue;

            const pathExpr = typeof ext.jsonPath === "string" ? ext.jsonPath.trim() : "";
            if (pathExpr === "" || pathExpr === "$") {
                // Support both plain string tokens and JSON string literals.
                let val = raw;
                if (raw.startsWith("\"") && raw.endsWith("\"")) {
                    try {
                        const parsedStr = JSON.parse(raw);
                        if (typeof parsedStr === "string") val = parsedStr;
                    } catch (_) {
                        // keep raw string
                    }
                }
                pushCandidate(val, ext.minLength, ext.ruleName);
                continue;
            }

            const parsed = JSON.parse(raw);
            const matches = evaluateJSONPath(parsed, pathExpr);
            for (const m of matches) {
                pushCandidate(m, ext.minLength, ext.ruleName);
            }
        } catch (_) {
            // Ignore storage security errors or malformed JSON
        }
    }

    return candidates;
}

export async function tryVerifySession(opts = {}) {
    const cfg = getClientConfig(opts);
    const storage =
        opts.storage !== undefined
            ? opts.storage
            : typeof globalThis !== "undefined"
                ? (() => {
                    try {
                        return globalThis.localStorage;
                    } catch (_) {
                        return null;
                    }
                })()
                : null;
    const fetchImpl = opts.fetchImpl || (typeof fetch === "function" ? fetch : null);
    const verifyURL = opts.verifyURL || cfg.verifyEndpoint || "/_edge/verify-session";
    const extractors = opts.extractors !== undefined ? opts.extractors : cfg.localStorageExtractors;

    if (!fetchImpl) {
        return { verified: false };
    }

    const candidates = extractLocalStorageTokens(storage, extractors);
    for (const item of candidates) {
        try {
            const payload = item.ruleName ? { token: item.token, rule: item.ruleName } : { token: item.token };
            const res = await fetchImpl(verifyURL, {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload),
            });
            if (res && res.ok) {
                return { verified: true, token: item.token, ruleName: item.ruleName };
            }
        } catch (_) {
            // Try next candidate or fall through to PoW
        }
    }

    return { verified: false };
}

export function workerMain() {
    const K = new Int32Array([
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

    const toHex32 = (n) => (n >>> 0).toString(16).padStart(8, "0");

    const decodeHex = (str) => {
        const result = new Uint8Array(str.length >> 1);
        for (let i = 0; i < str.length; i += 2) {
            result[i >> 1] = parseInt(str.substring(i, i + 2), 16);
        }
        return result;
    };

    const encodeHex = (buf) => {
        let out = "";
        for (let i = 0; i < buf.length; i++) {
            out += buf[i].toString(16).padStart(2, "0");
        }
        return out;
    };

    const lessThan = (buf, target) => {
        for (let i = 0; i < buf.length; i++) {
            if (buf[i] < target[i]) return true;
            if (buf[i] > target[i]) return false;
        }
        return false;
    };

    const hasLeadingZeroBits = (words, diff) => {
        let count = 0;
        for (let i = 0; i < 8; i++) {
            const z = Math.clz32(words[i]);
            count += z;
            if (count >= diff) return true;
            if (z < 32) return false;
        }
        return false;
    };

    const initSingleBlock = (challengeHex, workerId) => {
        const W = new Int32Array(64);
        for (let i = 0; i < 8; i++) {
            W[i] = parseInt(challengeHex.substring(i * 8, i * 8 + 8), 16) | 0;
        }
        W[8] = workerId | 0;
        W[10] = 0x80000000 | 0;
        W[11] = 0;
        W[12] = 0;
        W[13] = 0;
        W[14] = 0;
        W[15] = 320; // 40 bytes * 8 bits
        return W;
    };

    const stepBatchSingleBlock = (W, H, challengeHex, difficulty, saltHigh, counter, batchSize) => {
        const fastPath32 = difficulty <= 32;
        W[8] = saltHigh | 0;
        for (let step = 0; step < batchSize; step++) {
            W[9] = counter | 0;

            for (let i = 16; i < 64; i++) {
                const w15 = W[i - 15];
                const w2 = W[i - 2];
                const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
                const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
                W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
            }

            let a = 0x6a09e667 | 0;
            let b = 0xbb67ae85 | 0;
            let c = 0x3c6ef372 | 0;
            let d = 0xa54ff53a | 0;
            let e = 0x510e527f | 0;
            let f = 0x9b05688c | 0;
            let g = 0x1f83d9ab | 0;
            let h = 0x5be0cd19 | 0;

            for (let i = 0; i < 64; i++) {
                const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
                const ch = (e & f) ^ ((~e) & g);
                const temp1 = (h + S1 + ch + K[i] + W[i]) | 0;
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

            const h0 = (0x6a09e667 + a) | 0;
            if (fastPath32) {
                if (Math.clz32(h0) >= difficulty) {
                    return {
                        found: true,
                        result: challengeHex + toHex32(saltHigh) + toHex32(counter),
                        hashes: step + 1,
                        saltHigh,
                        counter,
                    };
                }
            } else {
                H[0] = h0;
                H[1] = (0xbb67ae85 + b) | 0;
                H[2] = (0x3c6ef372 + c) | 0;
                H[3] = (0xa54ff53a + d) | 0;
                H[4] = (0x510e527f + e) | 0;
                H[5] = (0x9b05688c + f) | 0;
                H[6] = (0x1f83d9ab + g) | 0;
                H[7] = (0x5be0cd19 + h) | 0;
                if (hasLeadingZeroBits(H, difficulty)) {
                    return {
                        found: true,
                        result: challengeHex + toHex32(saltHigh) + toHex32(counter),
                        hashes: step + 1,
                        saltHigh,
                        counter,
                    };
                }
            }

            counter = (counter + 1) | 0;
        }
        return { found: false, hashes: batchSize, saltHigh, counter };
    };

    const solveFastSingleBlock = (challengeHex, difficulty, workerId, workerCount, onProgress) => {
        const W = initSingleBlock(challengeHex, workerId);
        const H = new Int32Array(8);
        let saltHigh = workerId | 0;
        let counter = 0;

        while (true) {
            const res = stepBatchSingleBlock(W, H, challengeHex, difficulty, saltHigh, counter, 16384);
            if (res.found) {
                return { result: res.result, hashes: res.hashes };
            }
            if (onProgress) onProgress(res.hashes);
            counter = res.counter;
            if (counter === 0) {
                saltHigh = (saltHigh + workerCount) | 0;
            }
        }
    };

    const solveFallbackAsync = async (challengeHex, targetHex, workerId, onProgress) => {
        const data = decodeHex(challengeHex);
        const target = decodeHex(targetHex);
        const nonce = new Uint8Array(8);
        nonce[0] = (workerId >>> 24) & 0xff;
        nonce[1] = (workerId >>> 16) & 0xff;
        nonce[2] = (workerId >>> 8) & 0xff;
        nonce[3] = workerId & 0xff;
        const buf = new Uint8Array(data.length + 8);
        buf.set(data, 0);
        let sinceReport = 0;

        while (true) {
            buf.set(nonce, data.length);
            const result = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
            sinceReport++;
            if (lessThan(result, target)) {
                return { result: encodeHex(buf), hashes: sinceReport };
            }
            if (sinceReport >= 2048) {
                if (onProgress) onProgress(sinceReport);
                sinceReport = 0;
            }
            for (let i = 7; i >= 4; i--) {
                if (nonce[i] === 255) {
                    nonce[i] = 0;
                } else {
                    nonce[i]++;
                    break;
                }
            }
        }
    };

    if (typeof self !== "undefined" && typeof self.postMessage === "function") {
        self.addEventListener("message", async (event) => {
            const { challenge, target, difficulty, workerId, workerCount } = event.data;
            const report = (hashes) => self.postMessage({ type: "progress", hashes });

            if (typeof challenge === "string" && challenge.length === 64 && typeof difficulty === "number") {
                const found = solveFastSingleBlock(challenge, difficulty, workerId, workerCount, report);
                self.postMessage({ type: "found", result: found.result, hashes: found.hashes });
            } else {
                const found = await solveFallbackAsync(challenge, target, workerId, report);
                self.postMessage({ type: "found", result: found.result, hashes: found.hashes });
            }
        });
    }

    return {
        initSingleBlock,
        stepBatchSingleBlock,
        solveFastSingleBlock,
        solveFallbackAsync,
        hasLeadingZeroBits,
        decodeHex,
        encodeHex,
    };
}

export function solveChallenge(payload, opts = {}) {
    const challengeHex = payload.challenge;
    const targetHex = payload.target;
    const difficulty = payload.difficulty;

    const doc = opts.doc !== undefined ? opts.doc : typeof document !== "undefined" ? document : null;
    const nav = opts.navigatorObj !== undefined ? opts.navigatorObj : typeof navigator !== "undefined" ? navigator : null;
    const WorkerCtor = opts.WorkerCtor !== undefined ? opts.WorkerCtor : typeof Worker !== "undefined" ? Worker : undefined;
    const URLObj = opts.URLObj !== undefined ? opts.URLObj : typeof URL !== "undefined" ? URL : undefined;
    const BlobCtor = opts.BlobCtor !== undefined ? opts.BlobCtor : typeof Blob !== "undefined" ? Blob : undefined;
    const perf = opts.performanceObj || (typeof performance !== "undefined" ? performance : { now: () => Date.now() });

    return new Promise((resolve, reject) => {
        const progressEl = doc ? doc.getElementById("pow-progress") : null;
        const barEl = doc ? doc.getElementById("pow-bar") : null;
        const statsEl = doc ? doc.getElementById("pow-stats") : null;
        const hintEl = doc ? doc.getElementById("pow-hint") : null;

        if (progressEl) {
            progressEl.hidden = false;
        }

        const hw = nav && nav.hardwareConcurrency ? nav.hardwareConcurrency : 2;
        const maxWorkers = opts.maxWorkers || 4;
        let workerCount = Math.min(Math.max(hw, 1), maxWorkers);
        const startTime = perf.now();
        const expected = Math.pow(2, difficulty || 20);
        let totalHashes = 0;
        let finished = false;
        let workers = [];
        let blobUrl = null;
        let uiTimer = null;

        const updateUI = (done) => {
            const elapsedMs = Math.max(1, perf.now() - startTime);
            const rate = totalHashes / (elapsedMs / 1000);
            const pct = done
                ? 100
                : Math.min(95, Math.max(2, Math.round((1 - Math.exp(-totalHashes / expected)) * 100)));

            if (barEl) {
                if (barEl.style) barEl.style.width = pct + "%";
                if (typeof barEl.setAttribute === "function") {
                    barEl.setAttribute("aria-valuenow", String(pct));
                }
            }
            if (statsEl) {
                const threadLabel = workerCount === 1 ? "1 thread" : `${workerCount} threads`;
                statsEl.textContent = `${(elapsedMs / 1000).toFixed(1)}s \u00b7 ${formatCount(rate)}/s \u00b7 ${formatCount(totalHashes)} checked \u00b7 ${threadLabel}`;
            }
            if (!done && hintEl && elapsedMs >= 4000) {
                hintEl.hidden = false;
            }
        };

        const cleanup = () => {
            if (uiTimer !== null) {
                clearInterval(uiTimer);
                uiTimer = null;
            }
            for (const w of workers) {
                try {
                    w.terminate();
                } catch (_) {
                    // ignore
                }
            }
            workers = [];
            if (blobUrl && URLObj && typeof URLObj.revokeObjectURL === "function") {
                try {
                    URLObj.revokeObjectURL(blobUrl);
                } catch (_) {
                    // ignore
                }
                blobUrl = null;
            }
        };

        const finishSuccess = (result) => {
            if (finished) return;
            finished = true;
            cleanup();
            updateUI(true);
            if (hintEl) hintEl.hidden = true;
            const elapsedMs = Math.max(1, Math.round(perf.now() - startTime));
            const hashRate = Math.round(totalHashes / (elapsedMs / 1000));
            const threadLabel = workerCount === 1 ? "1 thread" : `${workerCount} threads`;
            resolve({
                result,
                hashes: totalHashes,
                solveMs: elapsedMs,
                hashRate,
                info: `${formatCount(totalHashes)} hashes (${threadLabel})`,
            });
        };

        const finishError = (err) => {
            if (finished) return;
            finished = true;
            cleanup();
            if (hintEl) hintEl.hidden = true;
            reject(err instanceof Error ? err : new Error("Verification failed"));
        };

        const runMainThreadFallback = async () => {
            cleanup();
            workerCount = 1;
            try {
                const engine = workerMain();
                if (typeof challengeHex === "string" && challengeHex.length === 64 && typeof difficulty === "number") {
                    const W = engine.initSingleBlock(challengeHex, 0);
                    const H = new Int32Array(8);
                    let saltHigh = 0;
                    let counter = 0;
                    while (!finished) {
                        const res = engine.stepBatchSingleBlock(W, H, challengeHex, difficulty, saltHigh, counter, 8192);
                        totalHashes += res.hashes;
                        if (res.found) {
                            finishSuccess(res.result);
                            return;
                        }
                        counter = res.counter;
                        if (counter === 0) {
                            saltHigh = (saltHigh + 1) | 0;
                        }
                        updateUI(false);
                        await new Promise((r) => setTimeout(r, 0));
                    }
                } else {
                    const found = await engine.solveFallbackAsync(challengeHex, targetHex, 0, (h) => {
                        totalHashes += h;
                        updateUI(false);
                    });
                    totalHashes += found.hashes;
                    finishSuccess(found.result);
                }
            } catch (err) {
                finishError(err);
            }
        };

        uiTimer = setInterval(() => updateUI(false), 150);
        updateUI(false);

        try {
            if (typeof WorkerCtor === "undefined" || !URLObj || typeof URLObj.createObjectURL !== "function" || typeof BlobCtor === "undefined") {
                runMainThreadFallback();
                return;
            }
            blobUrl = URLObj.createObjectURL(
                new BlobCtor(["(", workerMain.toString(), ")()"], { type: "application/javascript" })
            );

            let failedWorkers = 0;
            for (let id = 0; id < workerCount; id++) {
                const w = new WorkerCtor(blobUrl);
                w.onmessage = (event) => {
                    if (finished) return;
                    const msg = event.data;
                    if (!msg) return;
                    if (typeof msg.hashes === "number") {
                        totalHashes += msg.hashes;
                    }
                    if (msg.type === "found") {
                        finishSuccess(msg.result);
                    }
                };
                w.onerror = () => {
                    failedWorkers++;
                    if (failedWorkers >= workerCount && !finished) {
                        runMainThreadFallback();
                    }
                };
                workers.push(w);
                w.postMessage({
                    challenge: challengeHex,
                    target: targetHex,
                    difficulty,
                    workerId: id,
                    workerCount,
                });
            }
        } catch (_) {
            runMainThreadFallback();
        }
    });
}

/**
 * Collects lightweight browser-environment and PoW timing signals for server-side
 * headless scoring. Never throws and degrades gracefully when globals are absent.
 */
export function collectHeadlessSignals(opts = {}) {
    const win = opts.windowObj !== undefined ? opts.windowObj : typeof window !== "undefined" ? window : null;
    const nav = opts.navigatorObj !== undefined ? opts.navigatorObj : typeof navigator !== "undefined" ? navigator : null;
    const doc = opts.doc !== undefined ? opts.doc : typeof document !== "undefined" ? document : null;

    let webglRenderer = "";
    try {
        if (doc && typeof doc.createElement === "function") {
            const canvas = doc.createElement("canvas");
            const gl =
                canvas && typeof canvas.getContext === "function"
                    ? canvas.getContext("webgl") || canvas.getContext("experimental-webgl")
                    : null;
            if (gl && typeof gl.getExtension === "function" && typeof gl.getParameter === "function") {
                const dbg = gl.getExtension("WEBGL_debug_renderer_info");
                if (dbg && dbg.UNMASKED_RENDERER_WEBGL !== undefined) {
                    const raw = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL);
                    if (typeof raw === "string") {
                        webglRenderer = raw.slice(0, 96);
                    }
                }
            }
        }
    } catch (_) {
        // ignore WebGL probing errors
    }

    let webdriver = false;
    let langCount = 0;
    let pluginCount = 0;
    let cores = 0;
    if (nav) {
        try {
            webdriver = Boolean(nav.webdriver);
        } catch (_) {}
        try {
            langCount = Array.isArray(nav.languages) ? nav.languages.length : nav.language ? 1 : 0;
        } catch (_) {}
        try {
            pluginCount = nav.plugins && typeof nav.plugins.length === "number" ? nav.plugins.length : 0;
        } catch (_) {}
        try {
            cores = typeof nav.hardwareConcurrency === "number" ? nav.hardwareConcurrency : 0;
        } catch (_) {}
    }

    let hasChrome = false;
    let outerWidth = -1;
    let screenMatch = false;
    if (win) {
        try {
            hasChrome = Boolean(win.chrome);
        } catch (_) {}
        try {
            if (typeof win.outerWidth === "number") {
                outerWidth = win.outerWidth;
            }
        } catch (_) {}
        try {
            if (
                win.screen &&
                typeof win.outerWidth === "number" &&
                typeof win.outerHeight === "number" &&
                win.outerWidth > 0 &&
                win.outerHeight > 0 &&
                win.outerWidth === win.screen.width &&
                win.outerHeight === win.screen.height
            ) {
                screenMatch = true;
            }
        } catch (_) {}
    }

    const solveMs = typeof opts.solveMs === "number" && opts.solveMs > 0 ? Math.round(opts.solveMs) : 0;
    const hashRate = typeof opts.hashRate === "number" && opts.hashRate > 0 ? Math.round(opts.hashRate) : 0;

    return {
        webdriver,
        webglRenderer,
        hasChrome,
        langCount,
        pluginCount,
        outerWidth,
        screenMatch,
        cores,
        solveMs,
        hashRate,
    };
}

export async function runChallengeFlow(opts = {}) {
    const cfg = getClientConfig(opts);
    const doc = opts.doc !== undefined ? opts.doc : typeof document !== "undefined" ? document : null;
    const fetchImpl = opts.fetchImpl || (typeof fetch === "function" ? fetch : null);
    const reload =
        opts.reload ||
        (() => {
            if (typeof window !== "undefined" && window.location && typeof window.location.reload === "function") {
                window.location.reload();
            }
        });

    const mainEl = doc ? doc.querySelector("main") : null;
    const statusEl = doc ? doc.getElementById("status") : null;
    const retryBtn = doc ? doc.getElementById("retry-btn") : null;

    const verifySessionURL =
        opts.verifySessionURL ||
        cfg.verifyEndpoint ||
        (mainEl && mainEl.dataset && mainEl.dataset.verifySession) ||
        "/_edge/verify-session";
    const makeChallengeURL =
        opts.makeChallengeURL ||
        cfg.makeChallengeEndpoint ||
        (mainEl && mainEl.dataset && mainEl.dataset.makeChallenge) ||
        "/_edge/shield/make-challenge";
    const verifyChallengeURL =
        opts.verifyChallengeURL ||
        cfg.verifyChallengeEndpoint ||
        (mainEl && mainEl.dataset && mainEl.dataset.verifyChallenge) ||
        "/_edge/shield/verify";

    const setStatus = (text) => {
        if (statusEl) statusEl.textContent = text;
    };

    try {
        // Step 1: Check configured localStorage extractors for an existing session BEFORE PoW
        const sessionCheck = await tryVerifySession({
            config: cfg,
            storage: opts.storage,
            extractors: opts.extractors,
            fetchImpl,
            verifyURL: verifySessionURL,
        });
        if (sessionCheck.verified) {
            setStatus("Session verified \u2014 loading...");
            if (mainEl && mainEl.classList) {
                mainEl.classList.remove("is-error");
                mainEl.classList.add("is-done");
            }
            reload();
            return { method: "session" };
        }

        if (!fetchImpl) {
            throw new Error("Fetch API unavailable");
        }

        // Step 2: Request PoW challenge
        setStatus("Preparing verification...");
        const makeRes = await fetchImpl(makeChallengeURL, {
            method: "POST",
            credentials: "same-origin",
        });
        if (!makeRes.ok) {
            throw new Error("Failed to fetch challenge (" + makeRes.status + ")");
        }
        const challengeData = await makeRes.json();

        // Step 3 & 4: Solve PoW challenge and submit solution (+ headless signals).
        // Supports one automatic retry if server responds 409 with a bumped retry_challenge.
        let currentChallenge = challengeData;
        let solved = null;
        for (let attempt = 0; attempt < 2; attempt++) {
            setStatus(attempt === 0 ? "Verifying your browser..." : "Additional verification required...");
            solved = await solveChallenge(currentChallenge, {
                doc,
                navigatorObj: opts.navigatorObj,
                WorkerCtor: opts.WorkerCtor,
                URLObj: opts.URLObj,
                BlobCtor: opts.BlobCtor,
                performanceObj: opts.performanceObj,
            });

            const signals = collectHeadlessSignals({
                windowObj: opts.windowObj,
                navigatorObj: opts.navigatorObj,
                doc,
                solveMs: solved.solveMs,
                hashRate: solved.hashRate,
            });

            setStatus("Checking solution...");
            const verifyRes = await fetchImpl(verifyChallengeURL, {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    token: solved.result,
                    challenge_token: currentChallenge.challenge_token,
                    signals,
                }),
            });
            if (verifyRes.ok) {
                break;
            }
            if (verifyRes.status === 409 && attempt === 0 && typeof verifyRes.json === "function") {
                const retryBody = await verifyRes.json().catch(() => null);
                if (retryBody && retryBody.retry_challenge) {
                    currentChallenge = retryBody.retry_challenge;
                    continue;
                }
            }
            throw new Error("Verification rejected (" + verifyRes.status + ")");
        }

        setStatus("Verified \u2014 loading...");
        if (mainEl && mainEl.classList) {
            mainEl.classList.remove("is-error");
            mainEl.classList.add("is-done");
        }
        reload();
        return { method: "pow", result: solved.result, info: solved.info };
    } catch (err) {
        if (mainEl && mainEl.classList) {
            mainEl.classList.remove("is-done");
            mainEl.classList.add("is-error");
        }
        setStatus(err && err.message ? err.message : "Verification failed. Please try again.");
        if (retryBtn) {
            retryBtn.hidden = false;
        }
        return { method: "error", error: err };
    }
}

export async function runRateLimitUpgrade(opts = {}) {
    const cfg = getClientConfig(opts);
    const doc = opts.doc !== undefined ? opts.doc : typeof document !== "undefined" ? document : null;
    const fetchImpl = opts.fetchImpl || (typeof fetch === "function" ? fetch : null);
    const reload =
        opts.reload ||
        (() => {
            if (typeof window !== "undefined" && window.location && typeof window.location.reload === "function") {
                window.location.reload();
            }
        });

    const mainEl = doc ? doc.querySelector("main") : null;
    const statusEl = doc ? doc.getElementById("status") : null;
    const verifySessionURL =
        opts.verifySessionURL ||
        cfg.verifyEndpoint ||
        (mainEl && mainEl.dataset && mainEl.dataset.verifySession) ||
        "/_edge/verify-session";

    // Sync login link if dynamically configured via window.__FLARON_SHIELD_CONFIG__.loginUrl
    const loginBtn = doc ? doc.getElementById("login-btn") : null;
    if (loginBtn && cfg.loginUrl && !loginBtn.getAttribute("href")) {
        loginBtn.setAttribute("href", cfg.loginUrl);
        loginBtn.hidden = false;
    }

    const sessionCheck = await tryVerifySession({
        config: cfg,
        storage: opts.storage,
        extractors: opts.extractors,
        fetchImpl,
        verifyURL: verifySessionURL,
    });
    if (sessionCheck.verified) {
        if (statusEl) statusEl.textContent = "Session verified \u2014 loading...";
        if (mainEl && mainEl.classList) {
            mainEl.classList.remove("is-rate-limited");
            mainEl.classList.add("is-done");
        }
        reload();
        return { upgraded: true };
    }
    return { upgraded: false };
}

function boot() {
    if (typeof document === "undefined") return;
    const mainEl = document.querySelector("main[data-shield-mode]");
    if (!mainEl) return;
    const mode = mainEl.dataset.shieldMode;
    if (mode === "challenge") {
        runChallengeFlow();
    } else if (mode === "ratelimit") {
        runRateLimitUpgrade();
    }
}

if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", boot, { once: true });
    } else {
        boot();
    }
}

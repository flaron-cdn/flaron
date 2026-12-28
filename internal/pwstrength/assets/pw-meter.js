(function () {
  "use strict";
  var LABELS = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"];
  var COMMON = {
    password: 1, "123456": 1, qwerty: 1, admin: 1, letmein: 1, welcome: 1,
    monkey: 1, dragon: 1, master: 1, sunshine: 1, princess: 1, football: 1,
    shadow: 1, iloveyou: 1, baseball: 1, abc123: 1, trustno1: 1, superman: 1,
    batman: 1, passw0rd: 1, "12345678": 1, "123456789": 1, "1234567890": 1,
    qwertyuiop: 1, asdfgh: 1, zxcvbn: 1, summer: 1, winter: 1, spring: 1,
    autumn: 1, orange: 1, purple: 1, silver: 1, golden: 1, secret: 1,
    login: 1, access: 1, testing: 1, test: 1, guest: 1, root: 1, user: 1,
    default: 1, change: 1, changeme: 1, hello: 1, world: 1, flower: 1,
    coffee: 1, cookie: 1, pepper: 1, butter: 1, cheeseburger: 1, soccer: 1,
    hockey: 1, tennis: 1, golf: 1, guitar: 1, music: 1, movie: 1, starwars: 1,
    michael: 1, jessica: 1, ashley: 1, charlie: 1, jordan: 1, taylor: 1,
    thomas: 1, robert: 1, daniel: 1, matthew: 1, anthony: 1, jennifer: 1,
    london: 1, paris: 1, tokyo: 1, sydney: 1, berlin: 1, madrid: 1, boston: 1,
    freedom: 1, matrix: 1, wizard: 1, killer: 1, ranger: 1, hunter: 1,
    thunder: 1, phoenix: 1, diamond: 1, emerald: 1, tiger: 1, eagle: 1,
    dolphin: 1, penguin: 1, turtle: 1, puppy: 1, kitten: 1, banana: 1,
    apple: 1, cherry: 1, lemon: 1, mango: 1, peanut: 1, pumpkin: 1,
    january: 1, february: 1, march: 1, april: 1, june: 1, july: 1, august: 1,
    september: 1, october: 1, november: 1, december: 1, monday: 1, friday: 1,
    sunday: 1, love: 1, happy: 1, smile: 1, friend: 1, family: 1, mother: 1,
    father: 1, sister: 1, brother: 1, school: 1, office: 1, system: 1,
    server: 1, network: 1, router: 1, secure: 1, safety: 1, shield: 1,
    planet: 1, galaxy: 1, rocket: 1, comet: 1, nebula: 1, aurora: 1,
    camera: 1, laptop: 1, mobile: 1, tablet: 1, window: 1, garden: 1,
    forest: 1, river: 1, ocean: 1, desert: 1, island: 1, bridge: 1,
    castle: 1, temple: 1, palace: 1, beacon: 1, harbor: 1, anchor: 1
  };
  var LEET = { "@": "a", "4": "a", "3": "e", "1": "l", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t", "+": "t", "8": "b", "9": "g" };
  var WALKS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321", "poiuytrewq", "lkjhgfdsa", "mnbvcxz", "qazwsx", "1qaz2wsx", "789456123"];
  var CLASS_NAMES = { upper: "upper", lower: "lower", digit: "digit", special: "special" };
  var hibpCache = {};

  function countClasses(pw) {
    var upper = 0, lower = 0, digit = 0, special = 0, len = 0;
    for (var i = 0; i < pw.length; i++) {
      var code = pw.codePointAt(i);
      if (code > 0xffff) i++;
      len++;
      var ch = String.fromCodePoint(code);
      if (ch >= "A" && ch <= "Z") upper++;
      else if (ch >= "a" && ch <= "z") lower++;
      else if (ch >= "0" && ch <= "9") digit++;
      else if (!/\s/.test(ch)) special++;
    }
    return { upper: upper, lower: lower, digit: digit, special: special, length: len };
  }

  function unleet(s) {
    var out = "";
    for (var i = 0; i < s.length; i++) out += LEET[s[i]] || s[i];
    return out;
  }

  function utf8Bytes(str) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(str);
    }
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.codePointAt(i);
      if (c > 0xffff) i++;
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return new Uint8Array(out);
  }

  function rotl(x, n) {
    return ((x << n) | (x >>> (32 - n))) >>> 0;
  }

  // Compact FIPS 180-4 SHA-1 fallback for HTTP .onion / non-secure contexts.
  function sha1HexPure(bytes) {
    var len = bytes.length;
    var bitLenHi = Math.floor((len * 8) / 0x100000000);
    var bitLenLo = (len * 8) >>> 0;
    var paddedLen = Math.ceil((len + 9) / 64) * 64;
    var buf = new Uint8Array(paddedLen);
    buf.set(bytes);
    buf[len] = 0x80;
    var dv = new DataView(buf.buffer);
    dv.setUint32(paddedLen - 8, bitLenHi, false);
    dv.setUint32(paddedLen - 4, bitLenLo, false);

    var h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
    var w = new Uint32Array(80);

    for (var off = 0; off < paddedLen; off += 64) {
      for (var i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (var j = 16; j < 80; j++) w[j] = rotl(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
      var a = h0, b = h1, c = h2, d = h3, e = h4;
      for (var t = 0; t < 80; t++) {
        var f, k;
        if (t < 20) { f = (b & c) | ((~b) & d); k = 0x5a827999; }
        else if (t < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
        else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
        else { f = b ^ c ^ d; k = 0xca62c1d6; }
        var temp = (rotl(a, 5) + f + e + k + w[t]) >>> 0;
        e = d; d = c; c = rotl(b, 30); b = a; a = temp;
      }
      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
    }
    var hs = [h0, h1, h2, h3, h4], hex = "";
    for (var hi = 0; hi < 5; hi++) {
      var s = hs[hi].toString(16).toUpperCase();
      while (s.length < 8) s = "0" + s;
      hex += s;
    }
    return hex;
  }

  function sha1Hex(str) {
    var bytes = utf8Bytes(str);
    if (typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.digest === "function") {
      return crypto.subtle.digest("SHA-1", bytes).then(function (buf) {
        var view = new Uint8Array(buf), out = "";
        for (var i = 0; i < view.length; i++) {
          var h = view[i].toString(16).toUpperCase();
          out += h.length === 1 ? "0" + h : h;
        }
        return out;
      }, function () {
        return sha1HexPure(bytes);
      });
    }
    return Promise.resolve(sha1HexPure(bytes));
  }

  function parseHIBPCount(bodyText, suffix) {
    var lines = String(bodyText || "").split(/\r?\n/);
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i].trim();
      if (!line) continue;
      var idx = line.indexOf(":");
      if (idx !== 35) continue;
      var sfx = line.slice(0, idx).toUpperCase();
      var cnt = parseInt(line.slice(idx + 1).trim(), 10);
      if (!cnt || cnt <= 0) continue; // Ignore :0 padding entries.
      if (sfx === suffix) return cnt;
    }
    return 0;
  }

  function extractTokens(ids) {
    var toks = [];
    for (var i = 0; i < ids.length; i++) {
      var el = document.getElementById(ids[i].trim());
      if (!el || !el.value) continue;
      var parts = el.value.toLowerCase().split(/[^a-z0-9]+/);
      for (var j = 0; j < parts.length; j++) {
        if (parts[j].length >= 3) toks.push(parts[j]);
      }
    }
    return toks;
  }

  function scorePassword(pw, cc, ctxToks) {
    if (!pw) return { score: 0, tip: "", breachedOffline: false, userCtxHit: false };
    var lower = pw.toLowerCase();
    var card = (cc.lower ? 26 : 0) + (cc.upper ? 26 : 0) + (cc.digit ? 10 : 0) + (cc.special ? 33 : 0);
    if (card === 0) card = 10;
    var logG = Math.min(cc.length, 128) * Math.log10(card);
    var tip = "";
    var breachedOffline = false;
    var userCtxHit = false;

    var norm = unleet(lower);
    if (COMMON[lower] || COMMON[norm]) {
      logG = Math.min(logG, COMMON[lower] ? 2.2 : 2.8);
      tip = "Avoid common words or predictable substitutions.";
      breachedOffline = !!COMMON[lower];
    }
    for (var i = 0; i < ctxToks.length; i++) {
      var tk = ctxToks[i];
      if ((tk.length >= 4 && lower.indexOf(tk) !== -1) || (tk.length === 3 && lower === tk)) {
        logG = Math.min(logG, 2.5);
        tip = "Don't include your username or email.";
        userCtxHit = true;
        break;
      }
    }
    if (/(.)\1\1/.test(pw)) {
      logG -= 2.2;
      if (!tip) tip = "Avoid repeating characters or patterns.";
    }
    var hasSeq = false;
    for (var s = 0; s + 2 < lower.length; s++) {
      var a = lower.charCodeAt(s), b = lower.charCodeAt(s + 1), c = lower.charCodeAt(s + 2);
      var d1 = b - a, d2 = c - b;
      if ((d1 === 1 || d1 === -1) && d1 === d2 && /[a-z0-9]/.test(lower[s]) && /[a-z0-9]/.test(lower[s + 2])) {
        hasSeq = true;
        break;
      }
    }
    if (hasSeq) {
      logG -= 2.0;
      if (!tip) tip = "Avoid sequences like '1234' or 'abcd'.";
    }
    for (var w = 0; w < WALKS.length; w++) {
      for (var p = 0; p + 3 <= WALKS[w].length; p++) {
        if (lower.indexOf(WALKS[w].slice(p, p + 4)) !== -1) {
          logG -= 2.2;
          if (!tip) tip = "Avoid keyboard patterns like 'qwerty'.";
          break;
        }
      }
    }
    if (/(19|20)\d\d/.test(lower)) {
      logG -= 1.2;
      if (!tip) tip = "Avoid dates or years that are easy to guess.";
    }
    var score = logG < 3 ? 0 : logG < 6 ? 1 : logG < 8 ? 2 : logG < 10 ? 3 : 4;
    if (score < 3 && !tip) tip = "Add another word or mix in uppercase, digits, or symbols.";
    return { score: score, tip: score < 3 ? tip : "", breachedOffline: breachedOffline, userCtxHit: userCtxHit };
  }

  function makeChip(stateClass, prefix, text) {
    var el = document.createElement("span");
    el.className = stateClass ? "pw-chip " + stateClass : "pw-chip";
    el.textContent = prefix + text;
    return el;
  }

  function checkClasses(cc, pol) {
    var per = pol.min_chars_per_class > 0 ? pol.min_chars_per_class : 1;
    var req = pol.required_classes || [];
    for (var i = 0; i < req.length; i++) {
      if ((cc[req[i]] || 0) < per) return false;
    }
    if (pol.min_char_classes > 0) {
      var met = 0;
      ["upper", "lower", "digit", "special"].forEach(function (k) {
        if (cc[k] >= per) met++;
      });
      if (met < pol.min_char_classes) return false;
    }
    return true;
  }

  function attach(container) {
    if (!container || container.__flaronPWAttached) return null;
    var inputId = container.getAttribute("data-input");
    var input = inputId ? document.getElementById(inputId) : null;
    if (!input) return null;
    container.__flaronPWAttached = true;

    var pol = {};
    var rawPol = container.getAttribute("data-policy");
    var hasInlinePol = !!(rawPol && rawPol.trim());
    if (hasInlinePol) {
      try { pol = JSON.parse(rawPol); } catch (e) { pol = {}; }
    }
    var ctxIds = (container.getAttribute("data-context-inputs") || "").split(",").filter(Boolean);

    var bar = document.createElement("div");
    bar.className = "pw-bar";
    var segs = [];
    for (var i = 0; i < 4; i++) {
      var seg = document.createElement("div");
      seg.className = "pw-seg";
      bar.appendChild(seg);
      segs.push(seg);
    }
    var status = document.createElement("div");
    status.className = "pw-status";
    status.setAttribute("role", "status");
    status.setAttribute("aria-live", "polite");
    var chips = document.createElement("div");
    chips.className = "pw-chips";
    var tipEl = document.createElement("p");
    tipEl.className = "pw-tip";
    container.appendChild(bar);
    container.appendChild(status);
    container.appendChild(chips);
    container.appendChild(tipEl);
    container.hidden = false;

    var hibpTimer = null;
    var hibpSeq = 0;
    var hibpAbort = null;
    var hibpState = { pw: "", checked: false, pending: false, count: 0, breached: false };

    function hibpEnabled() {
      return pol.check_hibp === true || container.getAttribute("data-hibp") === "true";
    }

    function safeSameOriginPath(raw, fallback) {
      if (typeof raw !== "string") return fallback;
      var s = raw.trim();
      if (!s || s.charAt(0) !== "/" || s.charAt(1) === "/" || s.indexOf("\\") !== -1) {
        return fallback;
      }
      return s;
    }

    function hibpRangeURL() {
      var base = safeSameOriginPath(container.getAttribute("data-hibp-url") || pol.hibp_range_url, "/.edge/hibp-range/");
      return base.charAt(base.length - 1) === "/" ? base : base + "/";
    }

    function cancelHIBP() {
      if (hibpTimer) { clearTimeout(hibpTimer); hibpTimer = null; }
      if (hibpAbort && typeof hibpAbort.abort === "function") {
        try { hibpAbort.abort(); } catch (e) {}
      }
      hibpAbort = null;
    }

    function runHIBP(pw) {
      if (!hibpEnabled() || !pw) return;
      var minLen = pol.min_length > 0 ? pol.min_length : 12;
      if (countClasses(pw).length < minLen) return;
      var seq = ++hibpSeq;
      if (hibpAbort && typeof hibpAbort.abort === "function") {
        try { hibpAbort.abort(); } catch (e) {}
      }
      hibpAbort = typeof AbortController !== "undefined" ? new AbortController() : null;
      hibpState = { pw: pw, checked: false, pending: true, count: 0, breached: false };
      update(false);

      sha1Hex(pw).then(function (fullHex) {
        if (seq !== hibpSeq) return;
        var prefix = fullHex.slice(0, 5);
        var suffix = fullHex.slice(5);
        var finish = function (text) {
          if (seq !== hibpSeq) return;
          var cnt = parseHIBPCount(text, suffix);
          var minCnt = pol.hibp_min_count > 0 ? pol.hibp_min_count : 1;
          hibpState = { pw: pw, checked: true, pending: false, count: cnt, breached: cnt >= minCnt };
          update(false);
        };
        if (Object.prototype.hasOwnProperty.call(hibpCache, prefix)) {
          finish(hibpCache[prefix]);
          return;
        }
        if (typeof fetch !== "function") {
          hibpState = { pw: pw, checked: false, pending: false, count: 0, breached: false };
          update(false);
          return;
        }
        var opts = { credentials: "same-origin" };
        if (hibpAbort) opts.signal = hibpAbort.signal;
        fetch(hibpRangeURL() + prefix, opts).then(function (resp) {
          if (!resp || !resp.ok) throw new Error("hibp unavailable");
          return resp.text();
        }).then(function (text) {
          if (seq !== hibpSeq) return;
          hibpCache[prefix] = text;
          finish(text);
        }).catch(function () {
          if (seq !== hibpSeq) return;
          // Fail open on network/5xx/abort.
          hibpState = { pw: pw, checked: false, pending: false, count: 0, breached: false };
          update(false);
        });
      });
    }

    function scheduleHIBP(pw) {
      cancelHIBP();
      if (!hibpEnabled() || !pw) {
        hibpState = { pw: "", checked: false, pending: false, count: 0, breached: false };
        return;
      }
      var minLen = pol.min_length > 0 ? pol.min_length : 12;
      if (countClasses(pw).length < minLen) {
        hibpState = { pw: "", checked: false, pending: false, count: 0, breached: false };
        return;
      }
      if (hibpState.pw === pw && (hibpState.checked || hibpState.pending)) return;
      hibpState = { pw: pw, checked: false, pending: false, count: 0, breached: false };
      hibpTimer = setTimeout(function () {
        hibpTimer = null;
        runHIBP(pw);
      }, 500);
    }

    function update(triggerHIBP) {
      var pw = input.value || "";
      if (triggerHIBP !== false) {
        scheduleHIBP(pw);
      }
      var minLen = pol.min_length > 0 ? pol.min_length : 12;
      var per = pol.min_chars_per_class > 0 ? pol.min_chars_per_class : 1;
      var classesActive = (pol.min_char_classes > 0) || ((pol.required_classes || []).length > 0);
      var strengthActive = pol.min_strength > 0;
      var isOr = classesActive && strengthActive && pol.combination_mode === "or";

      var cc = countClasses(pw);
      var ctxToks = extractTokens(ctxIds);
      var res = scorePassword(pw, cc, ctxToks);
      var lvl = pw ? res.score : -1;
      for (var i = 0; i < 4; i++) {
        segs[i].className = "pw-seg";
        if (lvl >= 0 && i < lvl) {
          segs[i].className = lvl <= 1 ? "pw-seg pw-seg-err" : lvl === 2 ? "pw-seg pw-seg-warn" : "pw-seg pw-seg-ok";
        }
      }
      status.textContent = pw ? LABELS[res.score] + " (" + res.score + "/4)" : "";

      var lengthOK = cc.length >= minLen;
      var classesOK = !classesActive || checkClasses(cc, pol);
      var strengthOK = !strengthActive || res.score >= pol.min_strength;
      var comboOK = isOr ? (classesOK || strengthOK) : (classesOK && strengthOK);
      var userCtxOK = !(pol.reject_user_context && res.userCtxHit);
      var hibpMatch = hibpState.pw === pw && hibpState.checked && hibpState.breached;
      var hibpClean = hibpState.pw === pw && hibpState.checked && !hibpState.breached;
      var hibpPending = hibpState.pw === pw && hibpState.pending;
      var hibpCount = hibpState.pw === pw ? hibpState.count : 0;
      var breachedOffline = !!(pol.check_breached_offline && res.breachedOffline);
      var breached = breachedOffline || hibpMatch;
      var valid = pw.length > 0 && lengthOK && comboOK && userCtxOK && !breached;

      var reasons = [];
      if (pw.length > 0) {
        if (!lengthOK) reasons.push("Must be at least " + minLen + " characters");
        if (!userCtxOK) reasons.push("Must not contain your username or email");
        if (breached) reasons.push("Found in known data breaches");
        if (!comboOK) {
          if (isOr) reasons.push("Must meet character mix or quality score");
          else {
            if (!classesOK) reasons.push("Must meet character class requirements");
            if (!strengthOK) reasons.push("Must reach " + LABELS[pol.min_strength] + " (" + pol.min_strength + "/4) quality");
          }
        }
      }

      chips.textContent = "";
      chips.appendChild(makeChip(lengthOK ? "pw-chip-ok" : "", lengthOK ? "\u2713 " : "\u25cb ", minLen + "+ chars"));

      if (classesActive) {
        var cLabel = pol.min_char_classes > 0
          ? per + "+ chars in " + pol.min_char_classes + "/4 classes"
          : (pol.required_classes || []).map(function (c) { return CLASS_NAMES[c] || c; }).join(", ");
        chips.appendChild(makeChip(classesOK ? "pw-chip-ok" : "", classesOK ? "\u2713 " : "\u25cb ", cLabel));
      }
      if (isOr) {
        var orSep = document.createElement("span");
        orSep.className = "pw-or";
        orSep.textContent = "OR";
        chips.appendChild(orSep);
      }
      if (strengthActive) {
        chips.appendChild(makeChip(strengthOK ? "pw-chip-ok" : "", strengthOK ? "\u2713 " : "\u25cb ", LABELS[pol.min_strength] + " (" + pol.min_strength + "/4)"));
      }
      if (breachedOffline || hibpMatch) {
        chips.appendChild(makeChip("pw-chip-err", "\u2717 ", "Found in known data breaches"));
      } else if (hibpClean && !breachedOffline) {
        chips.appendChild(makeChip("pw-chip-ok", "\u2713 ", "Not in known breaches"));
      }

      tipEl.textContent = pw && res.tip ? res.tip : "";
      tipEl.hidden = !tipEl.textContent;

      container.setAttribute("data-pw-valid", valid ? "true" : "false");
      container.setAttribute("data-pw-breached", breached ? "true" : "false");
      if (typeof CustomEvent === "function") {
        container.dispatchEvent(new CustomEvent("flaron:pw-change", {
          bubbles: true,
          detail: {
            valid: valid,
            score: res.score,
            length: cc.length,
            breached: breached,
            hibpCount: hibpCount,
            hibpPending: hibpPending,
            reasons: reasons
          }
        }));
      }
    }

    function onInput() { update(true); }
    function onBlur() {
      var pw = input.value || "";
      if (hibpTimer) { clearTimeout(hibpTimer); hibpTimer = null; }
      if (hibpEnabled() && pw && !(hibpState.pw === pw && (hibpState.checked || hibpState.pending))) {
        runHIBP(pw);
      }
    }

    input.addEventListener("input", onInput);
    input.addEventListener("blur", onBlur);
    ctxIds.forEach(function (id) {
      var el = document.getElementById(id.trim());
      if (el) el.addEventListener("input", function () { update(false); });
    });

    if (!hasInlinePol && typeof fetch === "function") {
      var polURL = safeSameOriginPath(container.getAttribute("data-policy-url"), "/.edge/pw-policy");
      fetch(polURL, { credentials: "same-origin" }).then(function (resp) {
        if (!resp || !resp.ok) return null;
        return resp.json();
      }).then(function (data) {
        if (data && data.policy && typeof data.policy === "object") {
          pol = data.policy;
          if (data.hibp_range_url && !pol.hibp_range_url) {
            pol.hibp_range_url = data.hibp_range_url;
          }
          update(true);
        }
      }).catch(function () {});
    }

    update(true);
    return { update: update, destroy: function () { cancelHIBP(); } };
  }

  if (typeof window !== "undefined") {
    window.FlaronPWMeter = { attach: attach };
  }

  if (typeof document !== "undefined" && typeof document.querySelectorAll === "function") {
    var nodes = document.querySelectorAll("[data-pw-meter]");
    for (var i = 0; i < nodes.length; i++) attach(nodes[i]);
  }
})();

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
    if (!pw) return { score: 0, tip: "" };
    var lower = pw.toLowerCase();
    var card = (cc.lower ? 26 : 0) + (cc.upper ? 26 : 0) + (cc.digit ? 10 : 0) + (cc.special ? 33 : 0);
    if (card === 0) card = 10;
    var logG = Math.min(cc.length, 128) * Math.log10(card);
    var tip = "";

    var norm = unleet(lower);
    if (COMMON[lower] || COMMON[norm]) {
      logG = Math.min(logG, COMMON[lower] ? 2.2 : 2.8);
      tip = "Avoid common words or predictable substitutions.";
    }
    for (var i = 0; i < ctxToks.length; i++) {
      var tk = ctxToks[i];
      if ((tk.length >= 4 && lower.indexOf(tk) !== -1) || (tk.length === 3 && lower === tk)) {
        logG = Math.min(logG, 2.5);
        tip = "Don't include your username or email.";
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
    // Credit multi-word-ish entropy slightly less than purely random chars.
    var score = logG < 3 ? 0 : logG < 6 ? 1 : logG < 8 ? 2 : logG < 10 ? 3 : 4;
    if (score < 3 && !tip) tip = "Add another word or mix in uppercase, digits, or symbols.";
    return { score: score, tip: score < 3 ? tip : "" };
  }

  function makeChip(ok, text) {
    var el = document.createElement("span");
    el.className = ok ? "pw-chip pw-chip-ok" : "pw-chip";
    el.textContent = (ok ? "\u2713 " : "\u25cb ") + text;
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
    var inputId = container.getAttribute("data-input");
    var input = inputId ? document.getElementById(inputId) : null;
    if (!input) return;
    var pol = {};
    try { pol = JSON.parse(container.getAttribute("data-policy") || "{}"); } catch (e) { pol = {}; }
    var ctxIds = (container.getAttribute("data-context-inputs") || "").split(",").filter(Boolean);
    var minLen = pol.min_length > 0 ? pol.min_length : 12;
    var per = pol.min_chars_per_class > 0 ? pol.min_chars_per_class : 1;
    var classesActive = (pol.min_char_classes > 0) || ((pol.required_classes || []).length > 0);
    var strengthActive = pol.min_strength > 0;
    var isOr = classesActive && strengthActive && pol.combination_mode === "or";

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

    function update() {
      var pw = input.value || "";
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
      chips.textContent = "";
      chips.appendChild(makeChip(cc.length >= minLen, minLen + "+ chars"));

      if (classesActive) {
        var cLabel = pol.min_char_classes > 0
          ? per + "+ chars in " + pol.min_char_classes + "/4 classes"
          : (pol.required_classes || []).map(function (c) { return CLASS_NAMES[c] || c; }).join(", ");
        chips.appendChild(makeChip(checkClasses(cc, pol), cLabel));
      }
      if (isOr) {
        var orSep = document.createElement("span");
        orSep.className = "pw-or";
        orSep.textContent = "OR";
        chips.appendChild(orSep);
      }
      if (strengthActive) {
        chips.appendChild(makeChip(res.score >= pol.min_strength, LABELS[pol.min_strength] + " (" + pol.min_strength + "/4)"));
      }
      tipEl.textContent = pw && res.tip ? res.tip : "";
      tipEl.hidden = !tipEl.textContent;
    }

    input.addEventListener("input", update);
    ctxIds.forEach(function (id) {
      var el = document.getElementById(id.trim());
      if (el) el.addEventListener("input", update);
    });
    update();
  }

  var nodes = document.querySelectorAll("[data-pw-meter]");
  for (var i = 0; i < nodes.length; i++) attach(nodes[i]);
})();

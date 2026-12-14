/*
 * Ask Before You Answer: scam rules.
 * Everything runs in the browser. Nothing is sent anywhere.
 *
 * analyzeMessage(text) returns:
 *   { level: "scam" | "careful" | "none", reasons: [{ title, explain }], score }
 *
 * How the verdict works:
 *   - Any HARD rule match            -> "scam" (no matter what else it says)
 *   - Warning-sign score >= 6        -> "scam"
 *   - Warning-sign score >= 2        -> "careful"
 *   - Otherwise                      -> "none" (never "safe": no checker is perfect)
 */
(function (global) {
  "use strict";

  // Phrases like "we will never ask for your code" are what REAL companies say.
  const NEGATED_ASK = /\b(never|will not|won't|wont|don'?t|do not|not)\b[^.!?\n]{0,30}\b(ask|share|give|send|request|tell|call)/i;

  // Skip only the sentences that say that, and still check the rest of the message.
  // (A scammer can write "don't tell anyone" and then ask for a password.)
  const withoutWarnings = (t) =>
    (t.match(/[^.!?;]+[.!?;]*\s*/g) || []).filter((sentence) => !NEGATED_ASK.test(sentence)).join("");

  const ASK_WORDS = /\b(confirm|verify|provide|send|enter|update|give|tell|need|reply|read|share|text|forward|asks\s+for|asking\s+for|asked\s+(me|us|her|him)\s+for|wants?\s+(my|your|the)|wanted\s+my)\b/i;

  // ---------- HARD RULES: any match means scam ----------
  const HARD_RULES = [
    {
      title: "Asks you to pay with gift cards",
      explain: "Real companies never ask to be paid in gift cards.",
      test: (t) =>
        /\bgift\s*-?\s*cards?\b|\b(itunes|google\s*play|steam|razer\s*gold)\s+cards?\b/i.test(t) &&
        /\b(buy|purchase|pay|send|get|pick\s*up|scratch|codes?|numbers?|back\s+of)\b/i.test(t),
    },
    {
      title: "Asks for Bitcoin or crypto",
      explain: "Real companies and banks don't ask to be paid this way.",
      test: (t) =>
        /\b(bitcoin|btc|crypto(currency)?|usdt|tether|ethereum|coin\s*atm|wallet\s+address)\b/i.test(t) &&
        /\b(pay|send|deposit|transfer|buy|atm|wallet|scan)\b/i.test(t),
    },
    {
      title: "Asks for a wire transfer",
      explain: "Once you wire money, you can't get it back.",
      test: (t) =>
        /\b(wire\s+(transfer|the\s+money|money|funds|it)|western\s+union|moneygram|money\s*gram)\b/i.test(t),
    },
    {
      title: "Asks you to share a code sent to your phone",
      explain: "That code opens your account. Never share it.",
      test: (message) => {
        const t = withoutWarnings(message);
        return (
          /\b(send|text|tell|read|give|forward|reply\s+with|share)\b(?!\s+you\b)[^.!?\n]{0,30}\b(code|pin|passcode|one[-\s]?time)\b/i.test(t) ||
          /\bwhat('?s|\s+is)\s+the\s+code\b|\bread\s+(me\s+)?the\s+(code|numbers)\b/i.test(t)
        );
      },
    },
    {
      title: "Asks for passwords or personal numbers",
      explain: "Real companies don't ask for these by text or phone.",
      test: (message) => {
        const t = withoutWarnings(message);
        return /\b(password|social\s+security(\s+number)?|ssn|bank\s+account\s+number|routing\s+number|(credit|debit)\s+card\s+number|card\s+number|medicare\s+(number|card)|pin\s+number|maiden\s+name)\b/i.test(t) && ASK_WORDS.test(t);
      },
    },
    {
      title: "Says your Social Security number is suspended",
      explain: "Social Security numbers can't be suspended.",
      test: (t) => /\b(ssn|social\s+security(\s+number)?)\b[^.!?\n]{0,30}\b(suspended|blocked|frozen|deactivated|cancell?ed)\b/i.test(t),
    },
    {
      title: "Wants you to move your money to a \"safe\" account",
      explain: "Banks never ask you to do this.",
      test: (t) => /\b(move|moving|transfer|transferring|put)\b[^.!?\n]{0,30}\b(money|funds|savings)\b[^.!?\n]{0,30}\b(safe|secure|protected)\s+account\b/i.test(t),
    },
    {
      title: "Wants someone to pick up cash or gold",
      explain: "Real banks and police never send someone to collect money.",
      test: (t) =>
        /\b(cash|gold|money)\b/i.test(t) &&
        (/\bcourier\b/i.test(t) ||
          (/\b(withdraw|take\s+out|hand\s+over)\b/i.test(t) && /\b(come|coming)\s+to\s+(my|your|the)\s+(house|home|door)\b/i.test(t))),
    },
    {
      title: "Wants to get into your computer",
      explain: "Real tech support never contacts you first.",
      test: (t) =>
        /\b(anydesk|teamviewer|ultraviewer|logmein|screen\s*connect|remote\s+(access|desktop|control|support))\b/i.test(t) ||
        /\blet\s+(me|us)\s+(into|access)\s+your\s+(computer|pc|laptop)\b/i.test(t) ||
        /\byour\s+(computer|pc|laptop|device)\s+(has|is|was)\s+(a\s+)?(virus|infected|hacked|compromised)\b/i.test(t),
    },
    {
      title: "A family member \"in trouble\" who needs money",
      explain: "Hang up. Then call that person yourself.",
      test: (t) =>
        /\b(grandma|grandpa|grandmother|grandfather|nana|papa|granny|it'?s\s+me)\b/i.test(t) &&
        /\b(jail|bail|arrested|accident|hospital|lawyer|attorney|in\s+trouble|stuck|stranded)\b/i.test(t) &&
        /\b(money|bail|pay|send|cash|wire|\$\s?\d)/i.test(t),
    },
  ];

  // ---------- WARNING SIGNS: each adds points ----------
  const WARNINGS = [
    {
      points: 3,
      title: "Threatens arrest or legal trouble",
      explain: "Police and government offices don't demand money by text or phone.",
      test: (t) => /\b(arrest(ed)?|warrant|police|sheriff|lawsuit|legal\s+action|court|deport(ed|ation)?|jail|prosecut\w*|suspend(ed)?\s+your\s+(license|benefits|social))\b/i.test(t),
    },
    {
      points: 2,
      title: "Rushes you",
      explain: "Scammers rush you so you don't stop and think.",
      test: (t) => /\b(urgent(ly)?|immediately|right\s+away|right\s+now|asap|within\s+\d+\s+(hours?|hrs?|minutes?|days?)|today\s+only|final\s+(notice|warning|attempt|reminder)|last\s+(chance|warning|notice)|act\s+(now|fast)|expires?\s+(today|soon|in)|as\s+soon\s+as\s+possible)\b/i.test(t),
    },
    {
      points: 3,
      title: "Says there's a problem with your account",
      explain: "This is a common trick. Call the number on your card instead.",
      test: (t) =>
        /\b(verify|confirm|update|validate|unlock|reactivate|restore)\b[^.!?\n]{0,30}\b(account|identity|information|info|details|payment|billing)\b/i.test(t) ||
        /\b(account|card)\b[^.!?\n]{0,30}\b(locked|suspended|disabled|frozen|restricted|compromised|on\s+hold|deactivated)\b/i.test(t) ||
        /\b(unusual|suspicious|unauthori[sz]ed)\s+(activity|login|log-?in|sign-?in|charges?|purchases?|transactions?)\b/i.test(t),
    },
    {
      points: 3,
      title: "Says you won something",
      explain: "If you didn't enter a contest, you didn't win one.",
      test: (t) => /\b(you('?ve|\s+have)?\s+won|winner|prize|lottery|sweepstakes|jackpot|claim\s+(your|now)|free\s+(gift|iphone|money|cash)|congratulations|selected\s+to\s+receive|cash\s+reward)\b/i.test(t),
    },
    {
      points: 3,
      title: "Says a package couldn't be delivered",
      explain: "Fake delivery texts are very common. Check with the store instead.",
      test: (t) =>
        /\b(package|parcel|delivery|shipment|usps|fedex|ups|dhl|postal)\b/i.test(t) &&
        /\b(fail(ed)?|held|hold|unable|could\s+not|couldn'?t|incomplete|re-?deliver(y)?|address|customs\s+fee|undeliverable|returned\s+to\s+sender)\b/i.test(t),
    },
    {
      points: 3,
      title: "Says you owe a toll, fine or bill",
      explain: "Fake bill texts are very common. Don't pay from a message.",
      test: (t) =>
        /\b(unpaid|outstanding|overdue|past\s+due)\b[^.!?\n]{0,30}\b(toll|tolls|balance|fee|fine|invoice|bill|ticket|charges?)\b/i.test(t) ||
        /\btoll\s+(balance|services?|road|payment)\b|\be-?z\s?-?pass\b|\bfastrak\b/i.test(t),
    },
    {
      points: 3,
      title: "Says there's a charge or order you didn't make",
      explain: "This is meant to scare you. Call the number on your card instead.",
      test: (t) =>
        /\b(did\s*n'?t|did\s+not)\s+(authori[sz]e|make|place|recogni[sz]e|order)\b/i.test(t) ||
        /\b(charge|order|purchase|subscription|payment)\b[^.!?\n]{0,40}\b(was|has\s+been|have\s+been)\s+(made|placed|charged|renewed|processed|approved)\b/i.test(t),
    },
    {
      points: 2,
      title: "Offers a refund you didn't expect",
      explain: "This is a common way to get your bank information.",
      test: (t) => /\b(refund|overpaid|overpayment|you\s+are\s+owed|reimbursement|rebate)\b/i.test(t),
    },
    {
      points: 3,
      title: "Says it's family on a \"new number\"",
      explain: "Call that person on the number you already have.",
      test: (t) => /\b(new\s+(phone|number|cell)|lost\s+my\s+phone|broke\s+my\s+phone|this\s+is\s+my\s+new\s+number|my\s+phone\s+(broke|died|is\s+broken))\b/i.test(t),
    },
    {
      points: 3,
      title: "Asks you to keep it a secret",
      explain: "Scammers don't want your family to stop them.",
      test: (t) => /\b(don'?t|do\s+not)\s+tell\s+(mom|dad|my\s+(mom|dad|parents)|anyone|anybody|the\s+family|your\s+family)\b|\bkeep\s+(this|it)\s+(a\s+)?(secret|between\s+us|quiet|private)\b/i.test(t),
    },
    {
      points: 3,
      title: "Asks you to send money through an app",
      explain: "Money sent this way is very hard to get back.",
      test: (t) => /\b(zelle|cash\s*app|venmo|paypal)\b/i.test(t) && /\b(send|pay|transfer)\b/i.test(t),
    },
    {
      points: 2,
      title: "Wants to move the chat to another app",
      explain: "Scammers do this so they're harder to catch.",
      test: (t) => /\b(whatsapp|telegram|signal\s+app|(text|message|contact)\s+me\s+on)\b/i.test(t),
    },
    {
      points: 2,
      title: "Promises easy money or a job",
      explain: "Surprise job offers are often scams.",
      test: (t) => /\b(work\s+from\s+home|easy\s+money|earn\s+\$?\d+|guaranteed\s+(return|profit|income)|double\s+your\s+money|investment\s+opportunit\w+|trading\s+(platform|signals?)|part-?time\s+job|remote\s+job\s+offer|recruiter)\b/i.test(t),
    },
    {
      points: 3,
      title: "Tells you to reply \"Y\" or copy a link",
      explain: "This is a trick to get you to open a bad link.",
      // Real appointment reminders also say "reply Y", so that only counts next to a link.
      test: (t) => (/\breply\s+["“'‘]?y["”'’]?(\s|$|[.,!])/i.test(t) && (/\blink\b/i.test(t) || findLinks(t).length > 0)) || /\b(copy|reopen|re-open)\s+(the\s+|this\s+)?link\b|\bopen\s+(it|the\s+link)\s+in\s+(your|the)\s+browser\b/i.test(t),
    },
    {
      points: 1,
      title: "Asks for money",
      explain: "Call and check before you send anything.",
      test: (t) => /\$\s?\d|\b\d+\s?(dollars|usd)\b/i.test(t) && /\b(pay|send|fee|owe|due|deposit|charge)\b/i.test(t),
    },
    {
      points: 1,
      title: "Gives you a number to call",
      explain: "Don't call it. Use the number on your card or bill.",
      test: (t) =>
        /\b(call|contact)\b[^.!?\n]{0,25}\b(us|our|this\s+number|the\s+number|immediately|now|support|helpline|hotline)\b/i.test(t) &&
        /\(?\b\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/.test(t),
    },
    {
      points: 1,
      title: "Doesn't use your name",
      explain: "They may not know who you are.",
      test: (t) => /\bdear\s+(customer|user|member|client|valued|sir|madam|account\s+holder)\b/i.test(t),
    },
  ];

  // Only counts if there are already other warning signs (real companies text too).
  const IMPERSONATION = /\b(irs|social\s+security|ssa|medicare|fbi|usps|postal\s+service|ups|fedex|dhl|amazon|apple|icloud|microsoft|windows|netflix|paypal|wells\s+fargo|chase|bank\s+of\s+america|capital\s+one|citi(bank)?|venmo|zelle|cash\s+app|walmart|costco|geek\s+squad|norton|mcafee|dmv)\b/i;

  // ---------- LINKS ----------
  const OFFICIAL = {
    usps: ["usps.com"],
    ups: ["ups.com"],
    fedex: ["fedex.com"],
    dhl: ["dhl.com"],
    amazon: ["amazon.com", "amzn.to", "a.co"],
    apple: ["apple.com", "icloud.com"],
    icloud: ["icloud.com", "apple.com"],
    paypal: ["paypal.com", "paypal.me"],
    irs: ["irs.gov"],
    ssa: ["ssa.gov"],
    medicare: ["medicare.gov"],
    netflix: ["netflix.com"],
    microsoft: ["microsoft.com", "live.com", "outlook.com", "office.com"],
    chase: ["chase.com"],
    wellsfargo: ["wellsfargo.com"],
    bankofamerica: ["bankofamerica.com", "bofa.com"],
    bofa: ["bofa.com", "bankofamerica.com"],
    capitalone: ["capitalone.com"],
    venmo: ["venmo.com"],
    zelle: ["zellepay.com"],
    cashapp: ["cash.app"],
    walmart: ["walmart.com"],
    costco: ["costco.com"],
    google: ["google.com", "g.co"],
    facebook: ["facebook.com", "fb.com"],
    geeksquad: ["geeksquad.com", "bestbuy.com"],
    norton: ["norton.com"],
    mcafee: ["mcafee.com"],
  };
  const SCAM_SUFFIX = /^(help|support|deliver|delivery|redeliver|redelivery|track|tracking|pay|payment|service|services|secure|security|verify|login|account|care|post|parcel|package|info|online|update|center|team|alert|alerts|notice|refund)/;

  const SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "shorturl.at", "tiny.cc",
    "ow.ly", "t.ly", "s.id", "rebrand.ly", "buff.ly", "goo.gl", "shorturl.com", "bl.ink", "short.io",
  ]);
  const RISKY_TLDS = new Set([
    "xyz", "top", "click", "info", "live", "shop", "icu", "buzz", "tk", "ml", "ga", "cf", "gq", "pw",
    "cc", "vip", "sbs", "cfd", "bond", "rest", "cyou", "monster", "ru", "cn", "su", "win", "loan",
    "work", "support", "online", "site", "lat", "help", "services",
  ]);
  const TWO_PART_SUFFIX = /^(co|com|org|gov|net|ac|edu)$/;

  function findLinks(text) {
    const links = [];
    const re = /(?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:\/[^\s<>"']*)?/gi;
    let m;
    while ((m = re.exec(text)) !== null) {
      const before = text[m.index - 1];
      if (before === "@") continue; // part of an email address
      const raw = m[0].replace(/[).,!?]+$/, "");
      const hostAsTyped = raw.replace(/^https?:\/\//i, "").split(/[/:?#]/)[0].replace(/^www\./i, "");
      const host = hostAsTyped.toLowerCase();
      if (!/[a-z]/.test(host.split(".").pop())) continue;
      // A capital "I" is a common way to fake a lowercase "l" (appIe.com).
      const hostIasL = hostAsTyped.replace(/I/g, "l").toLowerCase();
      links.push({ raw, host, hostIasL, ip: false });
    }
    const ipRe = /(?:https?:\/\/)?\b\d{1,3}(?:\.\d{1,3}){3}\b(?:\/[^\s]*)?/g;
    while ((m = ipRe.exec(text)) !== null) {
      links.push({ raw: m[0], host: m[0].replace(/^https?:\/\//i, "").split("/")[0], ip: true });
    }
    return links;
  }

  function registrableDomain(host) {
    const parts = host.split(".");
    if (parts.length >= 3 && TWO_PART_SUFFIX.test(parts[parts.length - 2]) && parts[parts.length - 1].length === 2) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }

  function normalizeLookalike(s) {
    return s
      .replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a")
      .replace(/5/g, "s").replace(/7/g, "t").replace(/rn/g, "m").replace(/vv/g, "w");
  }

  function lookalikeBrand(host) {
    const reg = registrableDomain(host);
    const labels = host.split(/[.-]/).map(normalizeLookalike);
    for (const brand of Object.keys(OFFICIAL)) {
      const official = OFFICIAL[brand];
      const isOfficial = official.some((d) => reg === d || host === d || host.endsWith("." + d));
      if (isOfficial) continue;
      const hit = labels.some((label) => {
        if (label === brand) return true;
        if (brand.length <= 4) return label.startsWith(brand) && SCAM_SUFFIX.test(label.slice(brand.length));
        return label.includes(brand);
      });
      if (hit) return brand;
    }
    return null;
  }

  function checkLinks(text) {
    const reasons = [];
    let points = 0;
    const seen = new Set();
    for (const link of findLinks(text)) {
      if (seen.has(link.host)) continue;
      seen.add(link.host);
      const host = link.host;
      if (link.ip) {
        points += 3;
        reasons.push({ title: "Link is just numbers", explain: "Real companies use their name in links." });
        continue;
      }
      const brand = lookalikeBrand(host) || (link.hostIasL !== host ? lookalikeBrand(link.hostIasL) : null);
      if (brand) {
        points += 4;
        reasons.push({
          title: "Fake look-alike website",
          explain: `"${host}" is not the real website. The real one is ${OFFICIAL[brand][0]}.`,
        });
      }
      if (SHORTENERS.has(host)) {
        points += 2;
        reasons.push({ title: "Shortened link", explain: "This link hides where it really goes." });
      }
      const tld = host.split(".").pop();
      if (RISKY_TLDS.has(tld)) {
        points += 2;
        reasons.push({ title: "Risky web address", explain: `Scammers often use addresses ending in ".${tld}".` });
      }
      if (/(^|\.)xn--/.test(host)) {
        points += 3;
        reasons.push({ title: "Disguised web address", explain: "It uses odd letters to look like a different website." });
      }
      if (/toll|e-?zpass|fastrak/.test(host) && !/\.gov$/.test(host)) {
        points += 2;
        reasons.push({ title: "Toll-payment link in a text", explain: "Don't pay a toll from a text." });
      }
      const mainLabel = registrableDomain(host).split(".")[0];
      if (!brand && ((mainLabel.match(/-/g) || []).length >= 2 || (mainLabel.match(/\d/g) || []).length >= 3)) {
        points += 1;
        reasons.push({ title: "Strange web address", explain: "Real companies rarely use this many dashes or numbers." });
      }
      if (/@/.test(link.raw)) {
        points += 3;
        reasons.push({ title: "Tricky link", explain: "This link hides where it really goes." });
      }
    }
    return { points, reasons, count: seen.size };
  }

  function analyzeMessage(input) {
    const text = String(input || "").replace(/\s+/g, " ").trim();
    if (!text) return { level: "empty", reasons: [], score: 0 };

    const reasons = [];
    let hard = false;
    for (const rule of HARD_RULES) {
      if (rule.test(text)) {
        hard = true;
        reasons.push({ title: rule.title, explain: rule.explain, hard: true });
      }
    }

    let score = 0;
    for (const w of WARNINGS) {
      if (w.test(text)) {
        score += w.points;
        reasons.push({ title: w.title, explain: w.explain });
      }
    }

    const links = checkLinks(text);
    score += links.points;
    reasons.push(...links.reasons);

    // Extra signs that only matter when something else already looks wrong.
    if (score >= 2 || hard) {
      const who = text.match(IMPERSONATION);
      if (who) {
        score += 1;
        reasons.push({
          title: `Claims to be from ${who[0].toUpperCase() === who[0] ? who[0] : who[0][0].toUpperCase() + who[0].slice(1)}`,
          explain: "Scammers pretend to be companies you know.",
        });
      }
      if (links.count > 0) {
        score += 1;
        reasons.push({ title: "Has a link", explain: "Don't tap it." });
      }
    }

    let level = "none";
    if (hard || score >= 6) level = "scam";
    else if (score >= 2) level = "careful";

    // Hard rules first, then the rest.
    reasons.sort((a, b) => (b.hard ? 1 : 0) - (a.hard ? 1 : 0));
    return { level, reasons, score };
  }

  global.ScamRules = { analyzeMessage };
})(typeof window !== "undefined" ? window : globalThis);

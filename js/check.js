/* Ask Before You Answer: checker page behavior. Runs only in this browser. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const form = $("check-form");
  const box = $("message");
  const resultEl = $("result");

  const VERDICT = {
    scam: {
      heading: "This looks like a SCAM",
      todo: ["Do not reply.", "Do not tap any links.", "Do not call any numbers in it.", "Delete it."],
    },
    careful: {
      heading: "Be careful",
      todo: ["Do not tap any links.", "Do not call any numbers in it.", "Is it about a bill or account? Call the number on your card or bill."],
    },
    none: {
      heading: "No warning signs found",
      todo: ["It could still be a scam.", "Does it ask for money or personal information? Ask family first."],
    },
  };

  // Each answer has its own shape as well as its own color.
  const ICONS = {
    scam: '<path d="M15 3h18l12 12v18L33 45H15L3 33V15z" fill="#fff"/><path d="M24 12v15M24 34v2" stroke="#b3201a" stroke-width="5" stroke-linecap="round"/>',
    careful: '<path d="M24 5 45 42H3z" fill="#fff" stroke="#fff" stroke-width="4" stroke-linejoin="round"/><path d="M24 18v11M24 35.5v1" stroke="#8a5200" stroke-width="5" stroke-linecap="round"/>',
    none: '<circle cx="24" cy="24" r="21" fill="#fff"/><path d="M24 22v13M24 13v1" stroke="#1b6b3c" stroke-width="5" stroke-linecap="round"/>',
  };

  const EXAMPLES = [
    {
      label: "Package text",
      text: "USPS: Your package could not be delivered due to an incomplete address. Please update your information within 24 hours: https://usps-redelivery.top/track",
    },
    {
      label: "Unpaid toll",
      text: "Final notice: You have an unpaid toll balance of $6.99. Pay now to avoid a $50 late fee: ezpass-tollservices.com/pay",
    },
    {
      label: "Grandchild call",
      text: "Grandma it's me. I was in a car accident and I'm in jail. I need $2,000 for bail right away. Please don't tell mom.",
    },
    {
      label: "Account locked",
      text: "Wells Fargo Alert: Unusual sign-in activity detected. Your account has been locked. Verify your identity now: bit.ly/3xWfLock",
    },
    {
      label: "Real bank code",
      text: "Your Chase verification code is 482913. Don't share this code with anyone. Chase will never call to ask for it.",
    },
    {
      label: "Real pharmacy text",
      text: "Walgreens: Your prescription is ready for pickup at the store on Division St. Reply STOP to opt out.",
    },
  ];

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = text;
    return node;
  }

  function render(result) {
    resultEl.innerHTML = "";
    if (result.level === "empty") {
      const p = el("p", "hint", "Paste or type a message above first, then tap Check it.");
      resultEl.appendChild(p);
      return;
    }
    const v = VERDICT[result.level];
    const card = el("section", "result " + result.level);
    const heading = el("h2");
    heading.innerHTML = '<svg class="icon" viewBox="0 0 48 48" aria-hidden="true">' + ICONS[result.level] + "</svg>";
    heading.appendChild(el("span", null, v.heading));
    card.appendChild(heading);
    const body = el("div", "body");
    card.appendChild(body);
    body.appendChild(el("h3", null, "What to do now"));
    const steps = el("ul", "do");
    for (const step of v.todo) steps.appendChild(el("li", null, step));
    body.appendChild(steps);

    if (result.reasons.length) {
      body.appendChild(el("h3", null, "Why"));
      const ul = el("ul");
      for (const r of result.reasons) {
        const li = el("li");
        li.appendChild(el("strong", null, r.title));
        li.appendChild(document.createTextNode(r.explain));
        ul.appendChild(li);
      }
      body.appendChild(ul);
    }
    resultEl.appendChild(card);
    card.setAttribute("tabindex", "-1");
    card.focus({ preventScroll: true });
    card.scrollIntoView({ behavior: "smooth", block: "start" });
    renderFamily();
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    render(window.ScamRules.analyzeMessage(box.value));
  });

  $("clear").addEventListener("click", () => {
    box.value = "";
    resultEl.innerHTML = "";
    box.focus();
  });

  // ----- Family contact (saved only in this browser) -----
  const KEY = "abya-contact";

  function getContact() {
    try {
      return JSON.parse(localStorage.getItem(KEY)) || null;
    } catch (_) {
      return null;
    }
  }

  function renderFamily() {
    const wrap = $("family-buttons");
    const hint = $("family-hint");
    wrap.innerHTML = "";
    const c = getContact();
    if (!c || !c.phone) {
      hint.textContent = "Tip: set up a family contact below so she can call or text them with one tap.";
      return;
    }
    hint.textContent = "";
    const name = c.name || "family";
    const call = el("a", "btn", "Call " + name);
    call.href = "tel:" + c.phone;
    const msg = box.value.trim();
    const body = "Can you check this message for me?" + (msg ? "\n\n" + msg.slice(0, 600) : "");
    const text = el("a", "btn secondary", "Text " + name);
    text.href = "sms:" + c.phone + "?&body=" + encodeURIComponent(body);
    wrap.append(call, text);
  }

  const nameInput = $("contact-name");
  const phoneInput = $("contact-phone");
  const existing = getContact();
  if (existing) {
    nameInput.value = existing.name || "";
    phoneInput.value = existing.phone || "";
  }

  $("save-contact").addEventListener("click", () => {
    const phone = phoneInput.value.replace(/[^\d+]/g, "");
    const name = nameInput.value.trim().slice(0, 40);
    if (phone.replace(/\D/g, "").length < 7) {
      $("saved-note").textContent = " Please enter a full phone number.";
      return;
    }
    localStorage.setItem(KEY, JSON.stringify({ name, phone }));
    $("saved-note").textContent = " Saved on this phone.";
    renderFamily();
  });

  box.addEventListener("input", () => {
    if (getContact()) renderFamily();
  });

  // ----- Bigger text toggle (remembered) -----
  const sizeBtn = $("text-size");
  function applySize(big) {
    document.documentElement.classList.toggle("big", big);
    sizeBtn.setAttribute("aria-pressed", String(big));
    sizeBtn.textContent = big ? "Normal text" : "Bigger text";
  }
  applySize(localStorage.getItem("abya-big") === "1");
  sizeBtn.addEventListener("click", () => {
    const big = !document.documentElement.classList.contains("big");
    localStorage.setItem("abya-big", big ? "1" : "0");
    applySize(big);
  });

  // ----- Examples -----
  const exWrap = $("examples");
  for (const ex of EXAMPLES) {
    const b = el("button", "small-btn", ex.label);
    b.type = "button";
    b.addEventListener("click", () => {
      box.value = ex.text;
      render(window.ScamRules.analyzeMessage(ex.text));
    });
    exWrap.appendChild(b);
  }

  // ----- Presenting: opened from presentation.html -----
  // Puts a sample text in the box and adds a button back to the slides.
  if (location.hash === "#present") {
    box.value = EXAMPLES[0].text;
    const back = el("a", "small-btn", "Back to slides");
    back.href = "presentation.html";
    sizeBtn.before(back);
    sizeBtn.hidden = true;
    document.documentElement.classList.add("presenting");
  }

  renderFamily();
})();

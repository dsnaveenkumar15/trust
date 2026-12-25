"use strict";
(function () {
  const NAMES = {"name-collision": "Very common tool name", "tool-shadowing": "Changes another tool", "encoded-blob": "Encoded text"};
  const ORDER = ["critical", "high", "medium", "low"];

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  }
  const upper = function (s) { return s.charAt(0).toUpperCase() + s.slice(1); };
  const count = function (n, word) { return n + " " + word + (n === 1 ? "" : "s"); };

  /* One line per finding; the proof opens under it. The first one is open. */
  function renderFindings(target, findings) {
    target.replaceChildren();
    if (!findings.length) target.append(el("p", "Nothing in these tool descriptions matches a rule."));
    findings.forEach(function (f, i) {
      const box = el("details"), head = el("summary"), why = el("div", undefined, "why");
      box.open = i === 0;
      head.append(el("span", upper(f.severity), "sv sv-" + f.severity), el("span", NAMES[f.rule] || upper(f.rule.replace(/-/g, " "))), el("code", f.tool || ""));
      why.append(el("p", upper(f.message.replace(/^Tool '[^']*' /, ""))));
      if (f.quote) why.append(el("pre", f.quote, "quote"));
      if (f.explanation) why.append(el("p", "Reviewer note: " + f.explanation));
      box.append(head, why);
      target.append(box);
    });
  }

  function summary(data) {
    const head = el("div", undefined, "res-h"), counts = el("div", undefined, "counts");
    ORDER.forEach(function (s) {
      const n = data.findings.filter(function (f) { return f.severity === s; }).length;
      if (n) counts.append(el("span", n + " " + s, "sv sv-" + s));
    });
    if (!data.findings.length) counts.append(el("span", "Clean", "sv sv-ok"));
    head.append(el("h2", data.findings.length ? count(data.findings.length, "finding") : "No findings"), counts, el("p", count(data.tools, "tool") + " checked", "n"));
    return head;
  }
  globalThis.atlasRenderFindings = renderFindings;   // shared with trust-byok.js

  const form = document.getElementById("check-form");
  const out = document.getElementById("check-result");
  if (!form) return;

  let asked = 0;                                      // an answer that comes back late must not replace a newer result
  function show(data) {
    const list = el("div");
    renderFindings(list, data.findings);
    out.replaceChildren(summary(data), list);
  }
  globalThis.trustShowResult = function (data) {      // trust-samples.js: a sample's findings, or null when the text changed
    asked += 1;
    if (data) show(data);
    else out.replaceChildren(el("p", "Press Check now to see the findings."));
  };

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    const mine = asked += 1;
    out.replaceChildren(el("p", "Checking…"));
    const manifest = form.manifest.value;
    const ask = function (explain) {
      return fetch("/api/check", {
        method: "POST",
        headers: {"content-type": "application/json"},
        body: JSON.stringify({manifest: manifest, explain: explain}),
      });
    };
    let response, data;
    try {
      response = await ask(false);
      data = await response.json().catch(function () { return {}; });
    } catch (err) {
      if (mine === asked) out.replaceChildren(el("p", "The check could not be reached. Check your connection and try again."));
      return;
    }
    if (mine !== asked) return;
    if (!response.ok) {
      out.replaceChildren(el("p", typeof data.detail === "string" ? data.detail : "Check failed (" + response.status + ")"));
      return;
    }
    show(data);
    if (!data.findings.length) return;
    // The rules answer at once; the small local model that words them can take half a minute, so it comes after.
    const note = el("p", "A small local model is writing this in plain words…", "note");
    out.append(note);
    const words = await ask(true).then(function (r) { return r.ok ? r.json() : {}; }).catch(function () { return {}; });
    if (words.explanation) note.textContent = "In plain words: " + words.explanation;
    else note.remove();
  });
})();

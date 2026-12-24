"use strict";
(function () {
  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  }

  function renderFindings(target, findings) {
    target.replaceChildren();
    if (!findings.length) {
      target.append(el("p", "No findings."));
      return;
    }
    for (const f of findings) {
      const box = el("div", undefined, "finding sev-" + f.severity);
      box.append(el("p", "[" + f.severity + "] " + f.rule + (f.tool ? " · tool " + f.tool : ""), "mono"));
      box.append(el("p", f.message));
      if (f.quote) {
        box.append(el("p", f.file + ":" + f.line, "mono muted"));
        const pre = el("pre");
        pre.append(el("code", f.quote));
        box.append(pre);
      }
      if (f.explanation) box.append(el("p", "Reviewer note: " + f.explanation, "muted"));
      target.append(box);
    }
  }
  window.atlasRenderFindings = renderFindings;   // shared with trust-byok.js

  const form = document.getElementById("check-form");
  const out = document.getElementById("check-result");
  if (!form) return;
  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    out.replaceChildren(el("p", "Checking…", "muted"));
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
      out.replaceChildren(el("p", "The check could not be reached. Check your connection and try again."));
      return;
    }
    if (!response.ok) {
      out.replaceChildren(el("p", typeof data.detail === "string" ? data.detail : "Check failed (" + response.status + ")"));
      return;
    }
    const list = el("div");
    renderFindings(list, data.findings);
    out.replaceChildren(el("p", data.tools + " tool(s) checked, " + data.findings.length + " finding(s)."), list);
    if (!data.findings.length) return;
    // The rules answer at once; the small local model that words them can take half a minute, so it comes after.
    const note = el("p", "A small local model is writing this in plain words…", "muted");
    out.append(note);
    const words = await ask(true).then(function (r) { return r.ok ? r.json() : {}; }).catch(function () { return {}; });
    if (words.explanation) note.textContent = "In plain words: " + words.explanation;
    else note.remove();
  });
})();

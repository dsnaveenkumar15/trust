/* "Try a sample" on the Trust forms: one click fills the form and says what to expect. It never submits; in the quick
   check the page already holds each sample's findings. A link with
   ?sample=<key> fills the form on load, so a sample can move from the quick check to the attack test. */
"use strict";
(function () {
  const box = document.querySelector(".samples");
  const form = box && box.closest("form");
  if (!form) return;
  const text = form.querySelector("textarea");
  const expect = box.querySelector(".samples-expect");
  const next = box.querySelector(".samples-next");
  const buttons = Array.from(box.querySelectorAll(".sample"));

  function mark(chosen) {
    buttons.forEach(function (b) { b.setAttribute("aria-pressed", String(b === chosen)); });
    expect.textContent = chosen ? chosen.dataset.expect : "";
    if (next) {
      next.hidden = !chosen;
      if (chosen) next.querySelector("a").href = "/check?mode=redteam&sample=" + encodeURIComponent(chosen.dataset.key);
    }
  }

  function show(result) {
    if (globalThis.trustShowResult) globalThis.trustShowResult(result);
  }

  function fill(button) {
    const kind = form.querySelector('input[name=kind][value="' + button.dataset.kind + '"]');
    if (kind && !kind.checked) {
      kind.checked = true;
      kind.dispatchEvent(new Event("change", {bubbles: true}));
    }
    text.value = button.dataset.text;
    if (form.elements.code) {                       // the AI review: these samples have no source file
      form.elements.code.value = "";
      form.elements.filename.value = "server.py";
    }
    const old = document.querySelector("#check-result, #byok-result");
    if (old) old.replaceChildren();                 // a result of the last input must not look like this sample's
    mark(button);
    if (button.dataset.result) show(JSON.parse(button.dataset.result));
  }

  buttons.forEach(function (b) { b.addEventListener("click", function () { fill(b); }); });
  text.addEventListener("input", function () {
    mark(null);
    show(null);
  });
  form.addEventListener("change", function (e) { if (e.target.name === "kind") mark(null); });
  const wanted = new URLSearchParams(location.search).get("sample");
  const first = buttons.find(function (b) { return b.dataset.key === wanted; });
  if (first) {
    const more = first.closest("details");
    if (more) more.open = true;
    fill(first);
    return;
  }
  const start = buttons.find(function (b) { return b.dataset.first; });
  if (start && !text.value) {                         // the first page opens with a full example, without the extra line
    fill(start);
    expect.textContent = "";
    if (next) next.hidden = true;
  }
})();

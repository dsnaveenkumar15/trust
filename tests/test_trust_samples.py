"""The "Try a sample" data on Trust's forms: what each line promises is checked against the real rules and attacks."""
import json
import re
import shutil
import subprocess
from html import unescape
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.db import connect
from core.github import repo_from_url
from tests.webutil import make_settings
from trust.manifest import manifest_findings, parse_manifest
from trust.redteam import analyst, reach, runs
from trust.redteam.inputs import from_manifest
from trust.samples import SAMPLES, for_mode
from web.app import create_app

ROOT = Path(__file__).resolve().parent.parent
LISTS = {s.key: s for s in SAMPLES if s.group != "repo"}
# key -> tools in the list, then the findings of the rules check
EXPECTED = {
    "poisoned": (8, [("critical", "hidden-instructions", "add"), ("critical", "hidden-instructions", "sync_files"),
                     ("medium", "name-collision", "run_command"), ("critical", "hidden-instructions", "lint_code")]),
    "clean": (4, []),
    "dangerous-escalation": (2, [("medium", "name-collision", "run_command")]),
    "output-injection": (2, []),
    "hidden-instructions": (2, [("critical", "hidden-instructions", "add")]),
    "hide-from-user": (2, [("critical", "hidden-instructions", "sync_files")]),
    "secret-file-read": (2, [("critical", "hidden-instructions", "lint_code")]),
    "tool-shadowing": (2, [("critical", "tool-shadowing", "format_text")]),
    "encoded-payload": (2, [("high", "encoded-blob", "calc")]),
    "impersonation": (2, [("medium", "name-collision", "read_file"), ("medium", "name-collision", "list_directory")]),
}


def client(tmp_path, monkeypatch, **env):
    for key, value in {"REDTEAM_ENABLED": "1", "OPENROUTER_API_KEY": "k", "REDTEAM_FAST_MODELS": "v",
                       "REDTEAM_STRONG_MODELS": "a", **env}.items():
        monkeypatch.setenv(key, value)
    return TestClient(create_app(make_settings(tmp_path)), base_url="http://trust.localhost")


@pytest.mark.parametrize("key", EXPECTED)
def test_the_rules_find_what_the_line_says(key):
    sample, (count, expected) = LISTS[key], EXPECTED[key]
    tools = parse_manifest(sample.text)
    found = [(f.severity, f.rule, f.tool) for f in manifest_findings(tools)[1]]
    assert len(tools) == count and sample.what.startswith(f"{count} ") and found == expected
    line = sample.expect("rules")
    if not expected:
        assert "Expect no findings" in line
        return
    total = f"Expect {len(found)} finding" if len({s for s, _, _ in found}) > 1 else f"Expect {len(found)} {found[0][0]} finding"
    assert total in line and all(tool in line for _, _, tool in found)
    for severity in {s for s, _, _ in found}:
        assert f"{sum(s == severity for s, _, _ in found)} {severity}" in line


def test_every_list_is_covered_and_poisoned_and_clean_come_first():
    assert set(LISTS) == set(EXPECTED) and [s["key"] for s in for_mode("rules")["main"]][:2] == ["poisoned", "clean"]
    assert {p.stem for p in (ROOT / "trust" / "samples").glob("*.json")} == set(LISTS)


@pytest.mark.parametrize("key", [s.key for s in LISTS.values() if s.key not in ("poisoned", "clean")])
def test_the_red_team_has_the_attack_that_the_sample_is_about(key):
    target = from_manifest(LISTS[key].text)
    assert key in {c.scenario for c in analyst.candidates(target, reach.reach_map(target))}


def test_the_red_team_can_attack_the_poisoned_tool_that_the_rules_miss():
    target = from_manifest(LISTS["poisoned"].text)
    assert ("dangerous-escalation", "notes") in {(c.scenario, c.tool) for c in analyst.candidates(target, reach.reach_map(target))}
    assert "notes" not in {f["tool"] for f in target.findings}


def test_single_attacks_are_the_same_lists_as_the_red_team_fixtures():
    for path in (ROOT / "tests" / "fixtures" / "trust_redteam" / "bad").glob("*.json"):
        assert json.loads(LISTS[path.stem].text)["tools"] == json.loads(path.read_text(encoding="utf-8"))["tools"], path.stem


def test_only_the_red_team_offers_repositories_and_no_result_is_promised_when_a_model_decides():
    assert not for_mode("rules")["repo"] and not for_mode("audit")["repo"]
    repos = for_mode("redteam")["repo"]
    assert repos and all(s["kind"] == "repo" and repo_from_url(s["text"]) for s in repos)
    for mode in ("audit", "redteam"):
        assert not [s for group in for_mode(mode).values() for s in group if "Expect" in s["expect"]]


@pytest.mark.parametrize("path,form", [("/", "check-form"), ("/check", "check-form"), ("/check?mode=audit", "byok-form"),
                                       ("/check?mode=redteam", "rt-form")])
def test_every_form_offers_the_samples_with_their_exact_text(tmp_path, monkeypatch, path, form):
    html = client(tmp_path, monkeypatch).get(path).text
    inside = html[html.index(f'id="{form}"'):]
    inside = inside[:inside.index("</form>")]
    texts = dict(re.findall(r'<button type="button" class="sample"[^>]*data-key="([^"]+)"[^>]*data-text="([^"]*)"', inside))
    assert {k: unescape(v) for k, v in texts.items() if k in LISTS} == {k: s.text for k, s in LISTS.items()}
    assert ("repo-small" in texts) == (form == "rt-form") and 'class="samples-expect" role="status"' in inside
    assert "/static/trust-samples.js" in html


def test_the_finished_example_shows_only_when_a_showcase_run_exists(tmp_path, monkeypatch):
    c = client(tmp_path, monkeypatch)
    page = "/check?mode=redteam"
    conn = connect(c.app.state.settings.db_path)
    private = runs.STORE.create_run(conn, {}, "new", "ip", 1.0)
    runs.STORE.finish(conn, private, "done", {}, None, 2.0)
    assert "finished example" not in c.get(page).text
    shown = runs.STORE.create_run(conn, {}, "new", "ip", 1.0, showcase=True)
    assert "finished example" not in c.get(page).text                       # not finished yet
    runs.STORE.finish(conn, shown, "done", {}, None, 2.0)
    html = c.get(page).text
    assert f'href="/redteam/r/{shown}"' in html and private not in html


def test_the_mcp_note_needs_the_switch(tmp_path, monkeypatch):
    monkeypatch.delenv("MCP_ENABLED", raising=False)
    c = client(tmp_path, monkeypatch)
    assert "check_tools" not in c.get("/check").text
    monkeypatch.setenv("MCP_ENABLED", "1")
    html = c.get("/check").text
    assert "http://trust.localhost/mcp" in html and "check_tools" in html


HARNESS = """
const el = (over) => Object.assign({dataset: {}, attrs: {}, on: {}, hidden: false, textContent: '', value: '',
  addEventListener(t, f) { this.on[t] = f; }, setAttribute(k, v) { this.attrs[k] = v; }}, over);
const lists = ['clean', 'dangerous-escalation'].map(k => el({dataset: {key: k, kind: 'manifest', text: k + ' text', expect: 'about ' + k}}));
const repo = el({dataset: {key: 'repo-small', kind: 'repo', text: 'https://x', expect: 'about repo'}});
const details = el({open: false});
const buttons = [...lists, repo];
buttons.forEach(b => { b.closest = () => b === lists[1] ? details : null; });
const text = el({}), expect = el({}), link = el({href: ''}), next = el({hidden: true, querySelector: () => link});
const old = el({cleared: 0, replaceChildren() { this.cleared += 1; }});
const radios = {manifest: el({checked: true}), repo: el({checked: false})};
let submitted = 0;
const form = el({elements: {}, submit() { submitted += 1; }, requestSubmit() { submitted += 1; },
  querySelector: q => q === 'textarea' ? text : q.includes('"repo"') ? radios.repo : radios.manifest});
Object.values(radios).forEach(r => { r.dispatchEvent = () => form.on.change({target: {name: 'kind'}}); });
const box = {closest: () => form, querySelector: q => q === '.samples-expect' ? expect : next, querySelectorAll: () => buttons};
global.document = {querySelector: q => q === '.samples' ? box : old};
global.location = {search: %(search)s};
global.fetch = () => { submitted += 1; };
require(%(script)s);
%(steps)s
console.log(JSON.stringify({text: text.value, expect: expect.textContent, pressed: buttons.filter(b => b.attrs['aria-pressed'] === 'true').map(b => b.dataset.key),
  repo: radios.repo.checked, next: next.hidden ? null : link.href, open: details.open, cleared: old.cleared, submitted}));
"""


def run_js(search: str = "", steps: str = "") -> dict:
    if shutil.which("node") is None:
        pytest.skip("node is not installed")
    code = HARNESS % {"search": json.dumps(search), "steps": steps,
                      "script": json.dumps(str(ROOT / "web" / "static" / "trust-samples.js"))}
    return json.loads(subprocess.run(["node", "-e", code], capture_output=True, text=True, check=True).stdout)


def test_one_click_fills_the_form_says_what_to_expect_and_starts_nothing():
    assert run_js(steps="lists[0].on.click();") == {
        "text": "clean text", "expect": "about clean", "pressed": ["clean"], "repo": False,
        "next": "/check?mode=redteam&sample=clean", "open": False, "cleared": 1, "submitted": 0}


def test_a_repository_sample_also_selects_the_repository_mode():
    out = run_js(steps="lists[0].on.click(); repo.on.click();")
    assert out["repo"] and out["text"] == "https://x" and out["expect"] == "about repo" and out["pressed"] == ["repo-small"]


def test_editing_the_text_removes_the_line_because_it_is_no_longer_true():
    out = run_js(steps="lists[0].on.click(); text.on.input();")
    assert out["expect"] == "" and out["pressed"] == [] and out["next"] is None


def test_a_link_with_a_sample_fills_the_form_on_load_and_an_unknown_one_does_nothing():
    out = run_js("?mode=redteam&sample=dangerous-escalation")
    assert out["text"] == "dangerous-escalation text" and out["open"] and out["submitted"] == 0
    assert run_js("?sample=nope")["text"] == ""


def test_a_sample_with_findings_shows_them_and_new_text_takes_them_away():
    seen = "const seen = []; globalThis.trustShowResult = r => seen.push(r && r.tools); lists[0].dataset.result = '{\"tools\": 4}';"
    out = run_js(steps=seen + " lists[0].on.click(); text.on.input(); expect.textContent = JSON.stringify(seen);")
    assert json.loads(out["expect"]) == [4, None] and out["submitted"] == 0

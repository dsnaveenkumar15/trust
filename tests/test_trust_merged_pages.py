"""Check a server and Red Team are one page, "Test a server", with a switch between three ways to test."""
import re

import pytest
from fastapi.testclient import TestClient

from tests.trust_redteam_fakes import FakeModel, leaky
from tests.webutil import make_settings
from web.app import create_app

ON = {"REDTEAM_ENABLED": "1", "OPENROUTER_API_KEY": "k", "REDTEAM_FAST_MODELS": "v", "REDTEAM_STRONG_MODELS": "a"}


@pytest.fixture
def c(tmp_path, monkeypatch):
    for k, v in ON.items():
        monkeypatch.setenv(k, v)
    a = create_app(make_settings(tmp_path))
    a.state.redteam_factory = lambda name: FakeModel(analyst=[RuntimeError("x")], victim=leaky)
    return TestClient(a, base_url="http://trust.localhost")


def menu(html):
    nav = re.search(r'<nav class="subnav".*?</nav>', html, re.S).group(0)
    return re.findall(r'<a href="([^"]+)"( aria-current="page")?>([^<]+)</a>', nav)


def switch(html):
    nav = re.search(r'<nav class="switch".*?</nav>', html, re.S)
    return re.findall(r'<a href="([^"]+)"( aria-current="page")?>([^<]+)</a>', nav.group(0)) if nav else []


def test_the_menu_has_three_entries_and_no_separate_red_team(c):
    assert [(h, label) for h, _, label in menu(c.get("/").text)] == [
        ("/", "Overview"), ("/check", "Test a server"), ("/methodology", "How grades work")]


def test_the_default_mode_is_the_rule_check(c):
    html = c.get("/check").text
    assert 'id="check-form"' in html and 'id="byok-form"' not in html and 'id="rt-form"' not in html


def test_the_switch_marks_the_current_mode(c):
    def current(path):
        return [label for _, here, label in switch(c.get(path).text) if here]
    assert current("/check") == ["Rules check"]
    assert current("/check?mode=audit") == ["AI audit, your key"]
    assert current("/check?mode=redteam") == ["Red team"]
    assert [h for h, _, _ in switch(c.get("/check").text)] == ["/check", "/check?mode=audit", "/check?mode=redteam"]


def test_audit_mode_shows_only_the_audit_form(c):
    html = c.get("/check?mode=audit").text
    assert 'id="byok-form"' in html and 'id="check-form"' not in html and 'id="rt-form"' not in html


def test_red_team_mode_shows_only_the_run_form(c):
    html = c.get("/check?mode=redteam").text
    assert 'id="rt-form"' in html and 'id="check-form"' not in html and 'id="byok-form"' not in html
    assert "/static/trust-redteam.js" in html


def test_an_unknown_mode_falls_back_to_the_rule_check(c):
    html = c.get("/check?mode=nope").text
    assert 'id="check-form"' in html


def test_every_mode_explains_all_three_options(c):
    for path in ("/check", "/check?mode=audit", "/check?mode=redteam"):
        html = c.get(path).text
        for phrase in ("What each option does", "Rules check", "AI audit, your key", "Red team",
                       "no AI model runs", "never sent to this site", "3 runs a day"):
            assert phrase in html, (path, phrase)


def test_the_old_red_team_address_redirects(c):
    r = c.get("/redteam", follow_redirects=False)
    assert r.status_code == 301 and r.headers["location"] == "/check?mode=redteam"


def test_run_pages_keep_their_address_and_belong_to_the_same_menu_entry(c):
    assert c.get("/redteam/r/abc").status_code == 404
    assert 'href="/redteam"' not in c.get("/").text and 'href="/check?mode=redteam"' in c.get("/").text


def test_switched_off_red_team_says_so_inside_the_page(tmp_path, monkeypatch):
    monkeypatch.setenv("REDTEAM_ENABLED", "0")
    cl = TestClient(create_app(make_settings(tmp_path)), base_url="http://trust.localhost")
    html = cl.get("/check?mode=redteam").text
    assert "not taking new runs" in html and 'id="rt-form"' not in html
    assert 'id="check-form"' in cl.get("/check").text


def test_the_page_is_trust_only(c):
    assert TestClient(c.app, base_url="http://radar.localhost").get("/check").status_code == 404

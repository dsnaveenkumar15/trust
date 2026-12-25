import dataclasses
import time

import pytest
from fastapi.testclient import TestClient

from tests.webutil import make_settings
from web.app import create_app

TOKEN = "t" * 40


@pytest.fixture
def app(tmp_path, monkeypatch):
    from core.control import brake
    from tests.trust_redteam_fakes import FakeModel, polite
    for k, v in {"CONTROL_TOKEN": TOKEN, "REDTEAM_ENABLED": "1", "OPENROUTER_API_KEY": "k", "REDTEAM_FAST_MODELS": "v"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(brake, "_fetch", lambda key, client: None)             # no network: the brake reports "unknown"
    a = create_app(make_settings(tmp_path))
    a.state.redteam_factory = lambda name: FakeModel(analyst=[RuntimeError("x")], victim=polite)
    return a


def call(app, method="get", headers=None, host="trust.localhost", **kw):
    c = TestClient(app, base_url=f"http://{host}")
    return getattr(c, method)("/internal/control", headers={"X-Control-Token": TOKEN, **(headers or {})}, **kw)


def test_the_report_lists_agents_limits_usage_and_secret_presence_only(app):
    r = call(app)
    assert r.status_code == 200
    body = r.json()
    agent = next(a for a in body["agents"] if a["prefix"] == "redteam")
    assert agent["effective"]["daily_usd"] == agent["env"]["daily_usd"] and len(agent["days"]) == 30
    assert agent["models"]["victim"] == ["v"]
    assert body["secrets"]["CONTROL_TOKEN"] == "set" and TOKEN not in r.text
    assert set(body) >= {"app", "now", "agents", "batch", "global", "worker", "secrets", "github_token_expires", "changes"}
    assert len(body["batch"]["days"]) == 30 and body["global"]["brake_pct"] == 90 and body["global"]["stop_all"] is False


@pytest.mark.parametrize("headers", [{"X-Control-Token": "wrong"}, {"X-Forwarded-For": "1.2.3.4"}, {"X-Real-IP": "1.2.3.4"},
                                     {"X-Forwarded-Host": "trust.naveenlabs.tech"}])
def test_wrong_token_or_a_proxied_request_is_a_404(app, headers):
    assert call(app, headers=headers).status_code == 404
    assert call(app, "post", headers=headers, json={"key": "global.stop_all", "value": True}).status_code == 404


def test_no_token_configured_means_no_interface(tmp_path, monkeypatch):
    monkeypatch.delenv("CONTROL_TOKEN", raising=False)
    a = create_app(make_settings(tmp_path))
    assert TestClient(a, base_url="http://trust.localhost").get("/internal/control", headers={"X-Control-Token": ""}).status_code == 404


def test_a_change_is_applied_validated_and_recorded(app):
    ok = call(app, "post", json={"key": "redteam.daily_usd", "value": 0.5, "note": "demo"})
    assert ok.status_code == 200 and ok.json()["effective"] == 0.5
    bad = call(app, "post", json={"key": "redteam.daily_usd", "value": 9})
    assert bad.status_code == 400 and "between" in bad.json()["error"]
    assert call(app, "post", json={"key": "redteam.models", "value": 1}).status_code == 400
    body = call(app).json()
    agent = next(a for a in body["agents"] if a["prefix"] == "redteam")
    assert agent["overrides"] == {"daily_usd": 0.5} and agent["effective"]["daily_usd"] == 0.5 and body["changes"][0]["note"] == "demo"
    back = call(app, "post", json={"key": "redteam.daily_usd", "value": None})
    assert back.json()["effective"] == agent["env"]["daily_usd"]


def test_the_agents_own_switch_follows_the_console(app):
    call(app, "post", json={"key": "redteam.enabled", "value": False})
    agent = next(a for a in call(app).json()["agents"] if a["prefix"] == "redteam")
    assert agent["effective"]["enabled"] is False
    call(app, "post", json={"key": "redteam.enabled", "value": None})
    agent = next(a for a in call(app).json()["agents"] if a["prefix"] == "redteam")
    assert agent["effective"]["enabled"] is True


def test_stop_all_refuses_a_visitor_run_and_clearing_restores_it(app):
    body = {"kind": "manifest", "consent": True, "text": '{"tools": [{"name": "a", "description": "b"}]}'}
    visitor = TestClient(app, base_url="http://trust.localhost")
    origin = {"Origin": "http://trust.localhost"}
    call(app, "post", json={"key": "global.stop_all", "value": True, "note": "test"})
    refused = visitor.post("/api/redteam/runs", json=body, headers=origin)
    assert refused.status_code == 503 and "Paused by the owner" in refused.json()["detail"]
    call(app, "post", json={"key": "global.stop_all", "value": None})
    assert visitor.post("/api/redteam/runs", json=body, headers=origin).status_code != 503


def test_the_interface_answers_on_any_planet_host(app):
    assert call(app, host="trust.localhost").status_code == 200


def test_a_non_ascii_token_is_a_404_not_a_server_error(app):
    c = TestClient(app, base_url="http://trust.localhost")
    r = c.get("/internal/control", headers={b"X-Control-Token": "é".encode("latin-1")})
    assert r.status_code == 404


def test_the_report_carries_recent_runs_and_jobs_but_never_visitor_input_or_run_ids(app):
    from core import jobs
    from core.db import connect
    from trust.redteam import runs as rt
    conn, now = connect(app.state.settings.db_path), float(int(time.time()) - 200)
    rt.STORE.ensure_schema(conn)
    rid = rt.STORE.create_run(conn, {"tools": "SECRET-VISITOR-INPUT"}, "paste", "IPHASH-VALUE", now)
    rt.STORE.finish(conn, rid, "done", {"grade": "A"}, None, now + 41.0)
    jobs.enqueue(conn, "trust", "trust.publish", "window-1", {"repo": "SECRET-JOB-PAYLOAD"}, now=now + 100)
    r = call(app)
    body = r.json()
    runs = next(a for a in body["agents"] if a["prefix"] == "redteam")["runs"]
    assert runs[0] == {"at": now, "mode": "paste", "status": "done", "seconds": 41.0, "usd": 0.0, "tokens": 0, "showcase": False}
    job = next(j for j in body["jobs"] if j["type"] == "trust.publish")
    assert job["state"] == "queued" and job["attempts"] == 0 and job["at"] == now + 100 and job["error"] is None
    for leak in ("SECRET-VISITOR-INPUT", "IPHASH-VALUE", "SECRET-JOB-PAYLOAD", rid):
        assert leak not in r.text, leak


def test_a_long_job_error_is_cut_short_in_the_report(app):
    from core import jobs
    from core.db import connect
    conn = connect(app.state.settings.db_path)
    jid = jobs.enqueue(conn, "trust", "trust.audit", "k", {}, now=1_790_000_000.0)
    conn.execute("UPDATE jobs SET state='dead', last_error=? WHERE id=?", ("x" * 500, jid))
    job = next(j for j in call(app).json()["jobs"] if j["type"] == "trust.audit")
    assert job["state"] == "dead" and len(job["error"]) <= 160


# --- the model an agent uses ---------------------------------------------------------------------------------------------

DEEPSEEK, GLM, QWEN = "deepseek/deepseek-v4.1-flash", "z-ai/glm-5.3-flash", "qwen/qwen3.8-flash"


@pytest.fixture
def both(tmp_path, monkeypatch):
    """All three apps in one process, with the models the server uses."""
    from core.control import brake
    env = {"CONTROL_TOKEN": TOKEN, "OPENROUTER_API_KEY": "k", "BATCH_MODEL": DEEPSEEK, "REDTEAM_SMALL_MODELS": "meta-llama/llama-3.1-8b-instruct",
           "AGENT_PUBLIC_MODELS": "nvidia/free:free"}
    for p in ("REDTEAM_", "AGENT_", "ARCHITECT_"):
        env |= {p + "ENABLED": "1", p + "FAST_MODELS": DEEPSEEK, p + "STRONG_MODELS": GLM}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(brake, "_fetch", lambda key, client: None)
    return create_app(make_settings(tmp_path))


def choices(app, prefix):
    agent = next(a for a in call(app).json()["agents"] if a["prefix"] == prefix)
    return {c["key"].split(".")[1]: c for c in agent["choices"]}, agent["models"]


def test_each_agent_offers_its_models_with_prices_and_plain_names(both):
    found = {a["prefix"]: a for a in call(both).json()["agents"]}
    if not found:
        pytest.skip("no agent in this app")
    for a in found.values():
        by_key = {c["key"]: c for c in a["choices"]}
        fast = by_key[f"{a['prefix']}.fast_model"]
        assert fast["value"] == fast["default"] == DEEPSEEK and fast["overridden"] is False
        assert fast["label"] and all(o["usd_in"] is not None for c in a["choices"] for o in c["options"])
        assert {DEEPSEEK, GLM, QWEN} <= {o["id"] for o in fast["options"]}


@pytest.mark.parametrize("prefix", ["redteam", "agent", "architect"])
def test_a_chosen_model_goes_first_and_clearing_brings_the_default_back(both, prefix):
    if prefix not in {a["prefix"] for a in call(both).json()["agents"]}:
        pytest.skip("agent of another app")
    r = call(both, "post", json={"key": f"{prefix}.fast_model", "value": QWEN, "note": "try"})
    assert r.status_code == 200 and r.json()["effective"] == QWEN
    offered, used = choices(both, prefix)
    assert used["victim"] == ([QWEN] if prefix == "redteam" else [QWEN, DEEPSEEK])      # the red team report names the model it attacked
    assert offered["fast_model"]["overridden"] is True and offered["fast_model"]["default"] == DEEPSEEK
    assert call(both, "post", json={"key": f"{prefix}.fast_model", "value": None}).json()["effective"] == DEEPSEEK
    assert choices(both, prefix)[1]["victim"] == [DEEPSEEK]


@pytest.mark.parametrize("value", ["some/unknown-model", "", 5, True, "meta-llama/llama-3.1-8b-instruct"])
def test_a_model_outside_the_list_is_refused(both, value):
    prefix = call(both).json()["agents"][0]["prefix"]
    assert call(both, "post", json={"key": f"{prefix}.fast_model", "value": value}).status_code == 400
    assert choices(both, prefix)[0]["fast_model"]["overridden"] is False


def test_one_model_cannot_check_its_own_work(both):
    prefix = call(both).json()["agents"][0]["prefix"]
    r = call(both, "post", json={"key": f"{prefix}.fast_model", "value": GLM})
    assert r.status_code == 400 and "must be different" in r.json()["error"]
    assert call(both, "post", json={"key": f"{prefix}.strong_model", "value": QWEN}).status_code == 200
    assert call(both, "post", json={"key": f"{prefix}.fast_model", "value": GLM}).status_code == 200
    assert call(both, "post", json={"key": f"{prefix}.strong_model", "value": None}).status_code == 400      # back to GLM: the same clash


def test_the_batch_model_can_be_changed(both):
    assert call(both, "post", json={"key": "batch.model", "value": QWEN}).status_code == 200
    b = call(both).json()["batch"]
    assert b["model"] == QWEN and b["choice"]["default"] == DEEPSEEK
    assert call(both, "post", json={"key": "batch.model", "value": "x/y"}).status_code == 400


def test_the_question_box_settings_exist_only_where_it_runs_on_openrouter(both):
    assert call(both).json()["ask"] is None
    assert call(both, "post", json={"key": "ask.daily_usd", "value": 0.05}).status_code == 400
    if "radar" not in both.state.settings.enabled_planets:
        pytest.skip("Radar's question box")
    both.state.settings = dataclasses.replace(both.state.settings, ask_model=DEEPSEEK, openrouter_key="k")
    assert call(both, "post", json={"key": "ask.daily_usd", "value": 0.05}).status_code == 200
    assert call(both, "post", json={"key": "ask.model", "value": QWEN}).status_code == 200
    ask = call(both).json()["ask"]
    assert ask["daily_usd"] == 0.05 and ask["default_daily_usd"] == 0.02 and ask["model"]["value"] == QWEN

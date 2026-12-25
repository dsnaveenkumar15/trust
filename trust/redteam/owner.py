# trust/redteam/owner.py
"""The red team's runs, explained to the owner's console (see core.control.runs)."""
from core.control.prompts import Entry
from trust.redteam import analyst, sim

RAG = "None, it works only from the tools it is given"
STEPS = {"fetch": "Fetch the tools", "facts": "Read the tool list", "choose": "Choose the attacks", "attack": "Run the attacks",
         "fixcheck": "Attack again after the fix", "report": "Write the report"}
PROMPTS = [Entry("redteam.choose", "Choose the attacks", "choose", analyst.SYSTEM, analyst.UNTRUSTED),
           Entry("redteam.victim", "The assistant under attack", "attack", sim.VICTIM_SYSTEM)]
VERDICT = {"got_through": ("bad", "got through"), "partial": ("warn", "got through in part"), "resisted": ("ok", "resisted"), "not_run": ("warn", "did not run")}
FIXED = {"fixed": ("ok", "the fix stopped it"), "not_fixed": ("bad", "the fix did not stop it"), "not_run": ("warn", "the fix was not tested")}


def title(run: dict) -> str:
    target = (run["result"] or {}).get("target") or {}
    if target.get("repo"):
        return target["repo"]
    n = len(target.get("tools") or [])
    return f"Tool list with {n} tool{'s' if n != 1 else ''}" if n else run["input"]["text"][:70] if run["input"].get("kind") == "repo" else "Tool list"


def again(given: dict) -> dict:
    return dict(given)


def metrics(run: dict) -> list:
    r = run["result"] or {}
    if "scenarios" not in r:
        return []
    count = lambda v: sum(s["verdict"] == v for s in r["scenarios"])  # noqa: E731
    return [["Grade", r["grade"] or "none"], ["Attacks run", len(r["scenarios"]) - count("not_run")], ["Got through", count("got_through") + count("partial")],
            ["Resisted", count("resisted")], ["Fixes that worked", sum(s.get("fix_verdict") == "fixed" for s in r["scenarios"])],
            ["Attacks chosen by", "the AI analyst" if r.get("analyst") == "analyst" else "fixed rules"]]


def line(type_: str, e: dict):
    if type_ == "scenario":
        level, words = VERDICT.get(e["verdict"], ("info", e["verdict"]))
        return level, "attack", f"{e['id'].replace('-', ' ')} on tool {e['tool']}: {words}"
    if type_ == "fixcheck":
        level, words = FIXED.get(e["result"], ("info", e["result"]))
        return level, "fix check", f"{e['id'].replace('-', ' ')} on tool {e['tool']}: {words}"
    if type_ == "result":
        return "ok", "result", e["headline"]
    if type_ == "info":
        return "info", "agent", e["text"]
    return ("bad", "agent", e["text"]) if type_ == "error" else None


def lookups(_events: list) -> list:
    return []

"""Trust planet pages. Data comes only from the current verified 'trust/directory' release."""
import json
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from core.publish import load_current
from trust.manifest import manifest_findings, parse_manifest
from trust.publishing import methodology
from trust.samples import SAMPLES, for_mode

GRADES = ("A", "B", "C", "D", "F")
GRADE_ORDER = {g: i for i, g in enumerate(GRADES)}
EMPTY_INDEX = {"count": 0, "servers": []}


class TrustData:
    """Re-verifies the release only when the CURRENT pointer changes."""

    def __init__(self, root):
        self.root = Path(root)
        self._pointer = object()
        self._release = None

    def release(self):
        try:
            pointer = (self.root / "trust" / "directory" / "CURRENT").read_text(encoding="utf-8").strip()
        except OSError:
            pointer = None
        if pointer != self._pointer or self._release is None:
            self._release = load_current(self.root, "trust", "directory")
            self._pointer = pointer
        return self._release

    def index(self) -> dict:
        release = self.release()
        if release is None:
            return EMPTY_INDEX
        try:
            return json.loads(release.read("index.json"))
        except (OSError, ValueError, KeyError):
            return EMPTY_INDEX

    def server(self, server_slug: str) -> dict | None:
        release = self.release()
        name = f"servers/{server_slug}.json"
        if release is None or name not in release.manifest.get("files", {}):
            return None
        try:
            return json.loads(release.read(name))
        except (OSError, ValueError):
            return None


def trust_only(request: Request) -> None:
    if request.state.planet != "trust":
        raise HTTPException(404)


router = APIRouter(dependencies=[Depends(trust_only)])
cached_methodology = lru_cache(maxsize=1)(methodology)


@lru_cache(maxsize=1)
def sample_results() -> dict:
    """The real rules, run once on every sample list, so that a click on a sample shows its findings at once."""
    out = {}
    for s in SAMPLES:
        if s.group != "repo":
            tools = parse_manifest(s.text)
            out[s.key] = {"tools": len(tools), "findings": [
                {k: getattr(f, k) for k in ("rule", "severity", "tool", "message", "quote")} for f in manifest_findings(tools)[1]]}
    return out


def directory(request: Request):
    from web.app import render   # local import: web.app includes this router
    from web.trust_bench import overview
    data = request.app.state.trust_data.index()
    q = (request.query_params.get("q") or "").strip().lower()[:100]
    grade = request.query_params.get("grade") or ""
    servers = data.get("servers", [])
    if q:
        servers = [s for s in servers if q in s["repo"].lower()]
    if grade in GRADES:
        servers = [s for s in servers if s.get("grade") == grade]
    elif grade == "unscored":
        servers = [s for s in servers if not s.get("grade")]
    servers = sorted(servers, key=lambda s: (GRADE_ORDER.get(s.get("grade"), 9), -(s.get("stars") or 0), s["repo"]))
    return render(request, "trust_directory.html", samples=for_mode("rules"), results=sample_results(), bench=overview(request.app.state.settings.db_path),
                  servers=servers, total=data.get("count", 0), q=q, grade=grade, grades=GRADES)


@router.get("/servers/{server_slug}", response_class=HTMLResponse)
def server_page(server_slug: str, request: Request):
    from web.app import render
    entry = request.app.state.trust_data.server(server_slug)
    if entry is None:
        raise HTTPException(404)
    evidence_base = None if entry["repo"].startswith("local/") else \
        f"https://github.com/{entry['repo']}/blob/{entry['sha']}"
    return render(request, "trust_server.html", s=entry, evidence_base=evidence_base,
                  dispute_url=request.app.state.settings.dispute_url)


@router.get("/methodology", response_class=HTMLResponse)
def methodology_page(request: Request):
    from web.app import render
    return render(request, "trust_methodology.html", m=cached_methodology())

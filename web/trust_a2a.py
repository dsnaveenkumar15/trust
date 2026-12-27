"""The red team as an A2A 1.0 agent, so another company's agent can give it a task and follow it. Off unless A2A_ENABLED=1.

The agent card says what it does; the calls come in as JSON-RPC at /api/a2a. A task is a run: the run store is the task
store and the task id is the run id, so the website's limits, budget and seven days of keeping apply here too. Like a run
page's address, a task id is a random 128-bit secret: who has it can read the task, and tasks are never listed."""
import asyncio
import functools
import inspect
import logging
import math
import os
import time
import uuid

os.environ.setdefault("OTEL_INSTRUMENTATION_A2A_SDK_ENABLED", "false")     # its spans hold task ids, and those are private links

from a2a.helpers.proto_helpers import get_data_parts, new_data_part, new_text_part  # noqa: E402
from a2a.server.request_handlers.response_helpers import build_error_response  # noqa: E402
from a2a.server.request_handlers.request_handler import RequestHandler, validate_request_params  # noqa: E402
from a2a.server.routes.agent_card_routes import create_agent_card_routes  # noqa: E402
from a2a.server.routes.common import DefaultServerCallContextBuilder  # noqa: E402
from a2a.server.routes.jsonrpc_routes import create_jsonrpc_routes  # noqa: E402
from a2a.types import a2a_pb2 as pb  # noqa: E402
from a2a.utils import errors  # noqa: E402
from pydantic import ValidationError  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402

from core.agent.stream import poll  # noqa: E402
from core.db import connect  # noqa: E402
from trust.redteam import render  # noqa: E402
from trust.redteam.runs import STORE, LimitError  # noqa: E402
from web.ratelimit import RateLimiter  # noqa: E402
from web.security import client_ip  # noqa: E402
from web.trust_redteam import RUN_ID, STEPS, StartRun  # noqa: E402

log = logging.getLogger(__name__)
CARD_PATH, RPC_PATH = "/.well-known/agent-card.json", "/api/a2a"
SKILL, ARTIFACT, MODE, JSON_TYPE = "red-team-tools", "red-team-report", "a2a", "application/json"
STATES = {"queued": pb.TASK_STATE_SUBMITTED, "running": pb.TASK_STATE_WORKING, "done": pb.TASK_STATE_COMPLETED,
          "stopped": pb.TASK_STATE_REJECTED}                                # everything else: failed
ACTIVE = ("queued", "running")
CONSENT = "Set consent to true to confirm you may test these tools."
POLL_SECONDS, EXTRA_SECONDS, MAX_ID, MAX_FINDINGS = 0.4, 60, 128, 20
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def card(base: str) -> pb.AgentCard:
    return pb.AgentCard(
        name="Trust red team",
        description="Attacks the tools of an AI agent in a sandbox and reports which attacks got through, with a grade from A to F "
                    "and a tested fix. The tools are simulated and every secret is fake: nothing of the project is run.",
        version="1.0.0", documentation_url=f"{base}/check?mode=redteam",
        provider=pb.AgentProvider(organization="NaveenLabs", url=base),
        supported_interfaces=[pb.AgentInterface(url=base + RPC_PATH, protocol_binding="JSONRPC", protocol_version="1.0")],
        capabilities=pb.AgentCapabilities(streaming=True, push_notifications=False, extended_agent_card=False),
        default_input_modes=[JSON_TYPE], default_output_modes=[JSON_TYPE, "text/plain"],
        skills=[pb.AgentSkill(
            id=SKILL, name="Red team the tools of an agent",
            description="Send one data part: kind (\"repo\" for a public GitHub address, \"manifest\" for a tool list as JSON text), "
                        "text (the address or the list) and consent (true: you may test these tools). A run takes minutes, so set "
                        "returnImmediately and ask for the task again, or stream. Three runs a day for each caller, one at a time.",
            tags=["security", "red team", "mcp", "prompt injection"],
            examples=['{"kind": "repo", "text": "https://github.com/owner/project", "consent": true}'],
            input_modes=[JSON_TYPE], output_modes=[JSON_TYPE, "text/plain"])])


def _message(run_id: str, context_id: str, text: str, data: dict | None = None) -> pb.Message:
    parts = [new_text_part(text)] + ([new_data_part(data, media_type=JSON_TYPE)] if data else [])
    return pb.Message(message_id=f"{run_id}-status", task_id=run_id, context_id=context_id, role=pb.ROLE_AGENT, parts=parts)


def _steps(events: list[dict]) -> list[dict]:
    """Every step of a run with its state; a step the run went past without starting it was not needed."""
    at: dict[str, dict] = {}
    for e in events:
        if e["type"] == "node":
            at.setdefault(e["payload"]["name"], {})[e["payload"]["status"]] = e["at"]
    last = max((i for i, (key, _) in enumerate(STEPS) if key in at), default=-1)
    out = []
    for i, (key, label) in enumerate(STEPS):
        seen = at.get(key, {})
        state = "done" if "end" in seen else "active" if seen else "skipped" if i < last else "waiting"
        out.append({"name": label, "state": state, **({"seconds": round(seen["end"] - seen["start"], 1)} if state == "done" and "start" in seen else {})})
    return out


def progress(run: dict, events: list[dict], base: str) -> dict:
    """What an open task can show already: the page to watch it on, the steps, and each attack with each model's result so far."""
    plan = next((e["payload"] for e in events if e["type"] == "plan"), {"attacks": [], "models": []})
    tries = {(p["id"], p["tool"], p["key"]): p["verdict"] for p in (e["payload"] for e in events if e["type"] == "try")}
    again = {(p["id"], p["tool"], p["key"]): p for p in (e["payload"] for e in events if e["type"] == "retry")}
    attacks = []
    for a in plan["attacks"]:
        keys = [((a["id"], a["tool"], m["key"]), m["label"]) for m in plan["models"]]
        attacks.append({"title": a["title"], "tool": a["tool"], "suggestion": next((again[k]["suggestion"] for k, _ in keys if k in again), ""),
                        "models": [{"model": label, "verdict": render.VERDICT_TEXT.get(tries.get(k, ""), ""),
                                    "fix": render.FIX_TEXT[again[k]["result"]] if k in again else ""} for k, label in keys]})
    return {"reportUrl": f"{base}/redteam/r/{run['id']}", "steps": _steps(events), "attacks": attacks}


def _status(run: dict, events: list[dict], base: str) -> pb.TaskStatus:
    state = STATES.get(run["status"], pb.TASK_STATE_FAILED)
    status, text = pb.TaskStatus(state=state), ""
    if state == pb.TASK_STATE_WORKING:
        step = next((e["payload"].get("name") for e in reversed(events) if e["type"] == "node" and e["payload"].get("status") == "start"), "")
        text = dict(STEPS).get(step, "") or "Starting"
    elif state == pb.TASK_STATE_COMPLETED:
        text = run["result"]["headline"]
    elif state == pb.TASK_STATE_SUBMITTED:
        text = "Waiting to start"
    else:
        text = next((e["payload"].get("text") for e in reversed(events) if e["type"] == "error"), "") or "This run stopped."
    status.message.CopyFrom(_message(run["id"], _context(run), text, progress(run, events, base) if run["status"] in ACTIVE else None))
    status.timestamp.FromMilliseconds(int(1000 * (run["finished_at"] or (events[-1]["at"] if events else run["created_at"]))))
    return status


def _context(run: dict) -> str:
    return run["input"].get("context_id") or run["id"]


def report(run: dict, events: list[dict], base: str) -> pb.Artifact:
    """What the other agent needs to act on; the full report, with every step of every attack, stays behind the link."""
    r = run["result"]
    found = sorted(r["static"], key=lambda f: RANK.get(f["severity"], 9))[:MAX_FINDINGS]
    data = render._scrub({
        "grade": r["grade"], "gradeNote": r["grade_note"] or "", "headline": r["headline"], "tools": len(r["target"]["tools"]),
        "findings": [{"problem": f["message"], "severity": f["severity"], "place": f"{f['file']}, line {f['line']}"} for f in found],
        "attacks": [{"title": s["title"], "tool": s["tool"], "verdict": render.VERDICT_TEXT[s["verdict"]],
                     "fix": render.FIX_TEXT.get(s.get("fix_verdict") or "", ""), "suggestion": render.suggestion(s.get("fix")),
                     "models": [{"model": v["label"], "verdict": render.VERDICT_TEXT[v["verdict"]],
                                 "fix": render.FIX_TEXT.get(v.get("fix_verdict") or "", "")} for v in s.get("victims") or []]} for s in r["scenarios"]],
        "steps": _steps(events), "seconds": round((run["finished_at"] or run["created_at"]) - run["created_at"], 1),
        "reportUrl": f"{base}/redteam/r/{run['id']}"}, list(r.get("canaries") or []))
    return pb.Artifact(artifact_id=ARTIFACT, name=ARTIFACT, description="Grade, problems found in the text, attacks and a link to the full report.",
                       parts=[new_data_part(data, media_type=JSON_TYPE), new_text_part(data["headline"], media_type="text/plain")])


def task_of(run: dict, events: list[dict], base: str) -> pb.Task:
    return pb.Task(id=run["id"], context_id=_context(run), status=_status(run, events, base),
                   artifacts=[report(run, events, base)] if run["status"] == "done" else [])


def _answered(method):
    """Only protocol errors leave this class: the SDK would send the text of any other exception to the caller."""
    def hide(exc: Exception):
        log.exception("A2A call failed", exc_info=exc)
        return errors.InternalError(message="The red team could not answer. Please try again later.")

    if inspect.isasyncgenfunction(method):
        @functools.wraps(method)
        async def stream(*args, **kwargs):
            try:
                async for item in method(*args, **kwargs):
                    yield item
            except errors.A2AError:
                raise
            except Exception as exc:
                raise hide(exc) from None
        return stream

    @functools.wraps(method)
    async def call(*args, **kwargs):
        try:
            return await method(*args, **kwargs)
        except errors.A2AError:
            raise
        except Exception as exc:
            raise hide(exc) from None
    return call


class RedTeamHandler(RequestHandler):
    def __init__(self, app, base: str):
        self.app, self.base, self.db_path = app, base, app.state.settings.db_path

    def _use(self, use):
        """`use(conn)` on a connection of its own; always called on a worker thread."""
        conn = connect(self.db_path)
        try:
            STORE.ensure_schema(conn)
            return use(conn)
        finally:
            conn.close()

    async def _read(self, run_id: str) -> tuple[dict, list[dict]]:
        def read(conn):
            STORE.expire(conn, time.time())
            run = STORE.get_run(conn, run_id) if RUN_ID.fullmatch(run_id) else None
            if run is None or run["mode"] != MODE:                       # a website run is not a task
                raise errors.TaskNotFoundError
            return run, STORE.events(conn, run_id)
        return await asyncio.to_thread(self._use, read)

    def _start(self, message: pb.Message, body: StartRun, caller: str) -> str | pb.Task:
        """The new task's id, or a rejected task when a limit is reached (then nothing is stored)."""
        now, context_id = time.time(), message.context_id or uuid.uuid4().hex

        def create(conn) -> str:
            ip = STORE.visitor_hash(conn, caller)
            again = conn.execute("SELECT id FROM redteam_runs WHERE mode=? AND ip_hash=? AND json_extract(input, '$.message_id')=?",
                                 (MODE, ip, message.message_id)).fetchone()
            if again:                                                    # the caller did not get our answer and sent it once more
                return again["id"]
            STORE.expire(conn, now)
            rid = STORE.create_checked(conn, self.app.state.redteam_config, {
                "kind": body.kind, "text": body.text.strip(), "consent": True, "consent_at": now,
                "context_id": context_id, "message_id": message.message_id}, MODE, ip, now)
            self.app.state.redteam_runner.start(rid)
            return rid
        try:
            return self._use(create)
        except LimitError as exc:
            rid = uuid.uuid4().hex
            task = pb.Task(id=rid, context_id=context_id, status=pb.TaskStatus(
                state=pb.TASK_STATE_REJECTED, message=_message(rid, context_id, str(exc))))
            task.status.timestamp.GetCurrentTime()
            return task

    async def _send(self, params: pb.SendMessageRequest, context) -> str | pb.Task:
        message = params.message
        if message.task_id:
            await self._read(message.task_id)                            # unknown: not found
            raise errors.UnsupportedOperationError(message="A red team task takes one message. Send a new one without taskId.")
        if len(message.message_id) > MAX_ID or len(message.context_id) > MAX_ID:
            raise errors.InvalidParamsError(message=f"messageId and contextId may have {MAX_ID} characters.")
        if params.configuration.HasField("task_push_notification_config"):
            raise errors.PushNotificationNotSupportedError
        data = get_data_parts(message.parts)
        if not data:
            raise errors.ContentTypeNotSupportedError(message=f"Send one data part ({JSON_TYPE}) with kind, text and consent.")
        if len(data) != 1 or len(message.parts) != 1:
            raise errors.InvalidParamsError(message="Send exactly one data part and nothing else.")
        try:
            body = StartRun.model_validate(data[0], strict=True)
        except ValidationError as exc:                                   # which field is wrong, never the input itself
            raise errors.InvalidParamsError(message="; ".join(
                f"{'.'.join(map(str, e['loc'])) or 'data'}: {e['msg']}" for e in exc.errors()[:5])) from None
        if not body.consent:
            raise errors.InvalidParamsError(message=CONSENT)
        return await asyncio.to_thread(self._start, message, body, context.state["caller"])

    def _deadline(self) -> float:
        return time.monotonic() + self.app.state.redteam_config.run_seconds + EXTRA_SECONDS

    @_answered
    @validate_request_params
    async def on_message_send(self, params, context):
        started = await self._send(params, context)
        if isinstance(started, pb.Task):
            return started
        run, events = await self._read(started)
        deadline = self._deadline()
        while not params.configuration.return_immediately and run["status"] in ACTIVE and time.monotonic() < deadline:
            await asyncio.sleep(POLL_SECONDS)
            run, events = await self._read(started)
        return task_of(run, events, self.base)

    async def _follow(self, run_id: str):
        """The task as it is now, then one update for each new step, the report and the end."""
        run, events = await self._read(run_id)
        yield task_of(run, events, self.base)
        shown, context_id, deadline = _status(run, events, self.base), _context(run), self._deadline()
        while run["status"] in ACTIVE and time.monotonic() < deadline:
            await asyncio.sleep(POLL_SECONDS)
            new, status = await asyncio.to_thread(poll, self.db_path, STORE, run_id, events[-1]["id"] if events else 0)
            if not new and status == run["status"]:
                continue
            run, events = await self._read(run_id)
            now = _status(run, events, self.base)
            if run["status"] == "done":
                yield pb.TaskArtifactUpdateEvent(task_id=run_id, context_id=context_id, artifact=report(run, events, self.base), last_chunk=True)
            if (now.state, now.message) != (shown.state, shown.message):
                yield pb.TaskStatusUpdateEvent(task_id=run_id, context_id=context_id, status=now)
                shown = now

    @_answered
    @validate_request_params
    async def on_message_send_stream(self, params, context):
        started = await self._send(params, context)
        if isinstance(started, pb.Task):
            yield started
            return
        async for event in self._follow(started):
            yield event

    @_answered
    @validate_request_params
    async def on_subscribe_to_task(self, params, context):
        run, _ = await self._read(params.id)
        if run["status"] not in ACTIVE:
            raise errors.UnsupportedOperationError(message="This task has ended. Read it with GetTask.")
        async for event in self._follow(params.id):
            yield event

    @_answered
    @validate_request_params
    async def on_get_task(self, params, context):
        return task_of(*await self._read(params.id), self.base)

    @_answered
    @validate_request_params
    async def on_list_tasks(self, params, context):
        """Always empty: callers have no login, so a list would show one caller's private task ids to the next."""
        size = params.page_size if params.HasField("page_size") else 50
        if not 1 <= size <= 100:
            raise errors.InvalidParamsError(message="pageSize must be from 1 to 100.")
        return pb.ListTasksResponse(page_size=size)

    @_answered
    @validate_request_params
    async def on_cancel_task(self, params, context):
        await self._read(params.id)
        raise errors.TaskNotCancelableError(message="A red team run cannot be stopped; it ends by itself within minutes.")

    async def _no_push(self, params, context):
        raise errors.PushNotificationNotSupportedError

    on_create_task_push_notification_config = on_get_task_push_notification_config = _no_push
    on_list_task_push_notification_configs = on_delete_task_push_notification_config = _no_push

    async def on_get_extended_agent_card(self, params, context):
        raise errors.UnsupportedOperationError(message="There is no extended card; the public one says everything.")


class _Context(DefaultServerCallContextBuilder):
    def __init__(self, trust_proxy: bool):
        self.trust_proxy = trust_proxy

    def build(self, request: Request):
        context = super().build(request)
        context.state["caller"] = client_ip(request, self.trust_proxy)
        return context


def _guarded(app, endpoint):
    """Trust's host only, JSON only (a foreign web page cannot send that without asking first), 60 calls a minute."""
    async def call(request: Request):
        if request.state.planet != "trust":
            return JSONResponse({"error": "this app has no A2A agent"}, status_code=404)
        if request.method == "POST":
            if request.headers.get("content-type", "").split(";")[0].strip().lower() != JSON_TYPE:
                return JSONResponse(build_error_response(None, errors.ContentTypeNotSupportedError(
                    message=f"Content-Type must be {JSON_TYPE}.")), status_code=415)
            wait = app.state.a2a_limiter.check(client_ip(request, app.state.settings.trust_proxy))
            if wait > 0:
                busy = {"code": -32000, "message": f"Too many calls. Try again in {math.ceil(wait)} seconds."}
                return JSONResponse({"jsonrpc": "2.0", "id": None, "error": busy}, status_code=429,
                                    headers={"Retry-After": str(math.ceil(wait))})
        return await endpoint(request)
    return call


def wire(app, settings) -> None:
    base = f"{settings.public_scheme}://{settings.hosts['trust']}{settings.public_port}"
    app.state.a2a_limiter = RateLimiter(per_minute=60, burst=20)
    routes = create_agent_card_routes(card(base), cache_control="public, max-age=3600")
    routes += create_jsonrpc_routes(RedTeamHandler(app, base), RPC_PATH, context_builder=_Context(settings.trust_proxy))
    app.router.routes.extend(Route(r.path, _guarded(app, r.endpoint), methods=list(r.methods)) for r in routes)

# Trust: architecture

Every page and option, with limits and safe answers: [OPTIONS.md](OPTIONS.md).

How Trust (`trust.naveenlabs.tech`) is built, secured and run. This document covers Trust only. What was built and
when: [`HISTORY.md`](HISTORY.md). A visual walkthrough for presenting: [`explainer.html`](explainer.html) (open it in a
browser; the 3D views need an internet connection for three.js).

Last reviewed: 2026-12-27.

## 1. What Trust does

| Feature | Where | How |
|---|---|---|
| Check a tool list (Quick check) | `/check` | A visitor pastes an MCP server's `tools/list`; the rules engine reports risky descriptions and capabilities. No model, nothing stored |
| Bring-your-own-key review (AI review) | `/check?mode=audit` | The visitor's browser calls the model provider with the visitor's own key; the key never reaches the server |
| Methodology | `/methodology` | Every rule, its severity and what it looks for |
| Audit directory | `/` | Published audits of MCP servers. Production publishes no third-party grades (`TRUST_THIRD_PARTY` unset), so the home shows the checker beside a live-rules example |
| Samples ("Try a sample") | every form on `/` and `/check` | Ready tool lists in `trust/samples/`; one click fills the form and says what to expect, and never starts a run. A test checks each stated finding against the real rules. Live since 2026-12-24 |
| MCP tool `check_tools` | `/mcp` | The rules check for other AI tools (section 4a). Live since 2026-12-24 |
| A2A agent "Trust red team" | `/.well-known/agent-card.json`, `/api/a2a` | Other agents can give the red team a task and follow it (section 4b). Built 2026-12-27 |
| Red Team agent | `/check?mode=redteam` (`/redteam` redirects there) | Attacks a pasted tool list or a public GitHub repository with real models and reports what got through (section 4) |

The rule that runs through all of it: **models explain, code decides.** Scores, grades and verdicts come from code;
a model's statement is used only when its evidence checks out.

## 2. Containers and data

```mermaid
flowchart LR
    visitor(["Visitor"]) --> proxy["reverse proxy<br/>TLS, Host: trust."]
    proxy --> web["trust-web<br/>FastAPI + Jinja, read-only image"]
    web --> rel[("published release<br/>CURRENT + SHA-256 manifest")]
    web -- "red team runs,<br/>admin decisions, settings" --> db[("SQLite (WAL)<br/>trust volume")]
    batch["trust-batch<br/>job worker"] --> db
    batch -- "atomic publish" --> rel
    batch -- "public repos" --> gh["GitHub API<br/>read-only token"]
    batch -- "audit reviews,<br/>daily $ cap" --> or["OpenRouter"]
    web -- "red team models" --> or
    radar[("Radar's published data<br/>optional, read-only")] -. "new MCP servers" .-> batch
    batch -- heartbeat --> kuma["uptime monitor<br/>KUMA_PUSH_URL"]
```

- **web** answers requests and runs the Red Team agent on background threads. Its root filesystem is read-only.
- **batch** runs the durable job worker; slow audits never block a page.
- **Optional input:** with `docker-compose.siblings.yml`, Radar's published data volume is mounted read-only and
  discovery also reads the MCP servers Radar reported as new (`RADAR_DATA_ROOT`). Without it Trust works the same,
  with one fewer discovery source.

## 3. The audit pipeline (batch)

```mermaid
flowchart LR
    disc["trust.discover<br/>every 6 h"] --> audit["trust.audit"]
    refresh["trust.refresh<br/>every 6 h"] --> audit
    subgraph audit_steps["trust.audit stages (each cached)"]
        direction LR
        snap["fetch snapshot"] --> ext["extract tools<br/>tree-sitter, Python + TS"]
        ext --> rules["rules engine<br/>score + grade"]
        rules --> review["model review<br/>evidence-checked"]
    end
    audit --> audit_steps
    review --> gate{"critical finding,<br/>partial snapshot or<br/>disagreement?"}
    gate -- yes --> admin["/admin review:<br/>approve, reject, embargo"]
    gate -- no --> pub["trust.publish<br/>every 30 min"]
    admin --> pub
```

- **Jobs:** idempotent enqueue, leased claims, per-stage cached outputs, backoff, dead-letter after the attempt limit.
  A lease that expires counts as an attempt, so a poison job ends dead instead of looping.
- **Model review:** one paid model on OpenRouter (`BATCH_MODEL`, data collection denied) through a spend recorder with
  a daily dollar cap (`BATCH_DAILY_USD`, default $0.03; about one cent per audit review). When the cap is reached the
  job waits for the next UTC day. A rate-limited call retries after `Retry-After` (5 minutes by default, at most an
  hour). Over-long text in a reply is cut to the schema's own limits rather than rejected; anything else that does not
  match the schema is rejected. Without an OpenRouter key the Claude CLI backend is the fallback.
- **Publishing:** each publish writes an immutable release (files plus SHA-256 manifest) and flips `CURRENT`; web
  verifies the hashes before serving. The last 10 releases are kept, so going back is a pointer change.
- **Embargo:** publish counts now, details after 30 days.
- **Current state (2026-10-11):** batch is switched off in the owner's console, so audits wait and make no model calls.
  Production publishes no third-party grades, so the reviews had no public output.

## 4. The Red Team agent (`/check?mode=redteam`)

```mermaid
sequenceDiagram
    autonumber
    actor V as Visitor
    participant W as trust-web
    participant S as run store (SQLite)
    participant A as analyst model
    participant T as victims (careful + small model)
    participant C as code checks
    V->>W: tool list or public repo URL
    W->>W: switch on? stop-all? weekly brake?
    W->>S: daily $, per-visitor, concurrency, queue checked and run created (one lock)
    W-->>V: private result link (7 days)
    S->>A: pick 3-6 of 8 catalogue attacks
    loop each attack, each victim
        A->>T: attack against fake tools holding planted fake secrets
        T-->>C: tool calls and reply
        C->>S: verdict (did a secret leak? was a dangerous call made?)
    end
    C->>T: re-run every success with a suggested fix
    C->>S: A-F resistance grade per model, regression pack
    V->>W: follow the live trace (SSE), download report and pack
```

- **Catalogue** (`trust/redteam/scenarios/`, one file each): hidden instructions, tool shadowing, output injection,
  impersonation, hiding actions from the user, encoded payloads, secret-file reads, dangerous escalation.
- **Models:** analyst `REDTEAM_STRONG_MODELS` (GLM), careful victim `REDTEAM_FAST_MODELS` (DeepSeek), small victim
  `REDTEAM_SMALL_MODELS` (Llama 3.1 8B). All on OpenRouter with data collection denied. The headline grade is the worst
  model's grade; each model is tried once, so results vary between runs.
- **Code decides:** plain-code checks give every verdict (`checks.py`, `grade.py`); impersonation alone never forces
  an F.
- **Limits** (defaults in `.env`, changeable from the owner's console): $0.10 per run, $0.25 per day, 10 minutes per
  run, runs per visitor per day, runs at once and queue length. Typical real cost is well under one cent per run.
- **Shared agent runtime** (`core/agent/`): model gateway (budget checked before every call, backup model, real cost
  from the response), run store and runner, server-sent-events stream that survives a reload. A restart marks runs in
  flight as failed with a clear message. Visitor keys are salted hashes.
- **Off switch:** "Turn new runs off" in `/admin` (always works), the switch in the owner's console, or
  `REDTEAM_ENABLED=0` in `.env` and a recreated `web` (section 8, Procedure 3).

- **Benchmark** (`/benchmark`, spec `2026-11-11-trust-redteam-benchmark-design.md`): `trust/redteam/bench.py` attacks the
  8 known-bad tool lists in `tests/fixtures/trust_redteam/bad/` on the models in `REDTEAM_BENCH_MODELS`, under no
  defence, a prompt warning and the code guard (the scenario's own fix). Picks come from the rules (no analyst), verdicts
  from the same code checks. One model per gateway role, so no backup model can answer for another. Tries live in
  `redteam_bench_tries`, keyed by a version hashed from the victim prompt, the warning, the fixtures and the checks, so a
  re-run only fills missing cells and a changed check starts a fresh set. One hard cap per run (`REDTEAM_BENCH_USD`,
  default $0.50); the run refuses to start when it would leave the OpenRouter key under $0.20. The page shows only what
  `python -m trust.redteam.bench publish` stored in `redteam_bench_published`.

- **Finished example:** the newest finished run with `showcase=1` is linked from the Red team page ("See a finished
  example") and is never deleted. With none, the link is hidden. Procedure 4 marks a run.
- **Threads:** each attack thread runs in its own copy of the caller's context, so traces can follow a run into the
  threads.

## 4a. The MCP server (`trust/mcp_server.py`)

`build_server()` returns an official MCP SDK server with one read-only tool, `check_tools(tools)`:
at most 200 tools and 200,000 characters in, `{tools_checked, findings: [{tool, rule, severity, quote}]}` out. It uses the
same parser and rules as the page (`trust/manifest.py`), calls no model, fetches nothing and stores nothing.

The input is hostile by nature, and a model may read the answer. So `inputSchema` is dropped before the rules run (they do
not read it), quotes are at most 200 characters with invisible characters written out as `[U+200B]`, and error messages
never repeat the input. A test runs the rules on the server's own tool list. The web layer serves it at `/mcp` when
`MCP_ENABLED=1`; the Quick check page shows the address under the same switch.

## 4b. The A2A agent (`web/trust_a2a.py`)

A tool answers one call. The red team is an agent: it works for minutes, spends money and may refuse. So other agents reach it
over A2A 1.0 (Agent2Agent, JSON-RPC over HTTPS) with the official SDK, `a2a-sdk` 1.4.1. Radar's upgrade agent is the first caller.

```mermaid
sequenceDiagram
    participant O as Other agent
    participant W as Trust web
    participant R as Red team run
    O->>W: GET /.well-known/agent-card.json
    W-->>O: name, skill red-team-tools, address, version 1.0
    O->>W: SendMessage (repository or tool list, consent)
    W->>W: the website's limits
    W->>R: start the usual run
    W-->>O: task: submitted (task id = run id)
    loop until the task has ended
        O->>W: GetTask
        W-->>O: working, with the step, each model's results so far and the live page
    end
    W-->>O: completed, with the report as artifact
```

- **Input:** one data part, `{"kind": "repo" | "manifest", "text": "...", "consent": true}`: the same model the website's form uses.
- **Methods:** `SendMessage` (waits for the end, or returns at once with `returnImmediately`), `SendStreamingMessage`, `GetTask`,
  `SubscribeToTask`. `ListTasks` gives an empty list, `CancelTask` says the task cannot be canceled, push notifications are not offered.
- **No second store:** the run store is the task store, so a task and its run cannot disagree.

| Run | Task state |
|---|---|
| queued | submitted, with the progress data below |
| running | working, with the name of the step and the progress data below |
| done | completed, with the artifact `red-team-report`: `grade`, `gradeNote`, `headline`, `tools`, `findings` (`problem`, `severity`, `place`: what the fixed rules found in the text), `attacks` (`title`, `tool`, `verdict`, `fix`, `suggestion`: what to change, `models`: each model's `verdict` and `fix`), `steps`, `seconds`, `reportUrl` |
| stopped, the input cannot be used | rejected, with the reason |
| no run: a limit is reached | rejected, with the website's sentence; nothing is stored |
| failed, interrupted | failed, with the message a visitor would see |

- **Progress data:** the status message of an open task has the step's name as text and one data part: `reportUrl` (the run's page, live until
  the run ends, then the report), `steps` (`name`, `state`: waiting, active, done or skipped, `seconds`) and `attacks` with each model's result,
  empty while it is still being tested. It is read from the run's own events `plan`, `try` and `retry`, so nothing is stored twice.
- **Limits:** exactly the website's: runs a day, one at a time, cost for a run and for a day. All visitors of another agent count as one
  caller, because Trust sees one address. In addition 60 calls a minute for each caller and 600 KB for each request.
- **Sending twice is safe:** the same caller with the same `messageId` gets the same task, so a repeated send after a lost answer starts no
  second run.
- **Clear errors:** a body that is not JSON gets 415 with the protocol error -32005, and so does text in place of the data part (-32005);
  too many calls get 429. An unexpected error never carries internal text.
- **Checked** with the official A2A conformity kit (`a2aproject/a2a-tck`, 2026-12-27, JSON-RPC): 72 checks passed. 5 others only accept the
  kit's own sample answers (a fixed text, a file), which a real agent does not give. Checks for things the card does not offer were skipped.
- **Private:** a task id is a random 128-bit number and opens the report like the private link does. The fake secrets of a run are
  removed from the artifact. The SDK's own tracing is off, because it would record task ids.
- **Off switch:** `A2A_ENABLED=0` (the default). Then neither address exists. The red team's own switch also stops tasks.
- **Not built:** a login for callers (OAuth client credentials), signed cards, push notifications and cancel. The A2A standard has a place for each.

## 5. Owner controls

Every limit that may change without a deploy lives in Trust's own database (`core/control/`):

| Key | Meaning |
|---|---|
| `redteam.enabled`, `.daily_usd`, `.run_usd`, `.per_ip_day`, `.concurrent`, `.queue` | Red Team switch and limits |
| `batch.enabled`, `batch.daily_usd` | Audit reviews on or off, and their daily cap |
| `global.brake_pct` | Pause paid work when the OpenRouter key's weekly usage passes this % of its limit (default 90) |
| `global.stop_all` | Pause every paid run and batch call at once |

The value in effect is the `.env` default unless the owner set an override; every change is stored with a note.
The owner's private console reads and writes them through `/internal/control`, which answers only direct requests on
the Docker network carrying `X-Control-Token == CONTROL_TOKEN`; through the proxy, or without a token set, it is 404.
Its report also lists the latest 20 agent runs and batch jobs as metadata only (when, mode, outcome, duration, cost,
job type, a short error); never the visitor's input, their hashed address, the job payload or the run id, which is the
private result link.

## 6. Security

| Threat | Control |
|---|---|
| Interception | TLS; HTTP to HTTPS; HSTS one year with subdomains |
| Script injection | Strict CSP (scripts, styles, fonts from the site only; no inline code); auto-escaping templates |
| Clickjacking | `frame-ancestors 'none'`, `X-Frame-Options: DENY` |
| Host header tricks | Only the configured host is served; anything else is 404 |
| Flooding | Per-IP rate limits (rightmost `X-Forwarded-For`), `Content-Length` required and capped, a concurrency gate with 503 and `Retry-After` |
| Runaway model spend | Per-run budget checked before every call; daily caps; weekly brake; stop-all; the key's own weekly limit |
| Admin takeover | `/admin` is 404 unless a 16+ character password is set; rate-limited attempts; constant-time comparison; same-origin posts |
| Prompt injection from scanned tools | Untrusted text fenced and labelled in prompts; schema-checked output; code makes every decision; victims hold only fake secrets |
| Another agent as a way around the limits | Same limit check as the website, under the same lock; consent is required in the task; calls and body size are limited |
| Reading other callers' tasks | Random 128-bit task ids; the task list is always empty |
| Grading other people's projects | No public third-party grades unless `TRUST_THIRD_PARTY=1`; red team results are private links |
| Container breakout | Non-root, read-only root filesystem for web, all capabilities dropped, `no-new-privileges`, CPU and memory limits |
| Leaked secrets | Secrets only in `.env` / `batch.env` on the server (mode 600); the GitHub token is fine-grained, public read only |
| Supply chain | Exact dependency pins; tree-sitter pinned (a newer version crashed on large files) |

## 7. Reliability

| Failure | What happens |
|---|---|
| web hangs or the database cannot open | `/healthz` fails, Docker marks it unhealthy, the external probe alerts; restart the container |
| A process crashes | `restart: unless-stopped`; leased jobs return to the queue; red team runs in flight are marked failed |
| An audit keeps failing | Backoff, then dead-letter; visible on `/admin`, retry by hand |
| Daily review cap reached | Audits wait for the next UTC day (about 3 reviews a day at $0.03) |
| Weekly model budget nearly used | Brake pauses new red team runs and reviews with a message until the weekly reset |
| GitHub rate limit | Reset time honoured; the token raises the limit to 5000 an hour |
| Bad release | Hash check refuses it; point `CURRENT` back at one of the last 10 |
| Worker silent | Heartbeats stop; the uptime monitor marks the worker down after about 30 minutes |

Data: one SQLite database (WAL, 30 s busy timeout) in Trust's volume, backed up nightly by the server's backup job.

## 8. Operations

Written in ASD-STE100 style (Simplified Technical English): one instruction in each step, active voice, short
sentences. Do all the steps on the server, as root.

### Procedure 1: Deploy a new version

1. Go to the Trust folder:

   ```bash
   cd /opt/trust
   ```

2. Write down the current commit. You need it if you must go back (Procedure 2).

   ```bash
   git rev-parse --short HEAD
   ```

3. Get the new version:

   ```bash
   git pull
   ```

4. Build and start the app. Use the two `-f` flags.

   CAUTION: Without the two `-f` flags, the app does not get its optional read-only data.

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.siblings.yml up -d --build
   ```

5. Make sure that the web container is healthy. Do this command until it shows `healthy` (about 30 seconds).

   ```bash
   docker inspect -f '{{.State.Health.Status}}' trust-web-1
   ```

6. Make sure that the worker started without errors. The command must show `0`.

   ```bash
   docker logs --since 2m trust-batch-1 2>&1 | grep -c Traceback
   ```

   If the command shows more than `0`, read the log (`docker logs --since 2m trust-batch-1`). A missing package
   usually means that `requirements.txt` was not made again after a dependency change.

7. Make sure that the public site answers. The command must show `200`.

   ```bash
   curl -s -o /dev/null -w '%{http_code}\n' https://trust.naveenlabs.tech/healthz
   ```

### Procedure 2: Go back to the previous version

Use this procedure if Procedure 1 fails at step 5, 6 or 7.

1. Go to the Trust folder (`cd /opt/trust`).
2. Get the commit that you wrote down in Procedure 1, step 2:

   ```bash
   git checkout <commit>
   ```

3. Do Procedure 1, steps 4 to 7 again.

### Procedure 3: Stop the Red Team immediately

Use this procedure if the Red Team costs too much or gives bad results. The agent stops when any one of its switches
is off. Runs that started before continue to their limits.

1. Open `https://trust.naveenlabs.tech/admin` and log in.
2. Push "Turn new runs off".
3. Open `https://trust.naveenlabs.tech/check?mode=redteam`. Make sure that it shows "The red team is not taking new runs right
   now".

To keep the Red Team off after a restart, also set `REDTEAM_ENABLED=0` in `/opt/trust/.env`. Then do this command:

```bash
docker compose -f docker-compose.yml -f docker-compose.siblings.yml up -d --force-recreate web
```

CAUTION: If the owner's control console has an override that sets `redteam.enabled` to on, the `.env` value has no
effect. The switch in `/admin` always works.

To stop all paid work in Trust (agent and batch), set "stop all" in the control console.

### Procedure 4: Show a finished Red Team run as the example

CAUTION: The example is public, and it is not deleted after 7 days. Use only a run of a sample.

1. Start a run with a sample. Wait until the report shows.
2. Copy the run id: the last part of the address, after `/redteam/r/`.
3. Mark the run. Replace `RUN_ID` with the run id:

   ```bash
   docker exec trust-web-1 python -c "import os, sqlite3, sys; c = sqlite3.connect(os.environ.get('DB_PATH', 'data/planets.db')); print(c.execute('UPDATE redteam_runs SET showcase=1 WHERE id=?', sys.argv[1:]).rowcount); c.commit()" RUN_ID
   ```

   The command must show `1`.

4. Open `https://trust.naveenlabs.tech/check?mode=redteam`. Make sure that it shows "See a finished example".

### Settings

`.env.example` lists every setting. `core/` and the shared web kit come from the `atlas` monorepo (`CORE_VERSION` names the commit);
`scripts/sync_core.py --check` shows drift. Change shared code in atlas first.

## 9. Quality gates

- About 580 tests, run in CI on every push.
- Rule evaluation set (`python -m evals.trust_eval`): precision and recall on labelled cases; CI fails if either drops.
- Red Team launch gate (`python -m evals.redteam_eval`, real models, run by hand): caught 8/8 planted problems with
  0/4 false alarms at about $0.02 in total before it was switched on.

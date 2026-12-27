# Trust: what was built, and when

Trust's completed work, in order. How it works: [`ARCHITECTURE.md`](ARCHITECTURE.md). Commit messages have the
detail.

## Where things stand (2026-10-09)

- Live at `trust.naveenlabs.tech`: tool-list checker, methodology, bring-your-own-key review, Red Team agent.
- Batch audit reviews are **paused** (2026-10-11): they publish nothing public, so the daily spend bought nothing visible.
  31 audits wait in the queue; turn batch back on in the owner's console to resume.
- About 580 tests; rule evaluation at precision and recall 1.00.

## Timeline

| Date | Work |
|---|---|
| 2026-09-30 | Designed: audits of MCP servers where code decides the grade and a model only explains, with verified evidence |
| 2026-10-01 | Audit engine: snapshot, tree-sitter extraction for Python and TypeScript, rule set, scoring, evidence-checked model review; evaluation set at 1.00. Site: discovery, freshness, disclosure and embargo, `/check`, bring-your-own-key review, `/methodology`, publishing |
| 2026-10-02 | Became its own repository (self-contained: own database, worker, compose stack, CI); discovery reads Radar's published new servers when mounted |
| 2026-10-03 | Deployed; product design with light and dark themes; hardened container, HSTS, permissions policy, readiness check |
| 2026-10-06 | "Security console" identity: IBM Plex, shield mark, severity colours, dark by default; checker beside the live-rules example |
| 2026-10-07 | Red Team agent: analyst, catalogue of 8 attacks, two victim models with planted fake secrets, code verdicts, fix re-runs, A-F grade per model, regression pack; launch gate passed; switched on. Impersonation no longer forces an automatic F. Read-only GitHub token for repository runs |
| 2026-10-08 | Owner controls (switches, caps, visitor limits, weekly brake, stop-all) and the private control interface; audit reviews moved to OpenRouter with a daily cap; over-long replies cut to the schema; rate-limited calls retry in minutes |
| 2026-10-09 | Own architecture and history documents; operations runbook; a Red Team on/off switch in `/admin` (Radar and Blueprints already had one for their agents) |
| 2026-10-11 | Batch audit reviews paused from the owner's console (no public output); the private report lists recent runs and batch jobs (metadata only) for the console |
| 2026-11-11 | Red Team benchmark (`/benchmark`): the 8 known-bad tool lists on named models under three conditions (no defence, prompt warning, code guard), 3-5 tries per cell, code verdicts, no analyst; owner-run CLI with a hard spending cap and a publish step |
| 2026-11-12 | Engineering explainer deck (`docs/trust/explainer.html`): 18 slides with 3D diagrams of the system, layers, agent graph and sandbox, three real benchmark traces, and the published results; every number checked against the code |
| 2026-12-16 | Check a server and Red Team merged into one page, Test a server (`/check`), with a switch: Rules check, AI audit (your key), Red team (`?mode=audit`, `?mode=redteam`); `/redteam` redirects. Each mode explained on the page. Deck gained a flowchart, tech-stack and how-to-use slide; red-team test data added in `docs/trust/test-data`. |
| 2026-12-16 | Explainer deck: a "Try it" slide (slide 3) with the clean and poisoned tool lists, what the rules catch and miss, and the red team on a list and on a repo; deck is now 22 slides. |
| 2026-12-24 | Deployed the same day. MCP server with one read-only tool, `check_tools` (`trust/mcp_server.py`); parser shared by the page and the tool (`trust/manifest.py`), and a hostile list that took 16 s to check now takes 0.3 s. "Try a sample" buttons on every form, with the sample files moved to `trust/samples/`; a sample moves from the Rules check to the Red team in one click; a link to a finished red team example when one is marked. Red team threads keep the caller's context, for traces later. The check page shows its findings at once and adds the plain-English sentences when the local model is done; before, the first check on the live site waited 30 seconds for them. |
| 2026-12-25 | Same look, clearer pages. Menu: Overview, Check tools, Attack results (the benchmark, now in the menu), Grades. Test types: Quick check, AI review, Attack test. Overview is one work area with the tool list left and the findings right; every sample shows its real findings at once. Findings are one line each and open to the exact text. Addresses did not change |
| 2026-12-27 | The red team is an A2A 1.0 agent (`web/trust_a2a.py`): a public agent card, tasks with a status, and the report as artifact, all on the existing run store and limits. Off unless `A2A_ENABLED=1`. First caller: Radar's upgrade agent |
| 2026-12-27 | Repository runs read the real parameters of Python tools from the source (`python_schemas` in `trust/extract_py.py`). Before, every tool had one general field, so an attack like "pass it as `context`" had nowhere to go and looked weaker than it is |
| 2026-12-27 | An open A2A task shows more than its step: the live page, the steps with their times and each model's result as soon as it is there. The report names what to change and says for each model if that worked |
| 2026-12-27 | A model call has a total time limit (`core/agent/timed_http.py`): 45 seconds, 150 for long writing, then the backup model answers. An answer has a longest length too: 16,000 tokens, 32,000 for writing. Before, a model that did not stop writing (94,000 tokens) held a Radar run for six minutes, because the old timeout counted only silence |
| 2026-12-27 | Five red team runs a day for each visitor instead of three; all handovers from Radar count as one visitor. The limits in dollars for a run and a day are unchanged |
| 2026-12-27 | Fetching a repository no longer stands still for 30 seconds: one of GitHub's four file addresses does not answer from our server, and Trust now goes to the next address after 3 seconds (`core/github.py`) |

## Open items

- Decide whether to resume batch audits. They matter only if third-party grades are published (`TRUST_THIRD_PARTY=1`).
- Deferred minor from the Red Team review: regression packs keep per-run fake canaries. (The budget add is atomic since
  2026-11-11.)

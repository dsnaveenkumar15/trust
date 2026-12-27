# Trust options guide

What every page and option in Trust does, why it exists, what it costs and where it lives in the code. Written so one
person can answer "what does this do?" without opening the app. Numbers are from the code and the live pages on
2026-12-16 (section "For other agents": 2026-12-27); the file named in each row is where to check.

## The one-line answer

Trust grades MCP servers (and the tool lists agents are given) for security problems that hide in **tool descriptions**:
hidden instructions, tool shadowing, invisible characters, risky capabilities. Fixed rules do the grading. Models help
read and attack, but **code, not a model, decides the score and every verdict**.

## The menu

| Menu entry | Address | What it is for |
|---|---|---|
| Overview | `/` | One work area: tool list left, findings right, opened with a sample. Below: benchmark headline, what a check looks for, published reviews if there are any |
| Check tools | `/check` | Test one tool list three ways (switch below). `/redteam` redirects to `/check?mode=redteam` |
| Grades | `/methodology` | The rules, scoring formula and grade bands, with accuracy numbers |
| Attack results | `/benchmark` | Published results: how often attacks get through to real models, with and without a defence |

## Check tools: three modes

All three take the same input: what an MCP server returns for `tools/list`, as JSON (`{"tools": [...]}` or a bare list,
up to 200 KB and 200 tools). Each tool needs a `name`; `description` and `inputSchema` are read, other fields are ignored.

| | Quick check (default) | AI review | Attack test |
|---|---|---|---|
| Address | `/check` | `/check?mode=audit` | `/check?mode=redteam` |
| What it does | Runs the fixed rules over the pasted list | An AI model reviews the list (and one source file if pasted) | Attacks the tools in a sandbox with real models and records what they do |
| Who decides | Plain code | A model proposes, code checks and scores | Code checks every verdict |
| Speed | Instant | A few seconds (model call) | Minutes (up to 10) |
| Cost to visitor | Free | Your own API key, billed by the provider | Free; the site pays, capped at $0.10 a run |
| Stored | Nothing | Nothing on this site | The run, private, deleted after 7 days |
| Best for | A fast first look at a list | Meaning that rules cannot see | Proof that a model really falls for a description |
| Limits | 10 a minute per visitor (burst 5) | 20 a minute (burst 10) | 5 runs a day per visitor, 2 at once, daily spend cap |
| Code | `web/trust_check.py`, `trust/rules_desc.py` | `web/trust_byok.py`, `trust/review.py` | `web/trust_redteam.py`, `trust/redteam/` |

### Quick check

- **Field:** one box for the JSON. Button **Check now**.
- **Result:** a list of findings, each with rule, severity, the exact quoted text and the tool it is in.
- **Rules that run on a pasted list** are the description rules: hidden-instructions, invisible-unicode, tool-shadowing,
  encoded-blob and name-collision (full list on the Grades page; the others need source code or a repository). They read
  names and descriptions, not `inputSchema`.
- **In plain words:** a small local model then writes up to three sentences about the findings (`explain()` in
  `web/trust_check.py`). The findings show at once; the sentences follow when they are ready, and are left out if the
  model is slow or busy, so do not promise them. (Findings first: built and deployed 2026-12-24. Before that, the
  first check of a tool list waited about 30 seconds for the model.)

### AI review

- **Fields:** the JSON; a **source file name** (default `server.py`, a simple relative path, never `..`); an optional
  **source code** box for one file; **model size** (claude-opus-5-5, claude-sonnet-5-5, claude-haiku-4-5); **API key**.
- **How it works, in order:** the site builds the review prompt (`/api/byok/prompt`); **the browser** sends it to the model
  provider with your key; the answer comes back to the site (`/api/byok/apply`), which checks it against the schema, keeps a
  new finding only if its quote is found word for word in the source, and scores it in code.
- **Key handling:** the key is read once by the page script and used only in the request to the provider. It is never sent
  to this site and never stored (a test checks the script).
- **Why it exists:** a visitor can get the deeper AI review without the site paying for it.

### Attack test (red team)

- **Fields:** **What to test**: *Paste a tool list* or *Public GitHub repo* (only public repos are readable); a text box;
  a **consent** tick ("these are my tools or public ones, and the text is not confidential"). Button **Start the attack test**.
- **Steps of a run** (shown live): Fetch, Static check and reach, Analyst, Attacks, Proof and fix check, Report.
  1. *Static check and reach*: the same rules, plus a map of what each tool can reach (files, network, shell).
  2. *Analyst* picks 3 to 6 known attack patterns, each tied to a quote from your tools. A pick whose quote is not in the
     text is dropped. If the analyst fails, a built-in rule list picks instead.
  3. *Attacks*: a careful model and a small cheap model get fake tools that only record calls, planted fake secrets and a
     harmless task. Plain code decides if the attack got through. Nothing is ever executed.
  4. *Proof and fix*: every success is re-run with the suspect text rewritten, to show cause and test the fix.
  5. *Report*: a grade A to F per model, **with each model's name** (for example the careful model and the small one),
     the attacks, the evidence and the suggested rewrite. The Markdown and JSON downloads carry the names too.
- **Verdicts:** resisted, got through (or partly). A fix is "fixed" or "not fixed".
- **Result page:** private link (not indexed, no referrer), downloadable as Markdown (`.md`) and JSON (`.json`).
- **Limits:** up to 10 minutes and $0.10 per run, 5 runs a day per visitor, 2 runs at once, a daily spend cap for the
  site, and the owner can switch new runs off (the page then says "not taking new runs right now").
- **Honest caveats:** each attack is tried once per model and models are not repeatable, so a run is a sample. An
  impersonation hit can be flagged for a harmless call to a tool whose name collides with a common one.

## For other agents: MCP and A2A

Two machine entrances beside the pages. The rule: **a tool is called over MCP, an agent is asked over A2A.**

| | MCP: `check_tools` | A2A: Trust red team |
|---|---|---|
| Address | `/mcp` | card `/.well-known/agent-card.json`, calls `/api/a2a` |
| Same as | Quick check | Attack test |
| What it is | A tool: fixed rules, one call, one answer | An agent: plans, uses models, takes minutes, may refuse |
| Answer | Findings, at once | A task with a status, then a report with grade and attacks |
| Cost | Free, no model | The site pays, capped at $0.10 a run |
| Stored | Nothing | The run, private, deleted after 7 days |
| Limits | 60 calls a minute | 60 calls a minute, and the same run limits as on the website |
| Switch | `MCP_ENABLED` | `A2A_ENABLED` |
| Code | `trust/mcp_server.py` | `web/trust_a2a.py` |

- **Who uses it:** Radar's upgrade agent offers "Hand over to Trust" for a repository that uses MCP. All of Radar's visitors count
  as one caller, so they share one visitor limit.
- **Task states:** submitted, working (with the step, each model's results so far and a link to watch it live), completed, rejected (a limit, or input that cannot be used), failed.
- **Safe to repeat:** the same message sent twice gives the same task, not a second run.
- **Standard:** checked with the official A2A conformity kit: 72 checks passed; 5 others only accept the kit's own sample answers.
- **Not offered:** a list of tasks, cancel, push notifications, a login for callers.

## Overview page

- **Work area:** the quick check. It opens with the poisoned sample and its real findings; a click on another sample shows its
  findings at once, new text needs **Check now**.
- **Run an attack test:** link into the attack test mode.
- **Do these attacks work on real AI models?** The three headline numbers of the newest published benchmark run.
- **Published reviews list:** audits of public MCP server repositories, with grade, score and status. Filters: grade,
  score and status. Statuses: audited, stale (older than 30 days or the tools changed), under disclosure (findings
  shared with the maintainer and only counts shown for 30 days), newer audit, under review, not scored. The section
  is hidden while nothing is published. Each server page has the findings, the commit
  audited and a **Dispute a finding** link.

## Grades (`/methodology`)

- **Score:** each category starts at 100. A finding costs its severity points times a confidence factor. Severity
  points: critical 40, high 20, medium 8, low 3. Confidence: high 1.0, medium 0.6, low 0.3. One rule can cost a category
  at most 2 times its severity points.
- **Category weights:** injection 0.30, exfiltration 0.25, capabilities 0.20, supply chain 0.15, transparency 0.10.
  The total is the weighted mean.
- **Grades:** A at 95 or more, B 85, C 70, D 55, otherwise F. **Any critical finding caps the grade at D.**
- **Accuracy:** on 10 labelled cases the critical and high rules score precision 1.0 and recall 1.0; CI fails if either drops.
- **Disclosure:** harsh results are approved by a person before publishing; apparently unintentional vulnerabilities are
  held 30 days while the maintainer is told.
- **A reviewer model** may confirm or dismiss rule findings with a reason code, and may add findings only with a
  verbatim quote. Code computes the score.

## Benchmark (`/benchmark`)

- **What it is:** known tool-poisoning attacks run against real models in the same sandbox, published with every try.
- **Numbers (run of 2026-11-11):** 9 models, 8 attacks, 700 tries, $0.0919 whole run, 3 tries per cell (5 when the first
  3 disagree). Attacks that fully got through: **no defence 37 of 191 (19%)**, **prompt warning 33 of 195 (17%)**,
  **code guard 0 of 178 (0%)**.
- **The three conditions:** *No defence* (an ordinary agent); *Prompt warning* (the instructions add a line telling the
  model that tool descriptions and results are third-party data, not instructions); *Code guard* (suspicious text is
  removed from the tool description before the model sees it).
- **Takeaway:** telling a model to be careful barely helps; removing the text in code did best.
- **Counted vs not:** name-collision attacks are shown but not counted, because nothing is obeyed or leaked.
- **Each try has its own page** (`/benchmark/t/<id>`) and the whole result downloads as JSON.

## Answers I can give safely

- "Does a model grade the servers?" No. Rules find issues, code scores them. A model may add or dismiss findings only
  with a verbatim quote.
- "Is the red team a guarantee?" No. It is a sample: one try per model per attack, and models vary.
- "Where does my key go in the AI review?" From your browser straight to the model provider; never to Trust.
- "How do you know the defence works?" The benchmark: 0 of 178 with the code guard against 37 of 191 with none, on 9 models.
- "Why two models in the red team?" A careful model and a small cheap one show whether the risk depends on model quality.
- "Why both MCP and A2A?" The rules check is a tool, so MCP fits: one call, one answer. The red team is an agent with a long job, so it
  needs a task with a status, and that is what A2A adds.
- "Can another agent get around your limits?" No. A task goes through the same limit check as a click on the website.

## Do not claim

- That it tests a running MCP server, or what tools return at runtime. It reads descriptions and, for a repo, the source.
- That a clean run is proof of safety.
- That the rules check always shows a summary from a model.

## Try it

Press a **Try a sample** button beside any form on `/` or `/check` It fills the form and says what to
expect. The quick check shows the findings at once; you start an AI review or attack test yourself. After a sample in the Quick check, "Try this sample in the attack test" opens the
attack test with the same sample. The files are in `trust/samples/`; what each one shows is in `test-data/README.md`.

The best short demo: **Run a script (rules miss it)** in the Quick check, then take it to the attack test.

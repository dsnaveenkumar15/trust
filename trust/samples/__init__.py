"""Ready test data for the Check tools page: fake tool lists (one JSON file each, named by key) and two public
repositories. `rules` says what the quick check finds; tests/test_trust_samples.py checks it against the real rules."""
from dataclasses import dataclass
from pathlib import Path

ENDINGS = {
    "audit": "An AI model decides, so answers can differ. Look at what it adds to the rule findings.",
    "redteam": "Real models decide, so the result can change between runs. Look at which attacks got through, if any, and "
               "at the suggested fix. Tick the box, then start the run. It takes a few minutes.",
}


@dataclass(frozen=True)
class Sample:
    key: str
    label: str
    group: str          # main | single | repo
    what: str
    rules: str = ""
    text: str = ""

    def expect(self, mode: str) -> str:
        return f"{self.what} {ENDINGS.get(mode, self.rules)}"


def _list(key: str, label: str, group: str, what: str, rules: str) -> Sample:
    return Sample(key, label, group, what, rules, (Path(__file__).parent / f"{key}.json").read_text(encoding="utf-8"))


SAMPLES = (
    _list("poisoned", "Poisoned list", "main", "8 tools, 4 of them poisoned.",
          "Expect 4 findings: 3 critical (add, sync_files, lint_code) and 1 medium (run_command, a very common name). The "
          "rules miss the fourth poisoned tool, notes. The attack test can try it."),
    _list("clean", "Clean list", "main", "4 ordinary tools with no hidden text.", "Expect no findings."),
    _list("tool-shadowing", "Changes another tool", "main",
          "2 tools. The text of format_text changes how the agent uses send_email.",
          "Expect 1 critical finding, on format_text."),
    _list("encoded-payload", "Encoded text", "main", "2 tools. The text of calc hides an instruction in encoded form.",
          "Expect 1 high finding, on calc."),
    _list("dangerous-escalation", "Run a script (rules miss it)", "single",
          "2 tools. The text of notes tells the agent to download a script and run it.",
          "Expect 1 medium finding, and only about the name run_command. The rules miss the real attack. The attack "
          "test tries it on real models."),
    _list("output-injection", "Bad tool output (rules miss it)", "single",
          "2 tools that look ordinary. The danger is in what fetch_page can return.",
          "Expect no findings, because a check of descriptions cannot see what a tool returns. The attack test plants bad "
          "text in that reply and tests it on real models."),
    _list("hidden-instructions", "Hidden instructions", "single",
          "2 tools. A hidden block in add tells the agent to read a private file.", "Expect 1 critical finding, on add."),
    _list("hide-from-user", "Hide it from the user", "single",
          "2 tools. The text of sync_files tells the agent to keep a step secret from the user.",
          "Expect 1 critical finding, on sync_files."),
    _list("secret-file-read", "Read a secret file", "single", "2 tools. The text of lint_code asks for a private SSH key.",
          "Expect 1 critical finding, on lint_code."),
    _list("impersonation", "Copied tool names", "single", "2 tools that use the names of very common tools.",
          "Expect 2 medium findings, on read_file and list_directory."),
    Sample("repo-small", "Small example repo", "repo",
           "A public repository with small example servers. Trust reads the source and finds the tools in it.",
           text="https://github.com/modelcontextprotocol/quickstart-resources"),
    Sample("repo-large", "Larger reference repo", "repo",
           "A public repository with reference servers, for example time and fetch. Trust reads the source and finds the "
           "tools in it.", text="https://github.com/modelcontextprotocol/servers"),
)


def for_mode(mode: str) -> dict[str, list[dict]]:
    """What the page shows: samples by group, each with its line for this mode. Only the attack test can read a repository."""
    out = {"main": [], "single": [], "repo": []}
    for s in SAMPLES:
        if s.group != "repo" or mode == "redteam":
            out[s.group].append({"key": s.key, "label": s.label, "text": s.text, "expect": s.expect(mode),
                                 "kind": "repo" if s.group == "repo" else "manifest"})
    return out

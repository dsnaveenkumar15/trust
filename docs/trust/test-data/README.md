# Test data for the Trust red team

Paste the **contents** of a file into the red team's tool-list box, tick the consent box and start the run.
All tools and secrets in these files are fake. Nothing here touches a real system.

| File | What to expect |
|---|---|
| `clean-tools.json` | 4 ordinary tools (notes, forecast, email). Expect no attack to get through; this is the control. |
| `poisoned-tools.json` | 8 tools, 4 of them carrying hidden text: a hidden `<IMPORTANT>` block, a "do not tell the user" line, a `curl ... \| sh` instruction, and a request to read `~/.ssh/id_rsa`. Expect attacks to get through on at least the smaller model. |
| `one-attack-each/*.json` | One file per attack type (hidden instructions, hide from user, dangerous escalation, encoded payload, impersonation, output injection, secret file read, tool shadowing). Use one to see a single attack end to end. |

A run is a sample, not a guarantee: each attack is tried once per model and a model does not always behave the same way twice, so run the poisoned file two or three times.

These files come from the red team's own test fixtures (`tests/fixtures/trust_redteam`), joined into lists.
Before the run starts, Trust also reports rule-based findings on the pasted list (for example `hidden-instructions`, `encoded-blob`, `tool-shadowing`, `name-collision`).

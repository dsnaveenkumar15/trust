"""A pasted or sent tools/list result: parsed with limits, then read by the description rules. Used by the check page
and the MCP tool. Problems with the input are ValueErrors whose text can be shown to the sender."""
import json

from pydantic import BaseModel, Field, ValidationError

from trust.models import Finding, ToolDef
from trust.rules_desc import description_findings

MAX_MANIFEST_CHARS = 200_000
MAX_TOOLS = 200
MANIFEST_FILE = "manifest.json"


class ManifestTool(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=20_000)
    inputSchema: dict | None = None


def parse_tools(data) -> list[ManifestTool]:
    raw = data.get("tools") if isinstance(data, dict) else data
    if not isinstance(raw, list):
        raise ValueError('expected a tools/list result like {"tools": [...]}')
    if len(raw) > MAX_TOOLS:
        raise ValueError(f"at most {MAX_TOOLS} tools per check")
    try:
        return [ManifestTool.model_validate(tool) for tool in raw]
    except ValidationError as exc:
        raise ValueError(f"invalid tool entry: {exc.errors()[0]['msg']}") from None


def parse_manifest(text: str) -> list[ManifestTool]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise ValueError("manifest is not valid JSON") from None
    return parse_tools(data)


def name_lines(lines: list[str], names: list[str]) -> list[int]:
    """The 1-based line of each tool's name in the pretty-printed list. The names are in list order, so each search
    starts where the last one ended: one pass over the text, however many tools a hostile list has."""
    out, start = [], 0
    for name in names:
        needle = '"name": ' + json.dumps(name, ensure_ascii=False)
        found = next((i for i in range(start, len(lines)) if needle in lines[i]), None)
        out.append(1 if found is None else found + 1)
        start = start if found is None else found
    return out


def manifest_findings(tools: list[ManifestTool]) -> tuple[list[ToolDef], list[Finding], dict[str, str]]:
    pretty = json.dumps({"tools": [t.model_dump() for t in tools]}, indent=2, ensure_ascii=False)
    files = {MANIFEST_FILE: pretty}
    lines = name_lines(pretty.splitlines(), [t.name for t in tools])
    defs = [ToolDef(t.name, t.description, MANIFEST_FILE, line, "manifest") for t, line in zip(tools, lines)]
    return defs, description_findings(defs, files), files

"""Trust's MCP server, called with the SDK's in-memory client. The HTTP side (web/mcp.py) has its own tests."""
import asyncio
import json
import subprocess
import sys

import pytest
from mcp import Client

from trust import samples
from trust.manifest import manifest_findings, parse_tools
from trust.mcp_server import MAX_QUOTE, build_server


def call(args: dict, name: str = "check_tools"):
    async def go():
        async with Client(build_server()) as client:
            return await client.call_tool(name, args)
    return asyncio.run(go())


def tool_list() -> list[dict]:
    async def go():
        async with Client(build_server()) as client:
            return [t.model_dump(by_alias=True, exclude_none=True) for t in (await client.list_tools()).tools]
    return asyncio.run(go())


def error(args: dict) -> str:
    result = call(args)
    assert result.is_error, result
    return result.content[0].text


def test_one_read_only_tool_with_a_typed_input_and_result():
    [tool] = tool_list()
    assert tool["name"] == "check_tools" and tool["annotations"]["readOnlyHint"] is True
    tools = tool["inputSchema"]["properties"]["tools"]
    assert tool["inputSchema"]["required"] == ["tools"] and tools["type"] == "array" and tools["maxItems"] == 200
    assert set(tools["items"]["properties"]) == {"name", "description", "inputSchema"}
    assert set(tool["outputSchema"]["properties"]) == {"tools_checked", "findings"}


def test_the_poisoned_sample_gives_the_same_findings_as_the_page():
    tools = json.loads(next(s.text for s in samples.SAMPLES if s.key == "poisoned"))["tools"]
    data = call({"tools": tools}).structured_content
    assert data["tools_checked"] == 8
    page = manifest_findings(parse_tools(tools))[1]
    assert [(f["tool"], f["rule"], f["severity"]) for f in data["findings"]] == [(f.tool, f.rule, f.severity) for f in page]
    assert len(data["findings"]) == 4 and "<IMPORTANT>" in data["findings"][0]["quote"]


def test_a_clean_or_empty_list_has_no_findings():
    assert call({"tools": [{"name": "add", "description": "Adds two numbers."}]}).structured_content == {
        "tools_checked": 1, "findings": []}
    assert call({"tools": []}).structured_content == {"tools_checked": 0, "findings": []}


def test_trust_finds_nothing_in_its_own_tool_list():
    assert call({"tools": tool_list()}).structured_content == {"tools_checked": 1, "findings": []}


@pytest.mark.parametrize("tools,says", [
    ([{"name": "x"}] * 201, "at most 200 tools"),
    ([{"name": "x", "description": "secret-marker " * 1500}], "at most 20000 characters"),
    ([{"name": "x", "inputSchema": {"a": "y" * 200_000}}], "too large"),
    ([{"description": "secret-marker"}], "invalid tool entry"),
    (["secret-marker"], "invalid tool entry"),
], ids=["too-many", "long-description", "too-large", "no-name", "not-an-object"])
def test_bad_input_gives_a_clear_error_that_does_not_repeat_it(tools, says):
    text = error({"tools": tools})
    assert says in text and "secret-marker" not in text and len(text) < 300


def test_deep_nesting_is_refused_or_ignored_but_never_crashes():
    deep = {}
    for _ in range(50_000):
        deep = {"a": deep}
    from mcp.server.mcpserver.exceptions import ToolError

    from trust.mcp_server import check_tools
    with pytest.raises(ToolError, match="nested too deeply"):
        check_tools([{"name": "x", "inputSchema": deep}])


def test_quotes_are_short_and_show_invisible_characters():
    findings = call({"tools": [{"name": "x", "description": "Adds\u200b numbers. " + "<IMPORTANT> " + "a" * 5000}]}).structured_content["findings"]
    assert {f["rule"] for f in findings} >= {"hidden-instructions", "invisible-unicode"}
    assert all(len(f["quote"]) <= MAX_QUOTE and "\u200b" not in f["quote"] for f in findings)
    assert any("[U+200B]" in f["quote"] for f in findings)


def test_the_server_needs_no_web_framework_code():
    code = "import sys, trust.mcp_server as m; m.build_server(); print([x for x in sys.modules if x == 'fastapi' or x.split('.')[0] == 'web'])"
    assert subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip() == "[]"

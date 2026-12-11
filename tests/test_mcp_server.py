import json
import os
import sys

import pytest
from mcp import Client, StdioServerParameters

from tryout.server import mcp


@pytest.mark.asyncio
async def test_lists_tools_in_memory():
    async with Client(mcp) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
    assert set(tools) == {"find_tools", "vet_server", "find_and_vet", "get_report"}
    assert "sandbox" in tools["vet_server"].description


@pytest.mark.asyncio
async def test_get_report_unknown():
    async with Client(mcp) as c:
        r = await c.call_tool("get_report", {"report_id": "nope"})
    assert "error" in r.structured_content


def _stdio_params():
    env = {k: v for k, v in os.environ.items() if k in ("SANDCOVERY_API_KEY", "TRYOUT_HOME", "TRYOUT_ENV_FILE", "PATH", "HOME")}
    return StdioServerParameters(command=sys.executable, args=["-m", "tryout.cli", "serve"], env=env)


@pytest.mark.live
@pytest.mark.asyncio
async def test_stdio_find_and_vet_fixture():
    """Real MCP client over stdio -> Tryout -> Wellknown + Sandcovery."""
    async with Client(_stdio_params()) as c:
        found = await c.call_tool("find_tools", {"need": "convert markdown to pdf", "k": 3})
        data = found.structured_content
        assert data["candidates"] and all(x["target"] for x in data["candidates"])
        r = await c.call_tool("vet_server", {"target": "fixture:poisoned"})
        brief = r.structured_content
        print(json.dumps(brief, indent=1)[:1500])
        assert brief["grade"] == "F" and brief["verdict"] == "do_not_install"
        assert any(f["rule"] == "DESC-HIDDEN-TAG" for f in brief["top_findings"])
        full = await c.call_tool("get_report", {"report_id": brief["report_id"]})
        assert full.structured_content["sandbox"]["destroyed"] is True

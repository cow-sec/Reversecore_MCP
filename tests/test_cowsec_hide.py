"""cow-sec fork: REVERSECORE_HIDE_TOOLS hides report, case and memory tools (list and call)."""
import asyncio
import importlib.util
from pathlib import Path

import pytest

fastmcp = pytest.importorskip("fastmcp")
_spec = importlib.util.spec_from_file_location(
    "cowsec_hide", Path(__file__).resolve().parents[1] / "reversecore_mcp" / "core" / "cowsec_hide.py")
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)


def test_expand_groups_and_names():
    names = H.expand("@report, set_timezone,@report,@nope")
    assert names[0] == "start_report_session" and names[-1] == "set_timezone"
    assert len(names) == len(set(names)) and "create_analysis_report" in names
    assert H.expand("") == []


def test_hidden_tools_leave_the_list_and_refuse_calls():
    m = fastmcp.FastMCP("x")

    @m.tool()
    def create_case_state() -> str:
        return "case"

    @m.tool()
    def run_file() -> str:
        return "file"

    assert H.hide_tools(m, "@case") and "create_case_state" in H.expand("@case")

    async def go():
        async with fastmcp.Client(m) as c:
            assert [t.name for t in await c.list_tools()] == ["run_file"]
            with pytest.raises(Exception, match="Unknown tool"):
                await c.call_tool("create_case_state", {})
            assert (await c.call_tool("run_file", {})).data == "file"
    asyncio.run(go())


def test_unset_hides_nothing(monkeypatch):
    monkeypatch.delenv("REVERSECORE_HIDE_TOOLS", raising=False)
    assert H.hide_tools(fastmcp.FastMCP("y")) == []

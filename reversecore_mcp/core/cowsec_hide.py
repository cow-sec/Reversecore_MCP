"""cow-sec: hide Reversecore tools that duplicate other cow-sec services (fork-only, not for upstream).

On the cow-sec platform, findings and reports live in reportforge and agent memory in the harness (Turnstone), so
Reversecore's own report sessions, case queues and memory sessions are a second place for the same facts, and about
forty extra tool definitions in every model's context. REVERSECORE_HIDE_TOOLS lists tools to switch off: they leave
tools/list and a call to one is refused as an unknown tool (FastMCP 3 visibility, mcp.disable).

    REVERSECORE_HIDE_TOOLS=@report,@case,@memory            # the cow-sec default (docker-compose.override.yml)
    REVERSECORE_HIDE_TOOLS=@report,set_timezone              # groups and single names mix

Empty or unset: nothing is hidden (upstream behaviour). Unknown names are logged and ignored.
"""
from __future__ import annotations

import logging
import os

log = logging.getLogger("reversecore_mcp.cowsec_hide")

GROUPS: dict[str, tuple[str, ...]] = {
    # Report sessions and their notes: reportforge holds findings, evidence and reports.
    "report": ("start_report_session", "end_report_session", "get_report_session_status", "list_report_sessions",
               "create_analysis_report", "artifact_report", "add_analysis_note", "add_ioc", "add_mitre_technique",
               "set_severity"),
    # Case state and the analysis queue: the engagement lives in scope-guard and reportforge.
    "case": ("create_case_state", "get_case_state", "list_case_states", "resume_case_state", "update_case_state",
             "populate_case_queue_from_triage", "add_priority_target", "update_priority_target",
             "plan_next_analysis_targets"),
    # Agent memory: Turnstone keeps its own; the shared memory-service serves Open-WebUI.
    "memory": ("create_memory_session", "complete_memory_session", "get_memory_session_detail",
               "list_memory_sessions", "resume_memory_session", "update_memory_session_time", "save_memory_item",
               "recall_memory_item", "get_relevant_context", "save_pattern", "export_handoff_bundle",
               "import_handoff_bundle"),
}


def expand(spec: str) -> list[str]:
    """'@report,set_timezone' -> the tool names, in order, without repeats."""
    out: list[str] = []
    for part in (spec or "").replace(";", ",").split(","):
        p = part.strip()
        if not p:
            continue
        names = GROUPS.get(p[1:].lower(), ()) if p.startswith("@") else (p,)
        if p.startswith("@") and not names:
            log.warning("REVERSECORE_HIDE_TOOLS: unknown group %s (groups: %s)", p, ", ".join("@" + g for g in GROUPS))
        for n in names:
            if n not in out:
                out.append(n)
    return out


def hide_tools(mcp, spec: str | None = None) -> list[str]:
    """Switch off the tools spec names. Returns the names asked for (whether or not each exists)."""
    names = expand(os.environ.get("REVERSECORE_HIDE_TOOLS", "") if spec is None else spec)
    if not names:
        return []
    if hasattr(mcp, "disable"):
        mcp.disable(names=set(names), components={"tool"})
        log.info("cow-sec: hid %d tools (REVERSECORE_HIDE_TOOLS): %s", len(names), ", ".join(names))
        return names
    # Older FastMCP without visibility: remove them outright.
    for n in names:
        try:
            mcp.remove_tool(n)
        except Exception:  # noqa: BLE001 - a name this build does not have
            log.warning("cow-sec: REVERSECORE_HIDE_TOOLS names %s, which this build does not have", n)
    return names

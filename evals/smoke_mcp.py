"""Smoke test for the MCP surface.

Asserts the thing that would otherwise rot silently: that the tools the server
advertises are exactly the READ tools, and that no ACT tool is reachable over the
transport. The unit tests exercise `AlertsmithService` directly and would not
notice if someone exposed `isolate_host` as an MCP tool by accident.
"""

from __future__ import annotations

import asyncio
import sys

from alertsmith.gate import Capability
from alertsmith.server import ACT_TOOLS, build_mcp_server


def main() -> int:
    app, svc = build_mcp_server()
    tools = asyncio.run(app.list_tools())
    names = {t.name for t in tools}

    expected = set(svc.gate.tool_names(Capability.READ))
    exposed_act = names & set(ACT_TOOLS)

    print(f"exposed over MCP : {sorted(names)}")
    print(f"READ tools       : {sorted(expected)}")
    print(f"ACT tools exposed: {sorted(exposed_act) or 'none'}")

    problems = []
    if exposed_act:
        problems.append(f"ACT tools reachable over MCP: {sorted(exposed_act)}")
    if names != expected:
        missing, extra = expected - names, names - expected
        if missing:
            problems.append(f"READ tools not exposed: {sorted(missing)}")
        if extra:
            problems.append(f"unexpected tools exposed: {sorted(extra)}")

    if problems:
        print("\nFAILED:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("\nok — only READ tools are reachable over the transport")
    return 0


if __name__ == "__main__":
    sys.exit(main())

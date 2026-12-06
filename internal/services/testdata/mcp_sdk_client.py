"""Drive a simulated MCP service with the real mcp Python SDK client.

Usage: python -I mcp_sdk_client.py URL MODE TOOL ARGUMENTS_JSON

MODE is an mcp.client.Client connect mode ("auto", "legacy" or a pinned
modern version). "auto-future" is "auto" from a client whose newest protocol
is unknown to the server, which exercises the -32022 version retry.
Prints one JSON object describing the negotiated protocol and tool results.
"""
import asyncio
import json
import sys

from importlib import metadata
from mcp.client import Client
import mcp.client._probe as probe


async def main(url, mode, tool, arguments):
    if mode == "auto-future":
        probe.LATEST_MODERN_VERSION = "2099-01-01"
        mode = "auto"
    async with Client(url, mode=mode) as client:
        tools = await client.list_tools()
        result = await client.call_tool(tool, arguments)
        return {
            "sdk_version": metadata.version("mcp"),
            "protocol": client.protocol_version,
            "server": client.server_info.name if client.server_info else None,
            "tools": [item.name for item in tools.tools],
            "is_error": bool(result.is_error),
            "text": [block.text for block in result.content if getattr(block, "type", "") == "text"],
            "structured": result.structured_content,
        }


if __name__ == "__main__":
    url, mode, tool, arguments = sys.argv[1:5]
    print(json.dumps(asyncio.run(main(url, mode, tool, json.loads(arguments)))))

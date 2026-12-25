"""Stdio MCP server exposing public NVD/KEV/EPSS metadata tools."""
from __future__ import annotations

from typing import Any, Literal


def register_cve_tools(server: Any) -> Any:
    """Register the shared CVE tool surface on an existing FastMCP server."""
    from .search import intel_sync_status as intel_sync_status_impl
    from .search import lookup_cve as lookup_cve_impl
    from .search import search_cves as search_cves_impl
    from .source import cve_source_status as cve_source_status_impl
    from .source import set_cve_source as set_cve_source_impl

    @server.tool()
    def lookup_cve(cve_id: str) -> dict[str, Any]:
        """Look up public CVE metadata from live NVD by default, or the local index in local mode.

        Results may include CISA KEV and FIRST EPSS metadata. This tool returns
        vulnerability metadata only; it does not provide exploit payloads or
        malware samples. Remote mode does not download the full NVD corpus.
        """
        return lookup_cve_impl(cve_id)

    @server.tool()
    def search_cves(
        q: str,
        limit: int = 20,
        min_cvss: float | None = None,
        kev_only: bool = False,
    ) -> dict[str, Any]:
        """Search public CVE metadata in NVD by default or the local FTS index in local mode.

        The result is hard-capped at 20 records. No exploit payloads or malware
        samples are included; local mode uses the optional downloaded index.
        """
        return search_cves_impl(q, limit=limit, min_cvss=min_cvss, kev_only=kev_only)

    @server.tool()
    def intel_sync_status() -> dict[str, Any]:
        """Read local NVD index freshness metadata; never downloads or starts a sync."""
        return intel_sync_status_impl()

    @server.tool()
    def set_cve_source(mode: Literal["remote", "local"]) -> dict[str, Any]:
        """Persist remote or local CVE mode; selecting local never downloads the index."""
        return set_cve_source_impl(mode)

    @server.tool()
    def cve_source_status() -> dict[str, Any]:
        """Report the active CVE source and, in local mode, the local index status."""
        return cve_source_status_impl()

    # Keep the public MCP names while avoiding Python's nested tool names
    # shadowing the imported service functions.
    return server


def create_server():
    """Create the standalone CVE MCP server with optional SDK dependency."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError(
            "MCP support is optional; install with: pip install 'cyber-defense-skills[mcp]'"
        ) from exc
    return register_cve_tools(FastMCP("CYBER-DEFENSE-SKILLS public CVE metadata"))


def main() -> int:
    """Run the CVE MCP server over stdio."""
    create_server().run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Read-only MCP tools for operator-supplied offline MCP inventory documents."""
from __future__ import annotations

from typing import Any, Literal

from engine.mcp_inventory import (
    McpInventoryError,
    create_snapshot,
    diff_snapshots,
    inventory_fingerprint,
    load_inventory_file,
    load_snapshot_file,
)

_COLLECTIONS = ("servers", "tools", "prompts", "resources", "dependencies", "permissions")


def _load_workspace_file(workspace: Any, value: str, *, label: str, loader: Any) -> Any:
    path, identity = workspace._resolve_file_with_identity(value, label=label)
    return loader(path, expected_identity=identity)


def _incomplete(message: str, *, schema: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"status": "INCOMPLETE", "limitations": [message]}
    if schema is not None:
        result["schema"] = schema
    return result


def _register_list_tool(server: Any, workspace: Any) -> None:
    @server.tool()
    def list_mcp_inventory(
        inventory_path: str,
        collection: Literal["servers", "tools", "prompts", "resources", "dependencies", "permissions"] = "tools",
        offset: int = 0,
        limit: int = 25,
    ) -> dict[str, Any]:
        """List one page of a local inventory without connecting or invoking tools."""
        workspace.record_tool_audit("list_mcp_inventory")
        if type(offset) is not int or offset < 0:
            return workspace._bounded(_incomplete("offset must be a non-negative integer", schema="cds.mcp-inventory/1"))
        if type(limit) is not int or not 1 <= limit <= 100:
            return workspace._bounded(_incomplete("limit must be an integer from 1 to 100", schema="cds.mcp-inventory/1"))
        try:
            inventory = _load_workspace_file(workspace, inventory_path, label="inventory_path", loader=load_inventory_file)
        except (McpInventoryError, ValueError, OSError):
            return workspace._bounded(_incomplete("inventory could not be safely loaded or validated", schema="cds.mcp-inventory/1"))
        records = inventory[collection]
        page = records[offset : offset + limit]
        counts = {name: len(inventory[name]) for name in _COLLECTIONS}
        return workspace._bounded({
            "schema": inventory["schema"],
            "status": "UNKNOWN",
            "source_label": inventory["source_label"],
            "generated_at": inventory["generated_at"],
            "inventory_fingerprint": inventory_fingerprint(inventory),
            "counts": counts,
            "collection": collection,
            "offset": offset,
            "count": len(page),
            "next_offset": offset + len(page) if offset + len(page) < len(records) else None,
            "records": page,
            "limitations": inventory["limitations"] + ["Inventory metadata is operator-supplied and is not authenticated by this tool."],
        })


def _register_create_snapshot_tool(server: Any, workspace: Any) -> None:
    @server.tool()
    def create_mcp_snapshot(inventory_path: str) -> dict[str, Any]:
        """Create a deterministic snapshot from a local inventory; writes no files."""
        workspace.record_tool_audit("create_mcp_snapshot")
        try:
            inventory = _load_workspace_file(workspace, inventory_path, label="inventory_path", loader=load_inventory_file)
            return workspace._bounded(create_snapshot(inventory))
        except (McpInventoryError, ValueError, OSError):
            return workspace._bounded({
                "schema": "cds.mcp-snapshot/1", **_incomplete("inventory could not be safely loaded or validated")
            })


def _register_get_snapshot_tool(server: Any, workspace: Any) -> None:
    @server.tool()
    def get_mcp_snapshot(snapshot_path: str) -> dict[str, Any]:
        """Read and verify one bounded snapshot stored inside the workspace."""
        workspace.record_tool_audit("get_mcp_snapshot")
        try:
            snapshot = _load_workspace_file(workspace, snapshot_path, label="snapshot_path", loader=load_snapshot_file)
            return workspace._bounded(snapshot)
        except (McpInventoryError, ValueError, OSError):
            return workspace._bounded({
                "schema": "cds.mcp-snapshot/1", **_incomplete("snapshot could not be safely loaded or verified")
            })


def _register_diff_tool(server: Any, workspace: Any) -> None:
    @server.tool()
    def diff_mcp_snapshots(
        after_snapshot_path: str,
        before_snapshot_path: str = "",
    ) -> dict[str, Any]:
        """Compare local snapshots; missing or invalid baselines never mean SAFE."""
        workspace.record_tool_audit("diff_mcp_snapshots")
        try:
            after = _load_workspace_file(workspace, after_snapshot_path, label="after_snapshot_path", loader=load_snapshot_file)
        except (McpInventoryError, ValueError, OSError):
            return workspace._bounded({
                "schema": "cds.mcp-diff/1", "status": "INCOMPLETE", "change_count": 0, "changes": [],
                "limitations": ["The current snapshot could not be safely loaded or verified."],
            })
        if not before_snapshot_path:
            return workspace._bounded(diff_snapshots(None, after))
        try:
            before = _load_workspace_file(workspace, before_snapshot_path, label="before_snapshot_path", loader=load_snapshot_file)
        except (McpInventoryError, ValueError, OSError):
            return workspace._bounded({
                "schema": "cds.mcp-diff/1", "status": "INCOMPLETE", "change_count": 0, "changes": [],
                "limitations": ["The baseline snapshot could not be safely loaded or verified."],
            })
        return workspace._bounded(diff_snapshots(before, after))


def register_mcp_inventory_tools(server: Any, workspace: Any) -> None:
    """Register offline inventory tools; no MCP server connection is attempted."""
    _register_list_tool(server, workspace)
    _register_create_snapshot_tool(server, workspace)
    _register_get_snapshot_tool(server, workspace)
    _register_diff_tool(server, workspace)

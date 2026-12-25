"""Local operator scope policy (operator-authored, CLI-managed).

The policy file ``<workspace>/var/policy/operator-scope.json`` (``var/`` is
git-ignored) is the OPERATOR's local statement of what live reads may ever
touch. It is written exclusively through this module's CLI:

    python -m integrations.operator_policy set <policy.json>
    python -m integrations.operator_policy show
    python -m integrations.operator_policy clear
    python -m integrations.operator_policy example

No MCP tool can create, modify or widen it: the tools only READ the file at
call time, so a CLI edit takes effect immediately. If the file is absent,
the network-facing operator tools (``read_only_query`` with http-get or a
server SQL dialect, and ``inspect_file`` with a reputation lookup) fail
closed with the typed error ``SCOPE_POLICY_REQUIRED`` and make no
connection; purely local operations (workspace file reads, sqlite reads,
audit tail, credential listing) keep working.

The per-call scope object supplied by the client can only NARROW this
policy:

- every scope target must be covered by a policy target (host names must
  match exactly; IP addresses must sit inside a policy network; a scoped
  CIDR must be a subnet of a policy network);
- an IPv4 CIDR shorter than /24 or an IPv6 CIDR shorter than /64 is
  rejected UNLESS the policy lists that exact network;
- every scope ``allowed_paths`` entry must resolve under a policy root;
- scope ports must be a subset of the policy's allowed ports;
- if the policy's ``asset_domains`` mark the environment as ot, ics, plc,
  medical or vehicle, the per-target active check stays mandatory even
  when the client does not declare any domain.

The policy never contains secrets and is re-read on every call. It is
also re-VALIDATED on every read: if a listed root directory is later
removed, the policy becomes invalid and every tool call in the
workspace fails closed until the operator fixes the file. That is
deliberate — a stale policy must never silently degrade into no
policy.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

POLICY_SCHEMA = "cds.operator-scope-policy/1"
POLICY_DIR = "var/policy"
POLICY_FILENAME = "operator-scope.json"
_MAX_POLICY_BYTES = 64 * 1024


class OperatorPolicyError(ValueError):
    """Typed policy failure with a stable machine code."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def policy_file(workspace_root: Path) -> Path:
    return Path(workspace_root) / POLICY_DIR / POLICY_FILENAME


def load_policy(workspace_root: Path) -> dict[str, Any] | None:
    """Return the parsed policy, or None when absent (fail-closed callers
    turn None into SCOPE_POLICY_REQUIRED). Malformed policies raise
    POLICY_INVALID instead of being ignored."""
    path = policy_file(workspace_root)
    if not path.exists():
        return None
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise OperatorPolicyError(
            "POLICY_INVALID", f"the operator policy cannot be opened: {exc}"
        ) from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise OperatorPolicyError("POLICY_INVALID", "the operator policy path is not a regular file")
        if info.st_size > _MAX_POLICY_BYTES:
            raise OperatorPolicyError("POLICY_INVALID", "the operator policy exceeds 64 KiB")
        raw = os.read(descriptor, _MAX_POLICY_BYTES)
    finally:
        os.close(descriptor)
    try:
        policy = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise OperatorPolicyError(
            "POLICY_INVALID", f"the operator policy is not valid JSON: {exc}"
        ) from None
    return validate_policy(policy)


def validate_policy(policy: Any) -> dict[str, Any]:
    """Validate the policy structure; returns the parsed document."""
    from integrations.operator_scope import (
        _validate_domains,
        _validate_hosts,
        _validate_paths,
        _validate_ports,
    )

    if not isinstance(policy, dict):
        raise OperatorPolicyError("POLICY_INVALID", "the operator policy must be a JSON object")
    if policy.get("schema") != POLICY_SCHEMA:
        raise OperatorPolicyError(
            "POLICY_INVALID",
            f"the operator policy schema must be {POLICY_SCHEMA}",
        )
    targets = _validate_hosts(policy.get("targets"), "targets")
    ports = _validate_ports(policy.get("allowed_ports"))
    paths = _validate_paths(policy.get("allowed_paths"))
    domains = _validate_domains(policy.get("asset_domains"))
    note = policy.get("note")
    if note is not None and not isinstance(note, str):
        raise OperatorPolicyError("POLICY_INVALID", "note must be text")
    for root in paths:
        candidate = Path(root).expanduser()
        if not candidate.is_absolute():
            raise OperatorPolicyError(
                "POLICY_INVALID",
                f"policy allowed_paths roots must be absolute: {root[:128]}",
            )
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise OperatorPolicyError(
                "POLICY_INVALID",
                f"policy allowed_paths root does not exist: {root[:128]} ({exc})",
            ) from None
        if resolved == Path(resolved.anchor):
            raise OperatorPolicyError(
                "POLICY_INVALID",
                "a policy allowed_paths root may not be the filesystem root '/'",
            )
    return {
        "schema": POLICY_SCHEMA,
        "targets": targets,
        "allowed_ports": ports,
        "allowed_paths": paths,
        "asset_domains": domains,
        "note": note,
    }


def write_policy(workspace_root: Path, policy: Any) -> Path:
    """Validate and persist the policy. CLI-only; tools never call this."""
    document = validate_policy(policy)
    path = policy_file(workspace_root)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    import tempfile

    descriptor, tmp_name = tempfile.mkstemp(
        prefix=".operator-scope-", suffix=".json", dir=path.parent
    )
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2, sort_keys=True, ensure_ascii=False)
            stream.write("\n")
        os.replace(tmp_name, path)
    except OSError as exc:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise OperatorPolicyError(
            "POLICY_IO", f"the operator policy cannot be written: {exc}"
        ) from None
    os.chmod(path, 0o600)
    return path


def policy_allows_scope_target(scope_target: str, policy_targets: list[str]) -> bool:  # noqa: C901 - IP, CIDR and exact-host policy semantics are separate fail-closed branches
    """True when one scope target is covered by the policy.

    Host names must match exactly. An IP address must sit inside a policy
    network. A scoped CIDR must be a subnet of (or equal to) a policy
    network, and a scope CIDR shorter than /24 (IPv4) or /64 (IPv6) is only
    accepted when the policy lists that exact network.
    """
    candidate = scope_target.strip().casefold().rstrip(".")
    try:
        scope_network = ipaddress.ip_network(candidate, strict=False)
    except ValueError:
        scope_network = None
    if scope_network is None:
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            # Host name: exact match against policy entries.
            return candidate in policy_targets
        for policy_target in policy_targets:
            try:
                network = ipaddress.ip_network(policy_target, strict=False)
            except ValueError:
                continue
            if address.version == network.version and address in network:
                return True
        return False
    # CIDR floor: a scope may never widen beyond these prefixes even when a
    # wide policy network exists, unless the policy lists this exact network.
    floor = 24 if scope_network.version == 4 else 64
    if scope_network.prefixlen < floor:
        for policy_target in policy_targets:
            try:
                if ipaddress.ip_network(policy_target, strict=False) == scope_network:
                    return True
            except ValueError:
                continue
        return False
    for policy_target in policy_targets:
        try:
            network = ipaddress.ip_network(policy_target, strict=False)
        except ValueError:
            continue
        if (
            isinstance(scope_network, ipaddress.IPv4Network)
            and isinstance(network, ipaddress.IPv4Network)
            and scope_network.subnet_of(network)
        ) or (
            isinstance(scope_network, ipaddress.IPv6Network)
            and isinstance(network, ipaddress.IPv6Network)
            and scope_network.subnet_of(network)
        ):
            return True
    return False


def enforce_policy_narrowing(contract: Any, policy: dict[str, Any]) -> None:
    """Reject a scope that reaches beyond the operator policy.

    Raises ScopeError with stable codes; called from
    ``ScopeContract.from_payload`` when a policy exists.
    """
    from integrations.operator_scope import ScopeError

    for target in contract.targets:
        if not policy_allows_scope_target(target, policy["targets"]):
            raise ScopeError(
                "SCOPE_TARGET_NOT_IN_POLICY",
                f"scope target '{target[:128]}' is not covered by the local "
                "operator policy; ask the operator to extend the policy "
                "through its CLI, not the call",
            )
    for target in contract.active_check_targets:
        # The active-check acknowledgment list obeys the same coverage rule:
        # a blanket 0.0.0.0/0 acknowledgment cannot satisfy a per-target gate.
        if not policy_allows_scope_target(target, policy["targets"]):
            raise ScopeError(
                "SCOPE_TARGET_NOT_IN_POLICY",
                f"active_check_target '{target[:128]}' is not covered by the "
                "local operator policy; the acknowledgment must name targets "
                "inside the policy",
            )
    for port in contract.allowed_ports:
        if port not in policy["allowed_ports"]:
            raise ScopeError(
                "SCOPE_PORT_NOT_IN_POLICY",
                f"port {port} is not in the operator policy allowed_ports",
            )
    for path_value in contract.allowed_paths:
        if not _path_hangs_from_policy_root(path_value, policy["allowed_paths"]):
            raise ScopeError(
                "SCOPE_PATH_NOT_IN_POLICY",
                "allowed_paths entry does not resolve under any root written "
                "in the operator policy",
            )


def _path_hangs_from_policy_root(path_value: str, policy_roots: list[str]) -> bool:
    # The scope path is resolved the same way the tool would resolve it;
    # containment against the WORKSPACE is irrelevant here, so the check is
    # done directly against each policy root with a strict resolve.
    from pathlib import Path as _Path

    candidate = _Path(path_value).expanduser()
    if not candidate.is_absolute():
        # A workspace-relative extra root can never be proven to hang from a
        # policy root without the workspace context, which the caller (the
        # scope contract) does not carry. Such entries are rejected.
        return False
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return False
    if resolved == Path(resolved.anchor):
        return False
    for root in policy_roots:
        try:
            root_resolved = _Path(root).expanduser().resolve(strict=True)
        except OSError:
            continue
        if resolved.is_relative_to(root_resolved) and resolved != root_resolved.anchor:
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Manage the local operator scope policy "
            "(var/policy/operator-scope.json). MCP tools read this file but "
            "can never create or widen it."
        )
    )
    parser.add_argument(
        "--workspace", type=Path,
        default=Path(os.environ.get("CDS_MCP_WORKSPACE", Path.cwd())),
        help="workspace root (default: $CDS_MCP_WORKSPACE or the current directory)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    set_parser = sub.add_parser("set", help="validate and write the policy from a JSON file")
    set_parser.add_argument("policy_file", type=Path, help="path to the policy JSON document")
    sub.add_parser("show", help="print the current policy document")
    sub.add_parser("clear", help="remove the policy file (live reads then fail closed)")
    sub.add_parser("example", help="print an example policy document")
    args = parser.parse_args(argv)
    try:
        if args.command == "set":
            raw = args.policy_file.read_text(encoding="utf-8")
            document = json.loads(raw, object_pairs_hook=_reject_duplicate_json_keys)
            written = write_policy(args.workspace, document)
            print(f"policy written: {written}")
            return 0
        if args.command == "show":
            document = load_policy(args.workspace)
            if document is None:
                print("no operator policy is installed; live reads fail closed", file=sys.stderr)
                return 1
            print(json.dumps(document, indent=2, sort_keys=True))
            return 0
        if args.command == "clear":
            path = policy_file(args.workspace)
            try:
                path.unlink()
            except FileNotFoundError:
                print("no policy file was present")
                return 0
            print(f"policy removed: {path}")
            return 0
        if args.command == "example":
            print(json.dumps({
                "schema": POLICY_SCHEMA,
                "targets": ["127.0.0.1", "10.1.2.0/24", "inventory.internal.example"],
                "allowed_ports": [443, 5432],
                "allowed_paths": ["/var/log/myapp"],
                "asset_domains": [],
                "note": "operator-written; scope calls may only narrow this",
            }, indent=2, sort_keys=True))
            return 0
    except (OperatorPolicyError, ValueError, OSError) as exc:
        code = getattr(exc, "code", "POLICY_INVALID")
        print(f"{code}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

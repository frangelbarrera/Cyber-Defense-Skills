"""Local, operator-mediated authorization proofs for high-impact adapters.

The MCP never creates approvals. The operator creates a short-lived approval
through this CLI after reviewing an exact operation. The server can verify the
signature, binding and single-use state, but a signature is not proof of legal
identity or target ownership.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import secrets
import stat
import sys
import time
from pathlib import Path
from typing import Any

try:  # pragma: no cover - exercised when the optional secrets extra is absent
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    _CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover
    _CRYPTO_AVAILABLE = False

AUTH_DIR = Path("var/authorization")
PRIVATE_KEY_NAME = "operator-key.pem"
PUBLIC_KEY_NAME = "operator-key.pub"
APPROVAL_DIR_NAME = "approvals"
CONSUMED_NAME = "consumed"
SCHEMA = "htm.operator-authorization/1"
_MAX_APPROVAL_BYTES = 32 * 1024
_MAX_LIFETIME_SECONDS = 900


class AuthorizationError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _require_crypto() -> None:
    if not _CRYPTO_AVAILABLE:
        raise AuthorizationError(
            "AUTH_CRYPTO_NOT_IMPLEMENTED",
            "the cryptography extra is required for signed operator authorization",
        )


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise AuthorizationError("AUTH_PAYLOAD_INVALID", "authorization payload is not canonicalizable") from exc


def payload_digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def authorization_paths(root: Path) -> tuple[Path, Path, Path, Path]:
    directory = Path(root) / AUTH_DIR
    return (
        directory / PRIVATE_KEY_NAME,
        directory / PUBLIC_KEY_NAME,
        directory / APPROVAL_DIR_NAME,
        directory / CONSUMED_NAME,
    )


def _fsync_directory(path: Path) -> None:
    """Persist directory entries or fail closed if the filesystem cannot sync them."""
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    if not directory_flag:
        raise AuthorizationError(
            "AUTH_DURABILITY_UNAVAILABLE",
            "filesystem does not support durable authorization consumption",
        )
    try:
        fd = os.open(path, os.O_RDONLY | directory_flag)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise AuthorizationError(
            "AUTH_DURABILITY_UNAVAILABLE",
            "authorization consumption could not be durably synchronized",
        ) from exc


def _write_private_key(path: Path, key: Any, passphrase: str) -> None:
    if not isinstance(passphrase, str) or len(passphrase) < 8:
        raise AuthorizationError("AUTH_PASSPHRASE_INVALID", "the key passphrase must contain at least 8 characters")
    encoded = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        raise
    os.chmod(path, 0o600)


def initialize(root: Path, passphrase: str) -> dict[str, str]:
    _require_crypto()
    private_path, public_path, approvals_path, _ = authorization_paths(root)
    private_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(private_path.parent, 0o700)
    if private_path.exists() or public_path.exists():
        raise AuthorizationError("AUTH_KEY_EXISTS", "an operator authorization key already exists")
    key = Ed25519PrivateKey.generate()
    _write_private_key(private_path, key, passphrase)
    public_bytes = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    public_path.write_text(base64.urlsafe_b64encode(public_bytes).decode("ascii") + "\n", encoding="ascii")
    os.chmod(public_path, 0o600)
    approvals_path.mkdir(mode=0o700, exist_ok=True)
    return {"public_key_fingerprint": hashlib.sha256(public_bytes).hexdigest(), "public_key_path": str(public_path)}


def _load_private(root: Path, passphrase: str) -> Any:
    _require_crypto()
    private_path, _, _, _ = authorization_paths(root)
    try:
        raw = private_path.read_bytes()
    except OSError as exc:
        raise AuthorizationError("AUTH_KEY_MISSING", "the operator authorization private key is unavailable") from exc
    try:
        return serialization.load_pem_private_key(raw, password=passphrase.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise AuthorizationError("AUTH_KEY_INVALID", "the operator authorization private key could not be unlocked") from exc


def _load_public(root: Path) -> Any:
    _require_crypto()
    _, public_path, _, _ = authorization_paths(root)
    try:
        encoded = public_path.read_text(encoding="ascii").strip()
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
        if len(raw) != 32:
            raise ValueError("invalid Ed25519 public key length")
        return Ed25519PublicKey.from_public_bytes(raw), raw
    except (OSError, ValueError, UnicodeError) as exc:
        raise AuthorizationError("AUTH_PUBLIC_KEY_INVALID", "the operator authorization public key is unavailable or invalid") from exc


def create_approval(root: Path, payload: dict[str, Any], passphrase: str, confirmation: str, expected_confirmation: str, lifetime_seconds: int = 300) -> dict[str, Any]:
    _require_crypto()
    if confirmation != expected_confirmation:
        raise AuthorizationError("AUTH_CONFIRMATION_MISMATCH", "the exact operator confirmation phrase did not match")
    if not isinstance(lifetime_seconds, int) or not 1 <= lifetime_seconds <= _MAX_LIFETIME_SECONDS:
        raise AuthorizationError("AUTH_EXPIRY_INVALID", f"approval lifetime must be between 1 and {_MAX_LIFETIME_SECONDS} seconds")
    required = {"policy_digest", "scope_digest", "adapter", "operation", "target"}
    if not required <= payload.keys():
        raise AuthorizationError("AUTH_PAYLOAD_INVALID", "approval payload is missing required binding fields")
    now = int(time.time())
    approval_id = secrets.token_urlsafe(18)
    body = {
        "schema": SCHEMA,
        "approval_id": approval_id,
        "created_at": now,
        "expires_at": now + lifetime_seconds,
        "payload": dict(payload),
    }
    signature = _load_private(root, passphrase).sign(_canonical(body))
    document = {
        **body,
        "public_key_fingerprint": hashlib.sha256(_load_public(root)[1]).hexdigest(),
        "signature": base64.urlsafe_b64encode(signature).decode("ascii"),
    }
    _, _, approvals_path, _ = authorization_paths(root)
    approvals_path.mkdir(parents=True, mode=0o700, exist_ok=True)
    path = approvals_path / f"{approval_id}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(document, stream, sort_keys=True, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        raise
    return {"status": "approved", "approval_id": approval_id, "expires_at": body["expires_at"], "path": str(path)}


def _load_json(path: Path) -> dict[str, Any]:
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_APPROVAL_BYTES:
            raise AuthorizationError("AUTH_APPROVAL_INVALID", "approval file is not a bounded regular file")
        document = json.loads(path.read_text(encoding="utf-8"))
    except AuthorizationError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AuthorizationError("AUTH_APPROVAL_INVALID", "approval file cannot be read") from exc
    if not isinstance(document, dict):
        raise AuthorizationError("AUTH_APPROVAL_INVALID", "approval document is not an object")
    return document


def verify_and_consume(root: Path, approval_id: str, expected_payload: dict[str, Any]) -> dict[str, Any]:
    _require_crypto()
    if not isinstance(approval_id, str) or not approval_id or len(approval_id) > 80 or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in approval_id):
        raise AuthorizationError("AUTH_APPROVAL_INVALID", "approval_id is invalid")
    _, _, approvals_path, consumed_path = authorization_paths(root)
    document = _load_json(approvals_path / f"{approval_id}.json")
    if document.get("schema") != SCHEMA or document.get("approval_id") != approval_id:
        raise AuthorizationError("AUTH_APPROVAL_INVALID", "approval schema or identifier is invalid")
    body = {key: document.get(key) for key in ("schema", "approval_id", "created_at", "expires_at", "payload")}
    payload = body.get("payload")
    if not isinstance(payload, dict) or payload != expected_payload:
        raise AuthorizationError("AUTH_BINDING_MISMATCH", "approval is not bound to this exact operation and scope")
    expires_value = body.get("expires_at")
    created_value = body.get("created_at")
    if (
        isinstance(expires_value, bool)
        or not isinstance(expires_value, (str, int))
        or isinstance(created_value, bool)
        or not isinstance(created_value, (str, int))
    ):
        raise AuthorizationError("AUTH_APPROVAL_INVALID", "approval timestamps are invalid")
    try:
        expires_at = int(expires_value)
        created_at = int(created_value)
    except (TypeError, ValueError) as exc:
        raise AuthorizationError("AUTH_APPROVAL_INVALID", "approval timestamps are invalid") from exc
    now = int(time.time())
    if created_at > now + 30 or expires_at <= now or expires_at <= created_at:
        raise AuthorizationError("AUTH_APPROVAL_EXPIRED", "approval is expired or has an invalid time window")
    try:
        signature = base64.urlsafe_b64decode(str(document["signature"]).encode("ascii"))
        public_key, public_bytes = _load_public(root)
        public_key.verify(signature, _canonical(body))
    except (KeyError, ValueError, UnicodeError, AuthorizationError) as exc:
        if isinstance(exc, AuthorizationError):
            raise
        raise AuthorizationError("AUTH_SIGNATURE_INVALID", "approval signature is invalid") from exc
    expected_fingerprint = hashlib.sha256(public_bytes).hexdigest()
    if document.get("public_key_fingerprint") != expected_fingerprint:
        raise AuthorizationError("AUTH_SIGNATURE_INVALID", "approval public-key fingerprint is invalid")
    consumed_path.mkdir(parents=True, mode=0o700, exist_ok=True)
    _fsync_directory(Path(root))
    _fsync_directory(consumed_path.parent.parent)
    _fsync_directory(consumed_path.parent)
    marker = consumed_path / f"{approval_id}.json"
    try:
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise AuthorizationError("AUTH_REPLAY", "approval was already consumed") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"consumed_at": now, "payload_digest": payload_digest(payload)}, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(marker, 0o600)
        _fsync_directory(consumed_path)
    except FileExistsError as exc:
        raise AuthorizationError("AUTH_REPLAY", "approval was already consumed") from exc
    finally:
        try:
            if marker.exists() and marker.stat().st_size == 0:
                marker.unlink()
        except FileNotFoundError:
            pass
    return {"status": "authorized", "approval_id": approval_id, "payload_digest": payload_digest(payload), "expires_at": expires_at}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage local signed operator approvals")
    parser.add_argument("--workspace", type=Path, default=Path(os.environ.get("HTM_MCP_WORKSPACE", Path.cwd())))
    sub = parser.add_subparsers(dest="command", required=True)
    init_parser = sub.add_parser("init", help="generate an encrypted local Ed25519 authorization key")
    init_parser.add_argument("--passphrase", default=None, help=argparse.SUPPRESS)
    approve_parser = sub.add_parser("approve", help="create one short-lived approval for an exact operation")
    approve_parser.add_argument("payload", type=Path, help="JSON object containing the exact binding fields")
    approve_parser.add_argument("--passphrase", default=None, help=argparse.SUPPRESS)
    approve_parser.add_argument("--confirmation", required=True, help="exact phrase shown to the operator")
    approve_parser.add_argument("--expected-confirmation", required=True, help=argparse.SUPPRESS)
    approve_parser.add_argument("--lifetime", type=int, default=300)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            passphrase = args.passphrase or getpass.getpass("Authorization key passphrase: ")
            result = initialize(args.workspace, passphrase)
        else:
            passphrase = args.passphrase or getpass.getpass("Authorization key passphrase: ")
            payload = json.loads(args.payload.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise AuthorizationError("AUTH_PAYLOAD_INVALID", "payload must be a JSON object")
            result = create_approval(args.workspace, payload, passphrase, args.confirmation, args.expected_confirmation, args.lifetime)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (AuthorizationError, OSError, json.JSONDecodeError) as exc:
        print(f"{getattr(exc, 'code', 'AUTH_FAILED')}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

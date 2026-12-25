"""Encrypted local credential store for the operator's own machine.

The store lives at ``<workspace>/var/secrets/credentials.enc`` (``var/`` is
git-ignored), a single JSON document whose credential payload is encrypted
with Fernet (AES-128-CBC + HMAC, from the maintained ``cryptography``
package — no custom cryptography is implemented here). The Fernet key is
derived from a passphrase the OPERATOR types once per process (``getpass``
on the controlling terminal); the key exists only in the server process
memory and is never written to disk, logs, prompts, or the MCP channel.

Design contract:

- Secrets never cross the MCP/LLM boundary. Tools receive a
  ``credential_ref`` (a local id) and resolve the secret in-process. The
  secret is attached to an outbound request internally and is never
  returned; every string that leaves a tool passes the redactor first.
- Adding/removing credentials happens through the CLI
  (``python -m integrations.operator_secrets add ...``), which prompts for
  the secret on the terminal instead of accepting it through a tool call.
- If ``cryptography`` is unavailable, the store fails closed with a typed
  ``SECRET_STORE_NOT_IMPLEMENTED`` result instead of falling back to
  plaintext.
- File permissions: the store directory is 0700 and the file 0600; the
  write path is exclusive-create, no-follow, then atomic replace.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import re
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:  # pragma: no cover - exercised only when cryptography is absent
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    _CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover
    _CRYPTO_AVAILABLE = False

SECRET_STORE_SCHEMA = "cds.secret-store/1"  # noqa: S105 - schema identifier, never credential material
SECRET_STORE_DIR = "var/secrets"  # noqa: S105 - fixed local storage directory, never credential material
SECRET_STORE_FILENAME = "credentials.enc"  # noqa: S105 - fixed encrypted filename, never credential material
KDF_ALGORITHM = "pbkdf2-hmac-sha256"
KDF_ITERATIONS = 600_000
_KDF_SALT_BYTES = 16
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ALLOWED_KINDS = ("bearer", "basic", "header", "api_key", "connection_string")
_MAX_STORE_BYTES = 4 * 1024 * 1024


class SecretStoreError(ValueError):
    """Typed credential-store failure with a stable machine code."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}


def secret_store_available() -> bool:
    return _CRYPTO_AVAILABLE


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not _CRYPTO_AVAILABLE:  # pragma: no cover - guarded by callers
        raise SecretStoreError(
            "SECRET_STORE_NOT_IMPLEMENTED",
            "the 'cryptography' package is not installed; the encrypted "
            "credential store is NOT IMPLEMENTED in this environment and no "
            "plaintext fallback exists",
        )
    if not isinstance(passphrase, str) or len(passphrase) < 8:
        raise SecretStoreError(
            "SECRET_STORE_AUTH_FAILED",
            "the passphrase must be text of at least 8 characters",
        )
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


class SecretStore:
    """One encrypted credential store bound to one workspace."""

    def __init__(self, workspace_root: Path) -> None:
        self.path = Path(workspace_root) / SECRET_STORE_DIR / SECRET_STORE_FILENAME
        self._key: bytes | None = None
        self._data: dict[str, Any] | None = None

    @property
    def unlocked(self) -> bool:
        return self._key is not None and self._data is not None

    def _ensure_crypto(self) -> None:
        if not _CRYPTO_AVAILABLE:
            raise SecretStoreError(
                "SECRET_STORE_NOT_IMPLEMENTED",
                "the 'cryptography' package is not installed; the encrypted "
                "credential store is NOT IMPLEMENTED in this environment and no "
                "plaintext fallback exists",
            )

    def exists(self) -> bool:
        return self.path.exists()

    def initialize(self, passphrase: str) -> None:
        """Create a fresh empty store; refuses to overwrite an existing one."""
        self._ensure_crypto()
        if self.path.exists():
            raise SecretStoreError(
                "SECRET_STORE_EXISTS",
                "a credential store already exists; unlock it instead",
            )
        salt = os.urandom(_KDF_SALT_BYTES)
        key = _derive_key(passphrase, salt)
        self._key = key
        self._data = {"version": 1, "credentials": {}}
        self._persist(salt)

    def unlock_with_passphrase(self, passphrase: str) -> None:
        self._ensure_crypto()
        salt, token = self._load_container()
        key = _derive_key(passphrase, salt)
        try:
            plaintext = Fernet(key).decrypt(token.encode("ascii"))
        except InvalidToken as exc:
            self._key = None
            self._data = None
            raise SecretStoreError(
                "SECRET_STORE_AUTH_FAILED",
                "the passphrase did not decrypt the credential store",
            ) from exc
        try:
            data = json.loads(plaintext.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise SecretStoreError(
                "SECRET_STORE_CORRUPT",
                "the decrypted credential store is not valid JSON",
            ) from exc
        if not isinstance(data, dict) or not isinstance(data.get("credentials"), dict):
            raise SecretStoreError(
                "SECRET_STORE_CORRUPT",
                "the decrypted credential store has an invalid structure",
            )
        self._key = key
        self._data = data

    def prompt_unlock(self) -> None:
        """Unlock interactively; fails closed when no terminal is attached."""
        if self.unlocked:
            return
        self._ensure_crypto()
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise SecretStoreError(
                "CREDENTIAL_STORE_LOCKED",
                "the credential store is locked and this process has no "
                "terminal to prompt for the passphrase. Unlock it from the "
                "CLI: python -m integrations.operator_secrets unlock",
            )
        passphrase = getpass.getpass(
            "Cyber Defense Skills credential store passphrase: "
        )
        self.unlock_with_passphrase(passphrase)

    def add_credential(
        self,
        ref: str,
        kind: str,
        secret: str,
        meta: dict[str, Any] | None = None,
    ) -> None:
        data = self._require_data()
        if not isinstance(ref, str) or not _REF_RE.match(ref):
            raise SecretStoreError(
                "CREDENTIAL_REF_INVALID",
                "credential_ref must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}",
            )
        if kind not in _ALLOWED_KINDS:
            raise SecretStoreError(
                "CREDENTIAL_KIND_INVALID",
                "credential kind must be one of: " + ", ".join(_ALLOWED_KINDS),
            )
        if kind == "header" and not isinstance(meta, dict):
            raise SecretStoreError(
                "CREDENTIAL_KIND_INVALID",
                "kind 'header' requires meta with a header_name",
            )
        if not isinstance(secret, str) or not secret:
            raise SecretStoreError(
                "CREDENTIAL_REF_INVALID",
                "the secret material must be non-empty text",
            )
        credentials = data["credentials"]
        credentials[ref] = {
            "kind": kind,
            "secret": secret,
            "meta": {str(k): str(v) for k, v in (meta or {}).items()},
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        self._persist(self._current_salt())

    def remove_credential(self, ref: str) -> bool:
        data = self._require_data()
        credentials = data["credentials"]
        if ref not in credentials:
            return False
        del credentials[ref]
        self._persist(self._current_salt())
        return True

    def list_refs(self) -> list[dict[str, Any]]:
        """Return credential references WITHOUT secret material."""
        data = self._require_data()
        result: list[dict[str, Any]] = []
        for ref, entry in sorted(data["credentials"].items()):
            result.append({
                "ref": ref,
                "kind": entry.get("kind"),
                "created_at": entry.get("created_at"),
                "meta_keys": sorted(entry.get("meta", {}).keys()),
            })
        return result

    def resolve(self, ref: str) -> tuple[str, str, dict[str, Any]]:
        """Resolve one credential_ref in-process; the secret never leaves."""
        data = self._require_data()
        if not isinstance(ref, str) or not _REF_RE.match(ref):
            raise SecretStoreError(
                "CREDENTIAL_REF_INVALID",
                "credential_ref must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}",
            )
        entry = data["credentials"].get(ref)
        if entry is None:
            raise SecretStoreError(
                "CREDENTIAL_REF_NOT_FOUND",
                f"credential_ref '{ref}' is not present in the local store",
            )
        return entry.get("kind", ""), entry.get("secret", ""), entry.get("meta", {})

    def _require_unlocked(self) -> None:
        if not self.unlocked:
            raise SecretStoreError(
                "CREDENTIAL_STORE_LOCKED",
                "the credential store is locked; the operator unlocks it once "
                "per process from the terminal or CLI",
            )

    def _require_data(self) -> dict[str, Any]:
        self._require_unlocked()
        if self._data is None:  # pragma: no cover - invariant checked above
            raise SecretStoreError("CREDENTIAL_STORE_LOCKED", "the credential store is locked")
        return self._data

    def _current_salt(self) -> bytes:
        salt, _ = self._load_container()
        return salt

    def _load_container(self) -> tuple[bytes, str]:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.path, flags)
        except FileNotFoundError as exc:
            raise SecretStoreError(
                "SECRET_STORE_MISSING",
                "no credential store exists yet; initialize it with the CLI "
                "(python -m integrations.operator_secrets init)",
            ) from exc
        except OSError as exc:
            raise SecretStoreError(
                "SECRET_STORE_IO",
                "the credential store cannot be opened",
            ) from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise SecretStoreError("SECRET_STORE_IO", "the credential store path is not a regular file")
            if info.st_size > _MAX_STORE_BYTES:
                raise SecretStoreError("SECRET_STORE_CORRUPT", "the credential store exceeds its size limit")
            raw = os.read(descriptor, _MAX_STORE_BYTES)
        finally:
            os.close(descriptor)
        try:
            container = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise SecretStoreError("SECRET_STORE_CORRUPT", "the credential store file is not valid JSON") from exc
        kdf = container.get("kdf") if isinstance(container, dict) else None
        if (
            not isinstance(kdf, dict)
            or kdf.get("algorithm") != KDF_ALGORITHM
            or not isinstance(kdf.get("iterations"), int)
            or not isinstance(kdf.get("salt"), str)
            or not isinstance(container.get("payload"), str)
        ):
            raise SecretStoreError("SECRET_STORE_CORRUPT", "the credential store container is invalid")
        try:
            salt = base64.b64decode(kdf["salt"], validate=True)
        except (ValueError, TypeError) as exc:
            raise SecretStoreError("SECRET_STORE_CORRUPT", "the credential store salt is invalid") from exc
        return salt, container["payload"]

    def _persist(self, salt: bytes) -> None:
        if self._key is None or self._data is None:  # pragma: no cover - guarded
            raise SecretStoreError("CREDENTIAL_STORE_LOCKED", "cannot persist a locked store")
        token = Fernet(self._key).encrypt(
            json.dumps(self._data, ensure_ascii=False, sort_keys=True).encode("utf-8")
        )
        container = {
            "schema": SECRET_STORE_SCHEMA,
            "kdf": {
                "algorithm": KDF_ALGORITHM,
                "iterations": KDF_ITERATIONS,
                "salt": base64.b64encode(salt).decode("ascii"),
            },
            "payload": token.decode("ascii"),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor, tmp_name = tempfile.mkstemp(
            prefix=".credentials-", suffix=".tmp", dir=self.path.parent
        )
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="ascii") as stream:
                json.dump(container, stream, indent=2, sort_keys=True)
                stream.write("\n")
            os.replace(tmp_name, self.path)
        except OSError as exc:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise SecretStoreError("SECRET_STORE_IO", f"the credential store cannot be written: {exc}") from exc
        os.chmod(self.path, 0o600)


def main(argv: list[str] | None = None) -> int:  # noqa: C901 - CLI dispatch keeps secret prompts and error handling fail-closed
    parser = argparse.ArgumentParser(
        description=(
            "Local encrypted credential store CLI. Secrets are typed on the "
            "terminal and never pass through the MCP/LLM channel."
        )
    )
    parser.add_argument(
        "--workspace", type=Path,
        default=Path(os.environ.get("CDS_MCP_WORKSPACE", Path.cwd())),
        help="workspace root (default: $CDS_MCP_WORKSPACE or the current directory)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="create a fresh credential store")
    add = sub.add_parser("add", help="add or replace one credential (secret prompted)")
    add.add_argument("--ref", required=True)
    add.add_argument("--kind", required=True, choices=_ALLOWED_KINDS)
    add.add_argument("--header-name", default="", help="header name for kind 'header'")
    add.add_argument("--meta", action="append", default=[], help="extra meta as key=value")
    remove = sub.add_parser("remove", help="remove one credential")
    remove.add_argument("--ref", required=True)
    sub.add_parser("list", help="list credential references (no secrets)")
    sub.add_parser("unlock", help="verify the passphrase decrypts the store")
    args = parser.parse_args(argv)
    store = SecretStore(args.workspace)
    try:
        if args.command == "init":
            passphrase = getpass.getpass("New passphrase (min 8 chars): ")
            confirm = getpass.getpass("Confirm passphrase: ")
            if passphrase != confirm:
                print("passphrases do not match; nothing was written", file=sys.stderr)
                return 1
            store.initialize(passphrase)
            # Do not echo even a redacted path: workspace paths can contain
            # operator-controlled identifiers or sensitive deployment names.
            print("initialized encrypted credential store")
            return 0
        if args.command == "unlock":
            store.unlock_with_passphrase(_prompt_passphrase())
            print("passphrase accepted; store decrypted")
            return 0
        if args.command == "list":
            store.unlock_with_passphrase(_prompt_passphrase())
            for item in store.list_refs():
                print(f"{item['ref']}\t{item['kind']}\t{item['created_at']}\tmeta={','.join(item['meta_keys']) or '-'}")
            return 0
        if args.command == "add":
            store.unlock_with_passphrase(_prompt_passphrase())
            secret = getpass.getpass(f"Secret for '{args.ref}' (input hidden): ")
            meta: dict[str, str] = {}
            if args.kind == "header":
                if not args.header_name:
                    print("kind 'header' requires --header-name", file=sys.stderr)
                    return 1
                meta["header_name"] = args.header_name
            for item in args.meta:
                if "=" in item:
                    key, value = item.split("=", 1)
                    meta[key] = value
            store.add_credential(args.ref, args.kind, secret, meta)
            print(f"stored credential '{args.ref}' (kind {args.kind})")
            return 0
        if args.command == "remove":
            store.unlock_with_passphrase(_prompt_passphrase())
            if store.remove_credential(args.ref):
                print(f"removed credential '{args.ref}'")
            else:
                print(f"credential '{args.ref}' was not present")
            return 0
    except SecretStoreError as exc:
        print(f"{exc.code}: {exc}", file=sys.stderr)
        return 1
    return 0


def _prompt_passphrase() -> str:
    return getpass.getpass("Passphrase: ")


if __name__ == "__main__":
    raise SystemExit(main())

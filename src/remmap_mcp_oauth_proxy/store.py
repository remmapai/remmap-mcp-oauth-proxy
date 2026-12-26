"""SQLite-backed OAuth 2.1 store with SHA-256 hashed tokens, single-use codes, and family-wide replay revocation."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from .config import StaticClientConfig
from .security import constant_time_eq, generate_secret, sha256_hex, token_fingerprint


@dataclass
class ClientRecord:
    client_id: str
    client_secret_hash: Optional[str]
    client_name: str
    redirect_uris: List[str]
    allowed_scopes: List[str]
    token_endpoint_auth_method: str
    is_dcr: bool
    created_at: float


@dataclass
class TokenRecord:
    token_id: str
    token_type: str
    family_id: str
    client_id: str
    subject: str
    scopes: List[str]
    resource: str
    issued_at: float
    expires_at: float


class OAuthStore:
    """Thread-safe SQLite store for OAuth 2.1 clients, codes, tokens, and CSRF nonces.

    Never stores plaintext access tokens, refresh tokens, auth codes, or client secrets.
    """

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY,
                client_secret_hash TEXT,
                client_name TEXT NOT NULL DEFAULT '',
                redirect_uris_json TEXT NOT NULL,
                allowed_scopes_json TEXT NOT NULL,
                token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
                is_dcr INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_codes (
                code_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                subject TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                scope TEXT NOT NULL,
                resource TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                code_challenge_method TEXT NOT NULL,
                expires_at REAL NOT NULL,
                used_at REAL,
                token_family_id TEXT
            );

            CREATE TABLE IF NOT EXISTS tokens (
                token_hash TEXT PRIMARY KEY,
                token_id TEXT NOT NULL,
                token_type TEXT NOT NULL,
                family_id TEXT NOT NULL,
                client_id TEXT NOT NULL,
                subject TEXT NOT NULL,
                scope TEXT NOT NULL,
                resource TEXT NOT NULL,
                issued_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                revoked_at REAL,
                rotated_at REAL
            );

            CREATE INDEX IF NOT EXISTS idx_tokens_family ON tokens(family_id);

            CREATE TABLE IF NOT EXISTS csrf_nonces (
                nonce_hash TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                expires_at REAL NOT NULL,
                used_at REAL
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---- Clients ----

    def seed_static_clients(self, clients: List[StaticClientConfig]) -> None:
        now = time.time()
        with self._lock:
            for c in clients:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO clients (
                        client_id, client_secret_hash, client_name, redirect_uris_json,
                        allowed_scopes_json, token_endpoint_auth_method, is_dcr, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        c.client_id,
                        c.client_secret_sha256,
                        c.client_name,
                        json.dumps(c.redirect_uris),
                        json.dumps(c.allowed_scopes),
                        c.token_endpoint_auth_method,
                        now,
                    ),
                )
            self._conn.commit()

    def count_dcr_clients(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS n FROM clients WHERE is_dcr = 1").fetchone()
            return int(row["n"]) if row else 0

    def register_dcr_client(
        self,
        *,
        client_name: str,
        redirect_uris: List[str],
        allowed_scopes: List[str],
        token_endpoint_auth_method: str = "none",
    ) -> Tuple[ClientRecord, Optional[str]]:
        client_id = f"mcp_c_{generate_secret(16)}"
        client_secret: Optional[str] = None
        secret_hash: Optional[str] = None
        if token_endpoint_auth_method in ("client_secret_post", "client_secret_basic"):
            client_secret = f"mcp_s_{generate_secret(32)}"
            secret_hash = sha256_hex(client_secret)
        else:
            token_endpoint_auth_method = "none"

        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO clients (
                    client_id, client_secret_hash, client_name, redirect_uris_json,
                    allowed_scopes_json, token_endpoint_auth_method, is_dcr, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    client_id,
                    secret_hash,
                    client_name[:128],
                    json.dumps(redirect_uris),
                    json.dumps(allowed_scopes),
                    token_endpoint_auth_method,
                    now,
                ),
            )
            self._conn.commit()

        rec = ClientRecord(
            client_id=client_id,
            client_secret_hash=secret_hash,
            client_name=client_name[:128],
            redirect_uris=list(redirect_uris),
            allowed_scopes=list(allowed_scopes),
            token_endpoint_auth_method=token_endpoint_auth_method,
            is_dcr=True,
            created_at=now,
        )
        return rec, client_secret

    def get_client(self, client_id: str) -> Optional[ClientRecord]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM clients WHERE client_id = ?", (client_id,)).fetchone()
        if not row:
            return None
        return ClientRecord(
            client_id=row["client_id"],
            client_secret_hash=row["client_secret_hash"],
            client_name=row["client_name"],
            redirect_uris=json.loads(row["redirect_uris_json"]),
            allowed_scopes=json.loads(row["allowed_scopes_json"]),
            token_endpoint_auth_method=row["token_endpoint_auth_method"],
            is_dcr=bool(row["is_dcr"]),
            created_at=float(row["created_at"]),
        )

    def verify_client_secret(self, client: ClientRecord, provided_secret: Optional[str]) -> bool:
        if client.token_endpoint_auth_method == "none":
            return True
        if not client.client_secret_hash or not provided_secret:
            return False
        return constant_time_eq(sha256_hex(provided_secret), client.client_secret_hash)

    # ---- CSRF Nonces ----

    def create_csrf_nonce(self, payload: dict, ttl_seconds: int = 300) -> str:
        nonce = generate_secret(24)
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO csrf_nonces (nonce_hash, payload_json, expires_at, used_at) VALUES (?, ?, ?, NULL)",
                (sha256_hex(nonce), json.dumps(payload), now + ttl_seconds),
            )
            self._conn.commit()
        return nonce

    def consume_csrf_nonce(self, nonce: str) -> Optional[dict]:
        if not nonce:
            return None
        h = sha256_hex(nonce)
        now = time.time()
        with self._lock:
            row = self._conn.execute("SELECT * FROM csrf_nonces WHERE nonce_hash = ?", (h,)).fetchone()
            if not row or row["used_at"] is not None or float(row["expires_at"]) < now:
                return None
            self._conn.execute("UPDATE csrf_nonces SET used_at = ? WHERE nonce_hash = ?", (now, h))
            self._conn.commit()
            return json.loads(row["payload_json"])

    # ---- Auth Codes ----

    def create_auth_code(
        self,
        *,
        client_id: str,
        subject: str,
        redirect_uri: str,
        scopes: List[str],
        resource: str,
        code_challenge: str,
        code_challenge_method: str,
        ttl_seconds: int,
    ) -> str:
        code = f"mcp_ac_{generate_secret(32)}"
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO auth_codes (
                    code_hash, client_id, subject, redirect_uri, scope, resource,
                    code_challenge, code_challenge_method, expires_at, used_at, token_family_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (
                    sha256_hex(code),
                    client_id,
                    subject,
                    redirect_uri,
                    " ".join(scopes),
                    resource,
                    code_challenge,
                    code_challenge_method,
                    now + ttl_seconds,
                ),
            )
            self._conn.commit()
        return code

    def lookup_auth_code(self, code: str) -> Optional[dict]:
        h = sha256_hex(code)
        with self._lock:
            row = self._conn.execute("SELECT * FROM auth_codes WHERE code_hash = ?", (h,)).fetchone()
        return dict(row) if row else None

    def mark_auth_code_used_and_issue_tokens(
        self,
        *,
        code: str,
        access_ttl: int,
        refresh_ttl: int,
    ) -> Tuple[str, str, str, str]:
        """Atomically mark code used and mint (access_token, refresh_token, family_id, access_token_id)."""
        h = sha256_hex(code)
        now = time.time()
        family_id = f"fam_{generate_secret(12)}"
        access_token = f"mcp_at_{generate_secret(32)}"
        refresh_token = f"mcp_rt_{generate_secret(32)}"
        access_id = token_fingerprint(access_token)
        refresh_id = token_fingerprint(refresh_token)

        with self._lock:
            row = self._conn.execute("SELECT * FROM auth_codes WHERE code_hash = ?", (h,)).fetchone()
            if not row:
                raise ValueError("auth_code not found")
            self._conn.execute(
                "UPDATE auth_codes SET used_at = ?, token_family_id = ? WHERE code_hash = ?",
                (now, family_id, h),
            )
            self._insert_token_locked(
                token=access_token,
                token_id=access_id,
                token_type="access",
                family_id=family_id,
                client_id=row["client_id"],
                subject=row["subject"],
                scope=row["scope"],
                resource=row["resource"],
                issued_at=now,
                expires_at=now + access_ttl,
            )
            self._insert_token_locked(
                token=refresh_token,
                token_id=refresh_id,
                token_type="refresh",
                family_id=family_id,
                client_id=row["client_id"],
                subject=row["subject"],
                scope=row["scope"],
                resource=row["resource"],
                issued_at=now,
                expires_at=now + refresh_ttl,
            )
            self._conn.commit()
        return access_token, refresh_token, family_id, access_id

    def _insert_token_locked(
        self,
        *,
        token: str,
        token_id: str,
        token_type: str,
        family_id: str,
        client_id: str,
        subject: str,
        scope: str,
        resource: str,
        issued_at: float,
        expires_at: float,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO tokens (
                token_hash, token_id, token_type, family_id, client_id, subject,
                scope, resource, issued_at, expires_at, revoked_at, rotated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
            """,
            (
                sha256_hex(token),
                token_id,
                token_type,
                family_id,
                client_id,
                subject,
                scope,
                resource,
                issued_at,
                expires_at,
            ),
        )

    # ---- Tokens & Replay Revocation ----

    def revoke_family(self, family_id: str) -> int:
        """Revoke all access and refresh tokens belonging to family_id."""
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL",
                (now, family_id),
            )
            self._conn.commit()
            return cur.rowcount

    def rotate_refresh_token(
        self,
        *,
        refresh_token: str,
        client_id: str,
        requested_resource: Optional[str],
        requested_scopes: Optional[List[str]],
        access_ttl: int,
        refresh_ttl: int,
    ) -> Tuple[str, Optional[dict]]:
        """Rotate refresh token.

        Returns (status, data) where status is one of:
        - "ok": data has access_token, refresh_token, scope, resource, family_id, token_id
        - "replay": entire token family has been revoked!
        - "invalid" | "expired" | "client_mismatch" | "resource_mismatch" | "invalid_scope"
        """
        h = sha256_hex(refresh_token)
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tokens WHERE token_hash = ? AND token_type = 'refresh'",
                (h,),
            ).fetchone()
            if not row:
                return "invalid", None

            family_id = row["family_id"]
            if row["rotated_at"] is not None or row["revoked_at"] is not None:
                revoked_count = self.revoke_family(family_id)
                return "replay", {
                    "family_id": family_id,
                    "client_id": row["client_id"],
                    "subject": row["subject"],
                    "revoked_count": revoked_count,
                }

            if float(row["expires_at"]) <= now:
                return "expired", {"family_id": family_id, "client_id": row["client_id"]}

            if not constant_time_eq(row["client_id"], client_id):
                return "client_mismatch", {"family_id": family_id, "client_id": row["client_id"]}

            bound_resource = row["resource"]
            if requested_resource and not constant_time_eq(requested_resource, bound_resource):
                return "resource_mismatch", {"family_id": family_id, "client_id": row["client_id"]}

            granted_scopes = [s for s in row["scope"].split() if s]
            if requested_scopes:
                if not set(requested_scopes).issubset(set(granted_scopes)):
                    return "invalid_scope", {"family_id": family_id, "client_id": row["client_id"]}
                final_scopes = list(requested_scopes)
            else:
                final_scopes = granted_scopes

            new_access = f"mcp_at_{generate_secret(32)}"
            new_refresh = f"mcp_rt_{generate_secret(32)}"
            new_access_id = token_fingerprint(new_access)
            new_refresh_id = token_fingerprint(new_refresh)

            self._conn.execute("UPDATE tokens SET rotated_at = ? WHERE token_hash = ?", (now, h))
            self._insert_token_locked(
                token=new_access,
                token_id=new_access_id,
                token_type="access",
                family_id=family_id,
                client_id=row["client_id"],
                subject=row["subject"],
                scope=" ".join(final_scopes),
                resource=bound_resource,
                issued_at=now,
                expires_at=now + access_ttl,
            )
            self._insert_token_locked(
                token=new_refresh,
                token_id=new_refresh_id,
                token_type="refresh",
                family_id=family_id,
                client_id=row["client_id"],
                subject=row["subject"],
                scope=" ".join(final_scopes),
                resource=bound_resource,
                issued_at=now,
                expires_at=now + refresh_ttl,
            )
            self._conn.commit()
            return "ok", {
                "access_token": new_access,
                "refresh_token": new_refresh,
                "scope": " ".join(final_scopes),
                "resource": bound_resource,
                "family_id": family_id,
                "token_id": new_access_id,
                "subject": row["subject"],
            }

    def verify_access_token(self, token: str, expected_resource: str) -> Tuple[Optional[TokenRecord], str]:
        """Verify opaque access token against hash, revocation, expiry, and RFC 8707 resource binding."""
        if not token:
            return None, "missing_token"
        h = sha256_hex(token)
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tokens WHERE token_hash = ? AND token_type = 'access'",
                (h,),
            ).fetchone()
        if not row:
            return None, "invalid_token"
        if row["revoked_at"] is not None:
            return None, "token_revoked"
        if float(row["expires_at"]) <= now:
            return None, "token_expired"
        if not constant_time_eq(row["resource"], expected_resource):
            return None, "audience_mismatch"
        return (
            TokenRecord(
                token_id=row["token_id"],
                token_type="access",
                family_id=row["family_id"],
                client_id=row["client_id"],
                subject=row["subject"],
                scopes=[s for s in row["scope"].split() if s],
                resource=row["resource"],
                issued_at=float(row["issued_at"]),
                expires_at=float(row["expires_at"]),
            ),
            "ok",
        )

    def revoke_token(self, token: str, client_id: Optional[str] = None) -> Tuple[bool, Optional[str]]:
        """RFC 7009 token revocation. Revokes refresh token family when a refresh token is revoked."""
        h = sha256_hex(token)
        now = time.time()
        with self._lock:
            row = self._conn.execute("SELECT * FROM tokens WHERE token_hash = ?", (h,)).fetchone()
            if not row:
                return False, None
            if client_id and not constant_time_eq(row["client_id"], client_id):
                return False, "client_mismatch"
            if row["token_type"] == "refresh":
                self.revoke_family(row["family_id"])
            else:
                self._conn.execute("UPDATE tokens SET revoked_at = ? WHERE token_hash = ?", (now, h))
                self._conn.commit()
            return True, row["family_id"]

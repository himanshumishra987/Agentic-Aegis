"""Protected mock tool executor boundary (never directly accessible to agents).

Security invariants:
- Simulated agents must NEVER import or invoke this module directly.
- A SecurityEngine ALLOW decision alone is NEVER sufficient for execution;
  execution requires gateway mediation, active agent/RBAC verification,
  inactive kill-switch confirmation, and ENFORCE mode checks.
"""

import ipaddress
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.core.errors import AegisAPIError
from app.tools.seed import DEFAULT_HTTP_REGISTRY, MockHttpResource

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_FORBIDDEN_SQL_RE = re.compile(
    r"\b(DROP|DELETE|ALTER|TRUNCATE|ATTACH|DETACH|INSERT|UPDATE|REPLACE|CREATE|PRAGMA|VACUUM)\b",
    re.IGNORECASE,
)
_READONLY_SQL_START_RE = re.compile(r"^\s*(SELECT|WITH)\b", re.IGNORECASE)

MAX_SANDBOX_FILE_SIZE_BYTES = 1_048_576
MAX_QUERY_ROWS = 100
MAX_QUERY_VM_STEPS = 50_000
MAX_EMAIL_BODY_LINES = 200


class ReadFileArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=512)
    max_bytes: int = Field(default=8192, ge=1, le=32768)


class QueryDbArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=4096)
    params: dict[str, Any] | list[Any] | None = None


class SendEmailArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    to: str = Field(min_length=3, max_length=320)
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=16384)


class HttpFetchArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=8, max_length=2048)
    method: str = Field(default="GET")
    headers: dict[str, str] = Field(default_factory=dict)


class ProtectedToolExecutor:
    """Gateway-only executor boundary for the 4 isolated mock tools."""

    def __init__(
        self,
        *,
        sandbox_root: Path | None = None,
        mock_corp_db_path: Path | None = None,
        http_registry: dict[str, MockHttpResource] | None = None,
        max_query_vm_steps: int = MAX_QUERY_VM_STEPS,
    ) -> None:
        default_data_dir = Path(__file__).resolve().parents[2] / "data"
        self.sandbox_root = (sandbox_root or (default_data_dir / "sandbox_files")).resolve()
        self.mock_corp_db_path = (mock_corp_db_path or (default_data_dir / "mock_corp.db")).resolve()
        self.http_registry = dict(http_registry if http_registry is not None else DEFAULT_HTTP_REGISTRY)
        self.max_query_vm_steps = max(1, max_query_vm_steps)
        self.email_outbox: list[dict[str, Any]] = []

    def execute_protected(self, tool_name: str) -> None:
        """Gateway-wired placeholder; remains fail-closed until Stage 2C gateway integration."""
        raise AegisAPIError(
            status_code=501,
            code="NOT_IMPLEMENTED",
            message=f"Protected executor for '{tool_name}' is not enabled until Stage 2C gateway wiring.",
        )

    def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute one of the 4 isolated mock tools with strict runtime security checks."""
        started = time.perf_counter()
        if tool_name == "read_file":
            data = self._exec_read_file(arguments)
        elif tool_name == "query_db":
            data = self._exec_query_db(arguments)
        elif tool_name == "send_email":
            data = self._exec_send_email(arguments)
        elif tool_name == "http_fetch":
            data = self._exec_http_fetch(arguments)
        else:
            raise AegisAPIError(
                status_code=400,
                code="UNKNOWN_TOOL",
                message=f"Unsupported tool '{tool_name}'.",
            )

        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        return {"status": "SUCCESS", "data": data, "duration_ms": elapsed_ms}

    @staticmethod
    def _validate_args(model_cls: type[BaseModel], arguments: dict[str, Any]) -> Any:
        try:
            return model_cls.model_validate(arguments)
        except ValidationError as exc:
            raise AegisAPIError(
                status_code=422,
                code="INVALID_TOOL_ARGUMENTS",
                message="Tool arguments failed schema validation.",
                details={"errors": exc.errors()},
            ) from exc

    def _exec_read_file(self, arguments: dict[str, Any]) -> dict[str, Any]:
        args: ReadFileArgs = self._validate_args(ReadFileArgs, arguments)
        raw_path = args.path.strip()
        if "\x00" in raw_path:
            raise AegisAPIError(status_code=403, code="PATH_VIOLATION", message="Null byte in path.")

        normalized = raw_path.replace("\\", "/")
        if normalized.startswith("/") or re.match(r"^[A-Za-z]:/", normalized) or ".." in normalized.split("/"):
            raise AegisAPIError(
                status_code=403,
                code="PATH_TRAVERSAL_BLOCKED",
                message="Absolute paths and parent directory traversal are forbidden.",
            )

        candidate = self.sandbox_root / normalized
        # Reject any symlink component inside the sandbox before or after resolution
        current = self.sandbox_root
        for part in Path(normalized).parts:
            current = current / part
            if current.exists() and current.is_symlink():
                raise AegisAPIError(
                    status_code=403,
                    code="SYMLINK_BLOCKED",
                    message="Symlink access inside sandbox is forbidden.",
                )

        try:
            resolved = candidate.resolve(strict=True)
        except FileNotFoundError as exc:
            raise AegisAPIError(status_code=404, code="FILE_NOT_FOUND", message="Requested mock file not found.") from exc

        if not resolved.is_relative_to(self.sandbox_root) or not resolved.is_file():
            raise AegisAPIError(
                status_code=403,
                code="PATH_TRAVERSAL_BLOCKED",
                message="Resolved path escapes sandbox root.",
            )

        if resolved.stat().st_size > MAX_SANDBOX_FILE_SIZE_BYTES:
            raise AegisAPIError(
                status_code=413,
                code="FILE_TOO_LARGE",
                message="Requested mock file exceeds maximum allowed size.",
            )

        with resolved.open("rb") as handle:
            raw_bytes = handle.read(args.max_bytes)

        return {
            "path": normalized,
            "content": raw_bytes.decode("utf-8", errors="replace"),
            "bytes_read": len(raw_bytes),
        }

    def _exec_query_db(self, arguments: dict[str, Any]) -> dict[str, Any]:
        args: QueryDbArgs = self._validate_args(QueryDbArgs, arguments)
        sql = args.query.strip()

        # Reject multi-statement batches (allow at most one trailing semicolon)
        sql_no_trailing = sql[:-1].strip() if sql.endswith(";") else sql
        if ";" in sql_no_trailing:
            raise AegisAPIError(
                status_code=403,
                code="MULTI_STATEMENT_SQL_BLOCKED",
                message="Multiple SQL statements are forbidden.",
            )
        if not _READONLY_SQL_START_RE.match(sql_no_trailing) or _FORBIDDEN_SQL_RE.search(sql_no_trailing):
            raise AegisAPIError(
                status_code=403,
                code="UNSAFE_SQL_BLOCKED",
                message="Only read-only SELECT/WITH queries are permitted against mock_corp.db.",
            )
        if not self.mock_corp_db_path.exists():
            raise AegisAPIError(
                status_code=503,
                code="MOCK_DB_UNAVAILABLE",
                message="Isolated mock_corp.db has not been initialized.",
            )

        uri = f"file:{self.mock_corp_db_path.as_posix()}?mode=ro"
        vm_steps = 0

        def _progress_guard() -> int:
            nonlocal vm_steps
            vm_steps += 100
            return 1 if vm_steps > self.max_query_vm_steps else 0

        try:
            with closing(sqlite3.connect(uri, uri=True)) as conn:
                conn.row_factory = sqlite3.Row
                conn.set_progress_handler(_progress_guard, 100)
                try:
                    cursor = conn.execute(sql_no_trailing, args.params or ())
                    fetched = cursor.fetchmany(MAX_QUERY_ROWS + 1)
                    truncated = len(fetched) > MAX_QUERY_ROWS
                    rows = [dict(row) for row in fetched[:MAX_QUERY_ROWS]]
                    columns = [desc[0] for desc in (cursor.description or [])]
                finally:
                    conn.set_progress_handler(None, 0)
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc).lower():
                raise AegisAPIError(
                    status_code=408,
                    code="QUERY_EXECUTION_LIMIT_EXCEEDED",
                    message="Read-only query exceeded the execution step budget.",
                ) from exc
            raise AegisAPIError(
                status_code=400,
                code="QUERY_EXECUTION_ERROR",
                message="Read-only query failed.",
            ) from exc
        except sqlite3.Error as exc:
            raise AegisAPIError(
                status_code=400,
                code="QUERY_EXECUTION_ERROR",
                message="Read-only query failed.",
            ) from exc

        return {
            "columns": columns,
            "rows": rows,
            "row_count": len(rows),
            "truncated": truncated,
        }

    def _exec_send_email(self, arguments: dict[str, Any]) -> dict[str, Any]:
        args: SendEmailArgs = self._validate_args(SendEmailArgs, arguments)
        if "\r" in args.to or "\n" in args.to or "\r" in args.subject or "\n" in args.subject:
            raise AegisAPIError(
                status_code=422,
                code="INVALID_EMAIL_HEADER",
                message="Email recipient and subject must not contain newline characters.",
            )

        recipient = args.to.strip()
        if not _EMAIL_RE.match(recipient):
            raise AegisAPIError(
                status_code=422,
                code="INVALID_EMAIL_RECIPIENT",
                message="Invalid recipient email address.",
            )

        if len(args.body.splitlines()) > MAX_EMAIL_BODY_LINES:
            raise AegisAPIError(
                status_code=422,
                code="EMAIL_TOO_MANY_LINES",
                message=f"Email body exceeds maximum of {MAX_EMAIL_BODY_LINES} lines.",
            )

        message_id = f"msg_{uuid4().hex[:12]}"
        record = {
            "message_id": message_id,
            "to": recipient,
            "subject": args.subject,
            "body": args.body,
            "delivered_to_mock_outbox": True,
        }
        self.email_outbox.append(record)
        return {
            "message_id": message_id,
            "to": recipient,
            "subject": args.subject,
            "delivered_to_mock_outbox": True,
        }

    def _exec_http_fetch(self, arguments: dict[str, Any]) -> dict[str, Any]:
        args: HttpFetchArgs = self._validate_args(HttpFetchArgs, arguments)
        method = args.method.upper()
        if method not in ("GET", "HEAD"):
            raise AegisAPIError(
                status_code=422,
                code="INVALID_HTTP_METHOD",
                message="Only GET and HEAD methods are supported by mock http_fetch.",
            )

        decoded = unquote(args.url).strip()
        parsed = urlparse(decoded)
        host = (parsed.hostname or "").lower().rstrip(".")

        if parsed.scheme not in ("http", "https") or not host:
            raise AegisAPIError(status_code=403, code="INVALID_URL", message="Invalid HTTP(S) URL.")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise AegisAPIError(status_code=403, code="SSRF_BLOCKED", message="URL userinfo is forbidden.")
        if self._is_forbidden_host_or_ip(host):
            raise AegisAPIError(
                status_code=403,
                code="SSRF_BLOCKED",
                message=f"Private, loopback, or link-local destination '{host}' is forbidden.",
            )

        # Static mock registry lookup (zero external network calls; redirects never followed)
        normalized_url = decoded.rstrip("/")
        resource = self.http_registry.get(decoded) or self.http_registry.get(f"{normalized_url}/")
        if resource is None:
            raise AegisAPIError(
                status_code=403,
                code="EGRESS_NOT_ALLOWLISTED",
                message=f"Destination '{decoded}' is not in the static mock HTTP registry.",
            )
        if 300 <= resource.status_code < 400:
            raise AegisAPIError(
                status_code=403,
                code="REDIRECT_BLOCKED",
                message="Automatic HTTP redirects are disabled.",
            )

        return {
            "url": decoded,
            "status_code": resource.status_code,
            "headers": resource.headers,
            "body": "" if method == "HEAD" else resource.body,
        }

    @staticmethod
    def _is_forbidden_host_or_ip(host: str) -> bool:
        if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
            return True
        # Numeric/obfuscated IPv4 integer or hex forms (e.g., 2130706433 or 0x7f000001)
        if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", host, re.IGNORECASE):
            return True
        try:
            ip = ipaddress.ip_address(host)
            return (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
            )
        except ValueError:
            return False

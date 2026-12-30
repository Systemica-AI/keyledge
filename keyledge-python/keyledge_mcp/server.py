"""Pure-stdlib offline MCP JSON-RPC 2.0 stdio server (diff_releases, verify_bundle, check_zero_egress)."""
from __future__ import annotations

import base64
import json
from pathlib import Path
import sys
from typing import Any, BinaryIO, Mapping, Sequence
import zipfile

from keyledge_passport import PassportInputError, diff_releases as passport_diff_releases
from keyledge_passport.engine import PassportVerificationError
from keyledge_verify import audit_egress_events_bytes, read_key_file, run_egress_dry_run, verify_bundle as keyledge_verify_bundle
from keyledge_wire import KeyledgeFormatError, display_json, is_raw_hex64

SERVER_NAME = "keyledge-mcp"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOLS = ("2025-03-26", "2024-11-05")

_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "description": "Compare two Keyledge supplier release manifests (keyledge-release-manifest/1 or raw 12-field release_attest) offline, emit a signed keyledge-bundle/1, 36-column OSFI E-23/AMF CSV register, and bilingual EN/FR HTML+PDF dossier.",
        "inputSchema": {
            "additionalProperties": False,
            "properties": {
                "baseline_id": {"minLength": 1, "type": "string"},
                "baseline_passport_id": {"minLength": 1, "type": "string"},
                "curr_manifest_path": {"minLength": 1, "type": "string"},
                "lang": {"default": "bilingual", "enum": ["bilingual", "en", "fr"], "type": "string"},
                "output_dir": {"minLength": 1, "type": "string"},
                "prev_manifest_path": {"minLength": 1, "type": "string"},
                "signing_key_path": {"minLength": 1, "type": "string"},
                "subproc_after_path": {"minLength": 1, "type": "string"},
                "subproc_before_path": {"minLength": 1, "type": "string"},
                "tools_after_path": {"minLength": 1, "type": "string"},
                "tools_before_path": {"minLength": 1, "type": "string"},
                "vendor_profile_path": {"minLength": 1, "type": "string"},
                "verify_egress_dry_run": {"default": False, "type": "boolean"},
            },
            "required": ["prev_manifest_path", "curr_manifest_path", "output_dir"],
            "type": "object",
        },
        "name": "diff_releases",
    },
    {
        "description": "Verify a keyledge-bundle/1 or legacy notary-bundle/1..2 directory or .zip archive strictly offline.",
        "inputSchema": {
            "additionalProperties": False,
            "properties": {
                "bundle_path": {"minLength": 1, "type": "string"},
                "ed25519_pubkey_path": {"minLength": 1, "type": "string"},
                "hmac_key_path": {"minLength": 1, "type": "string"},
            },
            "required": ["bundle_path"],
            "type": "object",
        },
        "name": "verify_bundle",
    },
    {
        "description": "Audit a bundle or events.jsonl file (or run a synthetic dry-run) strictly offline to verify zero plaintext PII leaks, zero bare unsalted hashes, and allow-listed facets only.",
        "inputSchema": {
            "additionalProperties": False,
            "properties": {
                "bundle_path": {"minLength": 1, "type": "string"},
                "events_jsonl_path": {"minLength": 1, "type": "string"},
                "sentinels": {"items": {"type": "string"}, "type": "array"},
                "turns": {"default": 100, "maximum": 10000, "minimum": 1, "type": "integer"},
            },
            "required": [],
            "type": "object",
        },
        "name": "check_zero_egress",
    },
)

_TOOL_MAP = {t["name"]: t for t in _TOOLS}


class _RpcError(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def _load_pubkey_file(path: str) -> bytes:
    p = Path(path)
    if not p.is_file():
        raise PassportInputError(f"Ed25519 public key file not found: {path}")
    raw = read_key_file(p)
    if len(raw) == 32:
        return raw
    txt = raw.decode("utf-8", errors="strict").strip()
    if len(txt) == 64 and is_raw_hex64(txt.lower()):
        return bytes.fromhex(txt)
    try:
        dec = base64.b64decode(txt, validate=True)
        if len(dec) == 32:
            return dec
    except ValueError:
        pass
    raise PassportInputError(f"Ed25519 public key file {path!r} must be 32 raw bytes, 64 hex chars, or 32-byte base64")


def _validate_tool_args(tool_name: str, args: Any) -> dict[str, Any]:
    if tool_name not in _TOOL_MAP:
        raise _RpcError(-32602, f"Unknown tool: {tool_name}")
    if not isinstance(args, Mapping):
        raise _RpcError(-32602, "Tool arguments must be a JSON object")
    schema = _TOOL_MAP[tool_name]["inputSchema"]
    props = schema["properties"]
    required = schema["required"]

    extra = sorted(set(args) - set(props))
    if extra:
        raise _RpcError(-32602, f"Unknown argument(s) for {tool_name}: {extra}")
    missing = [k for k in required if k not in args]
    if missing:
        raise _RpcError(-32602, f"Missing required argument(s) for {tool_name}: {missing}")

    validated: dict[str, Any] = {}
    for k, val in args.items():
        spec = props[k]
        t = spec["type"]
        if t == "string":
            if not isinstance(val, str) or (spec.get("minLength", 0) > 0 and not val.strip()):
                raise _RpcError(-32602, f"Argument {k!r} must be a non-empty string")
            if "enum" in spec and val not in spec["enum"]:
                raise _RpcError(-32602, f"Argument {k!r} must be one of {spec['enum']}")
        elif t == "boolean":
            if type(val) is not bool:
                raise _RpcError(-32602, f"Argument {k!r} must be a boolean")
        elif t == "integer":
            if type(val) is not int:
                raise _RpcError(-32602, f"Argument {k!r} must be an integer")
            if "minimum" in spec and val < spec["minimum"]:
                raise _RpcError(-32602, f"Argument {k!r} must be >= {spec['minimum']}")
            if "maximum" in spec and val > spec["maximum"]:
                raise _RpcError(-32602, f"Argument {k!r} must be <= {spec['maximum']}")
        elif t == "array":
            if not isinstance(val, list) or any(not isinstance(x, str) for x in val):
                raise _RpcError(-32602, f"Argument {k!r} must be an array of strings")
        validated[k] = val
    return validated


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"text": display_json(payload), "type": "text"}],
        "isError": is_error,
        "structuredContent": payload,
    }


def _call_diff_releases(args: Mapping[str, Any]) -> dict[str, Any]:
    res = passport_diff_releases(
        args["prev_manifest_path"],
        args["curr_manifest_path"],
        args.get("vendor_profile_path"),
        args["output_dir"],
        signing_key_path=args.get("signing_key_path"),
        lang=args.get("lang", "bilingual"),
        verify_egress_dry_run_flag=args.get("verify_egress_dry_run", False),
        baseline_id=args.get("baseline_id"),
        baseline_passport_id=args.get("baseline_passport_id"),
        tools_before_path=args.get("tools_before_path"),
        tools_after_path=args.get("tools_after_path"),
        subproc_before_path=args.get("subproc_before_path"),
        subproc_after_path=args.get("subproc_after_path"),
    )
    return _tool_result(res, is_error=False)


def _call_verify_bundle(args: Mapping[str, Any]) -> dict[str, Any]:
    bp = Path(args["bundle_path"])
    if not (bp.is_dir() or (bp.is_file() and bp.suffix.lower() == ".zip")):
        raise PassportInputError(f"bundle directory or .zip archive not found: {bp}")
    pub = _load_pubkey_file(args["ed25519_pubkey_path"]) if "ed25519_pubkey_path" in args else None
    hmac_key = None
    if "hmac_key_path" in args:
        hp = Path(args["hmac_key_path"])
        if not hp.is_file():
            raise PassportInputError(f"HMAC key file not found: {hp}")
        hmac_key = read_key_file(hp)
    rep = keyledge_verify_bundle(bp, ed25519_public_key=pub, legacy_hmac_key=hmac_key)
    return _tool_result(rep.to_dict(), is_error=False)


def _call_check_zero_egress(args: Mapping[str, Any]) -> dict[str, Any]:
    has_events = "events_jsonl_path" in args
    has_bundle = "bundle_path" in args
    if has_events and has_bundle:
        raise _RpcError(-32602, "Provide at most one of 'events_jsonl_path' or 'bundle_path'")
    sentinels = tuple(args.get("sentinels", ()))
    if has_events:
        ep = Path(args["events_jsonl_path"])
        if not ep.is_file():
            raise PassportInputError(f"events.jsonl file not found: {ep}")
        audit = audit_egress_events_bytes(ep.read_bytes(), sentinels)
        return _tool_result(audit, is_error=False)
    if has_bundle:
        bp = Path(args["bundle_path"])
        if bp.is_dir():
            ep = bp / "events.jsonl"
            if not ep.is_file():
                raise PassportInputError(f"events.jsonl missing in bundle directory: {bp}")
            raw = ep.read_bytes()
        elif bp.is_file() and bp.suffix.lower() == ".zip":
            try:
                with zipfile.ZipFile(bp, "r") as zf:
                    if "events.jsonl" not in zf.namelist():
                        raise PassportInputError(f"events.jsonl missing in zip bundle: {bp}")
                    raw = zf.read("events.jsonl")
            except zipfile.BadZipFile as exc:
                raise PassportInputError(f"invalid zip bundle: {exc}") from exc
        else:
            raise PassportInputError(f"bundle directory or .zip archive not found: {bp}")
        audit = audit_egress_events_bytes(raw, sentinels)
        return _tool_result(audit, is_error=False)
    turns = args.get("turns", 100)
    audit = run_egress_dry_run(turns)
    return _tool_result(audit, is_error=False)


class McpServer:
    """Stateless-friendly JSON-RPC 2.0 MCP dispatcher for offline Keyledge tools."""

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, Mapping):
            return {"error": {"code": -32600, "message": "Invalid Request: expected JSON object"}, "id": None, "jsonrpc": "2.0"}
        has_id = "id" in msg
        req_id = msg.get("id")
        if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return {"error": {"code": -32600, "message": "Invalid Request: missing jsonrpc '2.0' or method"}, "id": req_id if has_id else None, "jsonrpc": "2.0"}

        method = msg["method"]
        params = msg.get("params")

        # Notifications carry no id and require no response
        if not has_id:
            return None

        try:
            if method == "initialize":
                req_ver = params.get("protocolVersion") if isinstance(params, Mapping) else None
                negotiated = req_ver if req_ver in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
                result = {
                    "capabilities": {"tools": {"listChanged": False}},
                    "protocolVersion": negotiated,
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": list(_TOOLS)}
            elif method == "tools/call":
                if not isinstance(params, Mapping) or not isinstance(params.get("name"), str):
                    raise _RpcError(-32602, "tools/call requires params.name string")
                tool_name = params["name"]
                tool_args = params.get("arguments", {})
                validated = _validate_tool_args(tool_name, tool_args)
                try:
                    if tool_name == "diff_releases":
                        result = _call_diff_releases(validated)
                    elif tool_name == "verify_bundle":
                        result = _call_verify_bundle(validated)
                    elif tool_name == "check_zero_egress":
                        result = _call_check_zero_egress(validated)
                    else:
                        raise _RpcError(-32602, f"Unknown tool: {tool_name}")
                except (PassportInputError, PassportVerificationError, KeyledgeFormatError, ValueError, OSError) as exc:
                    result = _tool_result({"error": str(exc), "ok": False}, is_error=True)
            else:
                raise _RpcError(-32601, f"Method not found: {method}")
            return {"id": req_id, "jsonrpc": "2.0", "result": result}
        except _RpcError as exc:
            err_obj: dict[str, Any] = {"code": exc.code, "message": exc.message}
            if exc.data is not None:
                err_obj["data"] = exc.data
            return {"error": err_obj, "id": req_id, "jsonrpc": "2.0"}


def _read_framed_message(stream: BinaryIO) -> tuple[bytes | None, bool]:
    """Read one JSON-RPC message; supports both newline-delimited MCP stdio and Content-Length framing."""
    while True:
        line = stream.readline()
        if not line:
            return None, False
        stripped = line.strip()
        if not stripped:
            continue
        low = stripped.lower()
        if low.startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                return b"{invalid", True
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            if length < 0 or length > 16 * 1024 * 1024:
                return b"{invalid", True
            body = stream.read(length)
            return body, True
        return stripped, False


def _write_framed_message(stream: BinaryIO, response: Mapping[str, Any], use_content_length: bool) -> None:
    payload = json.dumps(response, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if use_content_length:
        stream.write(f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload)
    else:
        stream.write(payload + b"\n")
    stream.flush()


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer
    server = McpServer()
    while True:
        raw, framed = _read_framed_message(in_stream)
        if raw is None:
            return 0
        try:
            msg = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            resp: dict[str, Any] | None = {
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
                "id": None,
                "jsonrpc": "2.0",
            }
        else:
            resp = server.handle_message(msg)
        if resp is not None:
            _write_framed_message(out_stream, resp, framed)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("-h", "--help"):
        sys.stdout.write(
            "keyledge-mcp: offline local stdio MCP server (tools: diff_releases, verify_bundle, check_zero_egress).\n"
        )
        return 0
    if args:
        sys.stderr.write(f"keyledge-mcp: error: unexpected argument(s): {args}\n")
        return 2
    return serve_stdio()

"""Strictly offline CLI: python -m keyledge_verify verify|replay|explain|verify-migration-attest|verify-egress."""
from __future__ import annotations

import base64
from pathlib import Path
import sys
from typing import Sequence

from keyledge_wire import display_json, is_canonical_time, is_raw_hex64, merkle_root

from .migration_attest import audit_egress_events_bytes, run_egress_dry_run, verify_migration_attest_file
from .replay import as_of, final_point
from .verifier import read_key_file, verify_bundle

_USAGE = """\
keyledge-verify: strictly offline verifier & bitemporal replayer (keyledge-bundle/1 + notary-bundle/1..2 + memantics-migration-attest/1).

  python -m keyledge_verify verify                  BUNDLE [--ed25519-pubkey-file P] [--hmac-key-file K]
  python -m keyledge_verify replay                  BUNDLE --valid-at VALID_TIME [--tx-at TX_TIME] [--ed25519-pubkey-file P] [--hmac-key-file K]
  python -m keyledge_verify explain                 BUNDLE [--ed25519-pubkey-file P] [--hmac-key-file K]
  python -m keyledge_verify verify-migration-attest FILE --ed25519-pubkey-file P
  python -m keyledge_verify verify-egress           --dry-run [--turns N] [--input EVENTS_JSONL] [--sentinel S]

Exit codes: 0 ok, 1 verification failed, 2 usage or input error."""


class _UsageError(ValueError):
    pass


def _load_pubkey(path: str) -> bytes:
    p = Path(path)
    if not p.is_file():
        raise _UsageError(f"Ed25519 public key file not found: {path}")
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
    raise _UsageError(f"Ed25519 public key file {path!r} must be 32 raw bytes, 64 hex chars, or base64")


def _parse_args(argv: Sequence[str]) -> tuple[list[str], dict[str, str], set[str]]:
    pos: list[str] = []
    opts: dict[str, str] = {}
    flags: set[str] = set()
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--dry-run":
            flags.add("--dry-run")
        elif arg.startswith("--"):
            if "=" in arg:
                k, val = arg.split("=", 1)
            elif i + 1 < len(argv):
                k, val = arg, argv[i + 1]
                i += 1
            else:
                raise _UsageError(f"option {arg!r} requires a value")
            if k in opts:
                raise _UsageError(f"option {k!r} supplied more than once")
            opts[k] = val
        elif arg.startswith("-") and len(arg) > 1:
            raise _UsageError(f"unknown option {arg!r}")
        else:
            pos.append(arg)
        i += 1
    return pos, opts, flags


def run(argv: Sequence[str], stdout=None, stderr=None) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    if not argv or argv[0] in ("-h", "--help", "help"):
        out.write(_USAGE + "\n")
        return 2 if not argv else 0
    cmd = argv[0]
    try:
        pos, opts, flags = _parse_args(argv[1:])
        if cmd == "verify-egress":
            if pos:
                raise _UsageError("verify-egress does not take positional arguments")
            unknown = set(opts) - {"--turns", "--input", "--sentinel"}
            if unknown:
                raise _UsageError(f"unknown option(s): {sorted(unknown)}")
            if "--dry-run" not in flags:
                raise _UsageError("verify-egress requires --dry-run")
            if "--input" in opts:
                ip = Path(opts["--input"])
                if not ip.is_file():
                    raise _UsageError(f"events file not found: {ip}")
                sents = (opts["--sentinel"],) if "--sentinel" in opts else ()
                audit = audit_egress_events_bytes(ip.read_bytes(), sents)
            else:
                try:
                    turns = int(opts.get("--turns", "100"))
                except ValueError as exc:
                    raise _UsageError("--turns must be an integer") from exc
                audit = run_egress_dry_run(turns)
            out.write(display_json(audit) + "\n")
            return 0 if audit["ok"] else 1
        if cmd == "verify-migration-attest":
            if flags:
                raise _UsageError(f"unknown flag(s): {sorted(flags)}")
            if len(pos) != 1:
                raise _UsageError("verify-migration-attest requires exactly one FILE path")
            unknown = set(opts) - {"--ed25519-pubkey-file"}
            if unknown:
                raise _UsageError(f"unknown option(s): {sorted(unknown)}")
            fp = Path(pos[0])
            if not fp.is_file():
                raise _UsageError(f"migration_attest file not found: {fp}")
            pub = _load_pubkey(opts["--ed25519-pubkey-file"]) if "--ed25519-pubkey-file" in opts else None
            report = verify_migration_attest_file(fp, pub)
            out.write(display_json(report.to_dict()) + "\n")
            return 0 if report.ok else 1
        if flags:
            raise _UsageError(f"unknown flag(s): {sorted(flags)}")
        if len(pos) != 1:
            raise _UsageError(f"{cmd} requires exactly one BUNDLE directory or .zip archive")
        bundle_dir = Path(pos[0])
        if not (bundle_dir.is_dir() or (bundle_dir.is_file() and bundle_dir.suffix.lower() == ".zip")):
            raise _UsageError(f"bundle directory or .zip archive not found: {pos[0]}")
        pub = _load_pubkey(opts["--ed25519-pubkey-file"]) if "--ed25519-pubkey-file" in opts else None
        hmac_key = None
        if "--hmac-key-file" in opts:
            kp = Path(opts["--hmac-key-file"])
            if not kp.is_file():
                raise _UsageError(f"HMAC key file not found: {kp}")
            hmac_key = read_key_file(kp)
        if cmd == "verify":
            unknown = set(opts) - {"--ed25519-pubkey-file", "--hmac-key-file"}
            if unknown:
                raise _UsageError(f"unknown option(s): {sorted(unknown)}")
            report = verify_bundle(bundle_dir, ed25519_public_key=pub, legacy_hmac_key=hmac_key)
            out.write(display_json(report.to_dict()) + "\n")
            return 0 if report.ok else 1
        if cmd == "replay":
            unknown = set(opts) - {"--ed25519-pubkey-file", "--hmac-key-file", "--valid-at", "--tx-at"}
            if unknown:
                raise _UsageError(f"unknown option(s): {sorted(unknown)}")
            if "--valid-at" not in opts:
                raise _UsageError("replay requires --valid-at VALID_TIME")
            report = verify_bundle(bundle_dir, ed25519_public_key=pub, legacy_hmac_key=hmac_key)
            if not report.ok or not report.events:
                fd = report.first_divergence
                err.write(f"keyledge-verify: refusing to replay failing bundle: {fd.name if fd else '?'}: {fd.detail if fd else '?'}\n")
                return 1
            valid = opts["--valid-at"]
            tx = opts.get("--tx-at", report.events[-1]["tx_time"])
            if not is_canonical_time(valid) or not is_canonical_time(tx):
                raise _UsageError("times must be canonical UTC YYYY-MM-DDTHH:MM:SSZ")
            state = as_of(report.events, valid, tx)
            out.write(display_json(state.to_dict_with_digest()) + "\n")
            return 0
        if cmd == "explain":
            unknown = set(opts) - {"--ed25519-pubkey-file", "--hmac-key-file"}
            if unknown:
                raise _UsageError(f"unknown option(s): {sorted(unknown)}")
            report = verify_bundle(bundle_dir, ed25519_public_key=pub, legacy_hmac_key=hmac_key)
            out.write(f"Bundle      {bundle_dir.resolve()}\n")
            if report.schema:
                out.write(f"Schema      {report.schema}\n")
            if report.events:
                ev = report.events
                hashes = [e["hash"][7:] if str(e["hash"]).startswith("sha256:") else e["hash"] for e in ev]
                out.write(f"Events      {len(ev)}\n")
                out.write(f"Tx time     {ev[0]['tx_time']} .. {ev[-1]['tx_time']}\n")
                out.write(f"Head hash   {hashes[-1]}\n")
                out.write(f"Merkle root {merkle_root(hashes)}\n")
                pv, pt = final_point(ev)
                st = as_of(ev, pv, pt)
                out.write(f"Final state valid {pv}, tx {pt}: {st.holding_belief_count} beliefs hold, {st.unjustified_action_count} of {st.action_count} actions no longer justified; digest {st.digest}\n")
            out.write("\n")
            for c in report.checks:
                out.write(f"  [{'ok' if c.ok else 'FAIL'}] {c.name}: {c.detail}\n")
            out.write("\n")
            fd = report.first_divergence
            if fd is None:
                out.write(f"VERDICT PASS: {len(report.checks)} checks\n")
            else:
                out.write(f"VERDICT FAIL: first divergence in '{fd.name}' ({fd.kind}): {fd.detail}\n")
            return 0 if report.ok else 1
        raise _UsageError(f"unknown command {cmd!r} (expected verify, replay, explain, verify-migration-attest, or verify-egress)")
    except _UsageError as exc:
        err.write(f"keyledge-verify: error: {exc}\n")
        return 2


def main(argv: Sequence[str] | None = None) -> int:
    return run(sys.argv[1:] if argv is None else argv)

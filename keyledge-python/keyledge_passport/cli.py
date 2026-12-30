"""Offline CLI: keyledge-passport init|attest|diff."""
from __future__ import annotations

import sys
from typing import Sequence

from keyledge_wire import display_json

from .engine import PassportVerificationError, attest_release, diff_releases, init_workspace
from .schemas import PassportInputError

_USAGE = """\
keyledge-passport: offline supplier release-evidence CLI & bilingual EN/FR dossier compiler (v1.0-offline).

  keyledge-passport init   --out DIR [--force]
  keyledge-passport attest MANIFEST [--profile VENDOR_PROFILE] --out OUT_DIR \\
                           [--baseline BASELINE_ID] [--passport PASSPORT_ID] [--signing-key PEM_OR_SEED]
  keyledge-passport diff   PREV_MANIFEST CURR_MANIFEST --out OUT_DIR_OR_HTML \\
                           [--profile VENDOR_PROFILE] [--baseline BASELINE_ID] [--passport PASSPORT_ID] \\
                           [--tools-before FILE --tools-after FILE] \\
                           [--subproc-before FILE --subproc-after FILE] \\
                           [--signing-key PEM_OR_SEED] [--lang bilingual|en|fr] \\
                           [--verify-egress-dry-run] [--min-readiness-score N] [--fail-on-unresolved]

Exit codes: 0 ok, 1 verification/policy threshold failed, 2 usage or input validation error."""


class _UsageError(ValueError):
    pass


_BOOL_FLAGS = frozenset({"--force", "--verify-egress-dry-run", "--fail-on-unresolved"})


def _parse_args(argv: Sequence[str]) -> tuple[list[str], dict[str, str], set[str]]:
    pos: list[str] = []
    opts: dict[str, str] = {}
    flags: set[str] = set()
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in _BOOL_FLAGS:
            flags.add(arg)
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
        if cmd == "init":
            if pos:
                raise _UsageError("init does not accept positional arguments")
            unknown_opts = set(opts) - {"--out"}
            unknown_flags = flags - {"--force"}
            if unknown_opts or unknown_flags:
                raise _UsageError(f"unknown option(s): {sorted(unknown_opts | unknown_flags)}")
            if "--out" not in opts:
                raise _UsageError("init requires --out DIR")
            res = init_workspace(opts["--out"], force="--force" in flags)
            out.write(display_json(res) + "\n")
            return 0

        if cmd == "attest":
            if flags:
                raise _UsageError(f"unknown flag(s): {sorted(flags)}")
            if len(pos) != 1:
                raise _UsageError("attest requires exactly one MANIFEST path")
            unknown_opts = set(opts) - {"--profile", "--out", "--signing-key", "--baseline", "--passport"}
            if unknown_opts:
                raise _UsageError(f"unknown option(s): {sorted(unknown_opts)}")
            if "--out" not in opts:
                raise _UsageError("attest requires --out OUT_DIR")
            res = attest_release(
                pos[0],
                opts.get("--profile"),
                opts["--out"],
                signing_key_path=opts.get("--signing-key"),
                baseline_id=opts.get("--baseline"),
                baseline_passport_id=opts.get("--passport"),
            )
            out.write(display_json(res) + "\n")
            return 0

        if cmd == "diff":
            if len(pos) != 2:
                raise _UsageError("diff requires PREV_MANIFEST and CURR_MANIFEST")
            allowed_opts = {
                "--profile",
                "--out",
                "--signing-key",
                "--lang",
                "--min-readiness-score",
                "--baseline",
                "--passport",
                "--tools-before",
                "--tools-after",
                "--subproc-before",
                "--subproc-after",
            }
            unknown_opts = set(opts) - allowed_opts
            unknown_flags = flags - {"--verify-egress-dry-run", "--fail-on-unresolved"}
            if unknown_opts or unknown_flags:
                raise _UsageError(f"unknown option(s): {sorted(unknown_opts | unknown_flags)}")
            if "--out" not in opts:
                raise _UsageError("diff requires --out OUT_DIR")
            min_score = 0
            if "--min-readiness-score" in opts:
                try:
                    min_score = int(opts["--min-readiness-score"])
                except ValueError as exc:
                    raise _UsageError("--min-readiness-score must be an integer 0..100") from exc
                if not (0 <= min_score <= 100):
                    raise _UsageError("--min-readiness-score must be between 0 and 100")

            res = diff_releases(
                pos[0],
                pos[1],
                opts.get("--profile"),
                opts["--out"],
                signing_key_path=opts.get("--signing-key"),
                lang=opts.get("--lang", "bilingual"),
                verify_egress_dry_run_flag="--verify-egress-dry-run" in flags,
                baseline_id=opts.get("--baseline"),
                baseline_passport_id=opts.get("--passport"),
                tools_before_path=opts.get("--tools-before"),
                tools_after_path=opts.get("--tools-after"),
                subproc_before_path=opts.get("--subproc-before"),
                subproc_after_path=opts.get("--subproc-after"),
            )
            out.write(display_json(res) + "\n")
            if res["readiness_score"] < min_score:
                err.write(
                    f"keyledge-passport: readiness_score {res['readiness_score']} below --min-readiness-score {min_score}\n"
                )
                return 1
            if "--fail-on-unresolved" in flags and res["unresolved_count"] > 0:
                err.write(
                    f"keyledge-passport: {res['unresolved_count']} unresolved evidence condition(s) present (--fail-on-unresolved)\n"
                )
                return 1
            return 0

        raise _UsageError(f"unknown command {cmd!r} (expected init, attest, or diff)")
    except (_UsageError, PassportInputError) as exc:
        err.write(f"keyledge-passport: error: {exc}\n")
        return 2
    except PassportVerificationError as exc:
        err.write(f"keyledge-passport: verification failed: {exc}\n")
        return 1


def main(argv: Sequence[str] | None = None) -> int:
    return run(sys.argv[1:] if argv is None else argv)

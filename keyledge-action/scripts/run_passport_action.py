"""Offline runner for keyledge-action/action.yml (pure Python stdlib, zero egress)."""
from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Mapping


def _resolve_package_source(package_source: str) -> Path:
    raw = Path(package_source)
    candidates: list[Path] = [raw]
    if not raw.is_absolute():
        script_path = Path(__file__).resolve()
        # Resolve relative to the Action repo when invoked from an external customer $GITHUB_WORKSPACE cwd.
        for base in (script_path.parents[2], script_path.parents[1]):
            candidates.append(base / raw)
        if len(script_path.parents) > 3:
            candidates.append(script_path.parents[3] / raw)
        if package_source in ("packages/keyledge-python", "keyledge-python"):
            candidates.append(script_path.parents[2] / "keyledge-python")
    for cand in candidates:
        resolved = cand.resolve()
        if resolved.is_dir() or (resolved.is_file() and resolved.suffix.lower() == ".whl"):
            return resolved
    raise FileNotFoundError(f"package-source not found (expected directory or offline .whl): {package_source}")


def _attach_package_source(package_source: str) -> None:
    if not package_source:
        return
    src_str = str(_resolve_package_source(package_source))
    if src_str not in sys.path:
        sys.path.insert(0, src_str)


def _write_github_outputs(output_file: str | None, pairs: Mapping[str, str]) -> None:
    if not output_file:
        return
    p = Path(output_file)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8", newline="\n") as fh:
        for k, v in pairs.items():
            if "\n" in v or "\r" in v:
                raise ValueError(f"multiline output not permitted for {k!r}")
            fh.write(f"{k}={v}\n")


def _write_step_summary(summary_file: str | None, summary: Mapping[str, object]) -> None:
    if not summary_file:
        return
    drift = summary["drift_summary"]
    assert isinstance(drift, Mapping)
    ver = summary["verification_status"]
    assert isinstance(ver, Mapping)
    verified_flag = bool(ver.get("ok")) and bool(summary.get("zero_egress_verified"))
    lines = [
        "## Keyledge Supplier Release-Evidence Passport",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Passport ID | `{summary['passport_id']}` |",
        f"| Release Transition | `{drift['from_release_id']}` -> `{drift['to_release_id']}` |",
        f"| Drift State / Materiality | `{drift['state']}` / `{drift['materiality']}` ({drift['changed_count']}/12 fields) |",
        f"| Evidence Readiness Score | `{summary['readiness_score']} / 100` |",
        f"| Unresolved Evidence Conditions | `{summary['unresolved_count']}` ({summary['evidence_status_en']}) |",
        f"| Data Residency Status | `{summary['data_residency_status']}` |",
        f"| Bundle Manifest SHA-256 | `{summary['bundle_sha256']}` |",
        f"| Offline Verification & Zero-Egress | `{'PASS' if verified_flag else 'FAIL'}` ({ver['checks_passed']}/{ver['checks_total']} checks, 0 leaks) |",
        "",
        "> Offline cryptographic evidence record mapped to OSFI E-23 / Quebec AMF governance fields. "
        "Not a legal certification or regulatory endorsement.",
        "",
    ]
    p = Path(summary_file)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))


def run_from_env(env: Mapping[str, str] | None = None) -> int:
    cfg = os.environ if env is None else env
    prev_manifest = cfg.get("KEYLEDGE_PREV_MANIFEST", "").strip()
    curr_manifest = cfg.get("KEYLEDGE_CURR_MANIFEST", "").strip()
    vendor_profile = cfg.get("KEYLEDGE_VENDOR_PROFILE", "").strip()
    output_dir = cfg.get("KEYLEDGE_OUTPUT_DIR", "keyledge-passport-out").strip() or "keyledge-passport-out"
    signing_key = cfg.get("KEYLEDGE_SIGNING_KEY_PATH", "").strip() or None
    lang = cfg.get("KEYLEDGE_LANG", "bilingual").strip() or "bilingual"
    package_source = cfg.get("KEYLEDGE_PACKAGE_SOURCE", "keyledge-python").strip()

    if not prev_manifest or not curr_manifest or not vendor_profile:
        sys.stderr.write("keyledge-action: prev-manifest, curr-manifest, and vendor-profile are required\n")
        return 2

    try:
        min_score = int(cfg.get("KEYLEDGE_MIN_READINESS_SCORE", "0").strip() or "0")
    except ValueError:
        sys.stderr.write("keyledge-action: min-readiness-score must be an integer 0..100\n")
        return 2
    if not (0 <= min_score <= 100):
        sys.stderr.write("keyledge-action: min-readiness-score must be between 0 and 100\n")
        return 2

    fail_raw = cfg.get("KEYLEDGE_FAIL_ON_UNRESOLVED", "false").strip().lower()
    if fail_raw not in ("true", "false", "1", "0"):
        sys.stderr.write("keyledge-action: fail-on-unresolved must be 'true' or 'false'\n")
        return 2
    fail_on_unresolved = fail_raw in ("true", "1")

    _attach_package_source(package_source)
    from keyledge_passport import PassportInputError, diff_releases
    from keyledge_passport.engine import PassportVerificationError

    try:
        summary = diff_releases(
            prev_manifest,
            curr_manifest,
            vendor_profile,
            output_dir,
            signing_key_path=signing_key,
            lang=lang,
            verify_egress_dry_run_flag=True,
        )
    except PassportInputError as exc:
        sys.stderr.write(f"keyledge-action: input validation failed: {exc}\n")
        return 2
    except PassportVerificationError as exc:
        sys.stderr.write(f"keyledge-action: verification failed: {exc}\n")
        return 1

    out_root = Path(output_dir)
    verified_ok = bool(summary["verification_status"]["ok"]) and bool(summary["zero_egress_verified"])
    outputs = {
        "bundle-path": str(out_root / "bundle"),
        "bundle-sha256": str(summary["bundle_sha256"]),
        "readiness-score": str(summary["readiness_score"]),
        "drift-level": str(summary["drift_summary"]["materiality"]),
        "unresolved-count": str(summary["unresolved_count"]),
        "csv-path": str(out_root / "osfi-e23-amf-register.csv"),
        "html-path": str(out_root / "release-change-dossier.html"),
        "pdf-path": str(out_root / "release-change-dossier.pdf"),
        "summary-path": str(out_root / "passport-summary.json"),
        "verified": "true" if verified_ok else "false",
    }
    _write_github_outputs(cfg.get("GITHUB_OUTPUT"), outputs)
    _write_step_summary(cfg.get("GITHUB_STEP_SUMMARY"), summary)

    if not verified_ok:
        sys.stderr.write("keyledge-action: cryptographic verification or zero-egress check failed\n")
        return 1
    if int(summary["readiness_score"]) < min_score:
        sys.stderr.write(
            f"keyledge-action: readiness_score {summary['readiness_score']} < min-readiness-score {min_score}\n"
        )
        return 1
    if fail_on_unresolved and int(summary["unresolved_count"]) > 0:
        sys.stderr.write(
            f"keyledge-action: {summary['unresolved_count']} unresolved evidence condition(s) (fail-on-unresolved=true)\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(run_from_env())

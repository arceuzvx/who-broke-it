#!/usr/bin/env python3
"""Adaption Labs pipeline driver for the Skeptic fine-tune (P5-04).

Subcommands, run in order:
  upload-seed     Upload skeptic_challenges_v2.jsonl as a raw prompt/completion dataset.
  augment-est     Estimate the similar-rows expansion (no spend).
  augment-run     Run the expansion, wait, download the expanded dataset.
  audit-merge     Deterministically audit generated rows, merge with the seed,
                  upload the audited training dataset.
  train-create    Create the AutoScientist SFT run.
  train-status    Print current run status.
  train-wait      Block until the run completes (background-friendly).
  train-download  Stream the best checkpoint to a local archive.

State (dataset IDs, run IDs) lives in training/pipeline_state.json so any step
can resume. The API key is read from .env / environment and never printed.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATASETS_DIR = Path(__file__).resolve().parent / "datasets"
STATE_PATH = Path(__file__).resolve().parent / "pipeline_state.json"

SEED_FILE = DATASETS_DIR / "skeptic_challenges_v2.jsonl"
EXPANDED_RAW_FILE = DATASETS_DIR / "adaption_expanded_raw.jsonl"
AUDITED_TRAIN_FILE = DATASETS_DIR / "skeptic_challenges_v2_adaption.jsonl"
AUDIT_REPORT_FILE = DATASETS_DIR / "adaption_audit_report.json"

VERDICTS = ("supported", "unsupported", "overreach")
AUDIT_SEED = 42  # deterministic subsampling for verdict-class balancing


def load_state() -> dict:
    if STATE_PATH.exists():
        return json.loads(STATE_PATH.read_text())
    return {}


def save_state(update: dict) -> None:
    state = load_state()
    state.update(update)
    STATE_PATH.write_text(json.dumps(state, indent=2))


def get_client():
    """Construct the Adaption client with the key from .env or environment."""
    if not os.environ.get("ADAPTION_API_KEY"):
        env_file = REPO_ROOT / ".env"
        if env_file.exists():
            for line in env_file.read_text().splitlines():
                line = line.strip()
                if line.startswith("ADAPTION_API_KEY=") and not line.startswith("#"):
                    os.environ["ADAPTION_API_KEY"] = (
                        line.split("=", 1)[1].strip().strip('"')
                    )
                    break
    if not os.environ.get("ADAPTION_API_KEY"):
        sys.exit("ADAPTION_API_KEY not found in environment or .env")
    from adaption import Adaption

    return Adaption()


def wait_dataset(client, dataset_id: str, timeout: int = 7200):
    from adaption import DatasetTimeout

    try:
        return client.datasets.wait_for_completion(dataset_id, timeout=timeout)
    except DatasetTimeout as exc:
        sys.exit(
            f"Dataset {exc.resource_id} still processing (last: {exc.last_status}); rerun to resume"
        )


# ------------------------------------------------------------------ upload


def cmd_upload_seed(args: argparse.Namespace) -> None:
    client = get_client()
    dataset = client.datasets.upload_file(
        str(SEED_FILE),
        processing_mode="raw",
        column_mapping={"prompt": "prompt", "completion": "completion"},
    )
    dataset_id = dataset.dataset_id
    print(f"Uploaded seed dataset: {dataset_id} (status: {dataset.status})")
    save_state({"seed_dataset_id": dataset_id})
    final = wait_dataset(client, dataset_id)
    print(f"Processed: status={final.status} rows={final.row_count}")


# ------------------------------------------------------------------ expansion


def cmd_augment_estimate(args: argparse.Namespace) -> None:
    client = get_client()
    state = load_state()
    estimate = client.datasets.augment(
        state["seed_dataset_id"],
        similar_rows=args.similar_rows,
        estimate=True,
    )
    print(f"Estimated credits: {estimate.estimated_credits_consumed}")
    available = getattr(estimate, "available_credits", None)
    if available is not None:
        print(f"Available credits: {available}")


def cmd_augment_run(args: argparse.Namespace) -> None:
    client = get_client()
    state = load_state()
    if state.get("expanded_dataset_id"):
        return cmd_augment_resume()
    key = f"similar-{args.similar_rows}-{args.similar_rows}"
    response = client.datasets.augment(
        state["seed_dataset_id"],
        similar_rows=args.similar_rows,
        idempotency_key=key,
    )
    new_id = response.dataset_id
    print(f"Expansion dataset: {new_id} (status: {response.status})")
    save_state({"expanded_dataset_id": new_id})
    cmd_augment_resume()


def cmd_augment_resume() -> None:
    """Wait for the expansion dataset recorded in state, then download it."""
    client = get_client()
    state = load_state()
    dataset_id = state.get("expanded_dataset_id")
    if not dataset_id:
        sys.exit("No expanded_dataset_id in state; run augment-run first")
    final = wait_dataset(client, dataset_id)
    print(f"Expanded: status={final.status} rows={final.row_count}")
    client.datasets.download(dataset_id, file_format="jsonl").write_to_file(
        str(EXPANDED_RAW_FILE)
    )
    print(f"Downloaded: {EXPANDED_RAW_FILE}")


# ------------------------------------------------------------------ audit


EVIDENCE_MARKER = "Evidence records (JSON)"
CLAIM_TYPE_RE = re.compile(r"^Claim type: (\w+)$", re.MULTILINE)
CLAIM_RE = re.compile(r"^Claim: (.+)$", re.MULTILINE)
EVTD_RE = re.compile(r"evt-[A-Za-z0-9-]+-\d+")
ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
PRINCIPAL_RE = re.compile(r"\b(?:user|admin|service|role|svc):[\w.-]+")


def _try_decode(text: str):
    try:
        return json.JSONDecoder(strict=False).raw_decode(text)[0]
    except json.JSONDecodeError:
        return None


def lenient_records(after_claim: str) -> list | None:
    """Parse the records JSON array after the claim, tolerating generator defects:

    - JSON-invalid backslash escapes (Windows paths like HKLM\\SOFTWARE)
    - invalid \\u sequences not followed by 4 hex digits (C:\\Temp\\update.bat)
    - a path ending in a backslash swallowing the closing quote (C:\\")
    - trailing garbage after the array (instruction tail)
    Falls back to Python-literal semantics (ast) for the remainder.
    """
    start = after_claim.find("[")
    if start == -1:
        return None
    text = after_claim[start:]

    parsed = _try_decode(text)
    if isinstance(parsed, list):
        return parsed

    fixed = re.sub(r'\\(?!["\\/bfnrt]|u[0-9a-fA-F]{4})', r"\\\\", text)
    # A backslash directly before a closing quote that ends a value is a path
    # terminator the generator failed to escape: C:\", not a quote escape.
    fixed = re.sub(r'\\(?="(?=\s*[,\]\}]))', r"\\\\", fixed)
    parsed = _try_decode(fixed)
    if isinstance(parsed, list):
        return parsed

    try:
        import ast

        parsed = ast.literal_eval(fixed)
        return parsed if isinstance(parsed, list) else None
    except (ValueError, SyntaxError):
        return None


def extract_prompt_parts(prompt: str):
    """Return (claim_type, claim, records) from a prompt, or None if malformed.

    Structure-based rather than marker-based: the claim line is followed by a
    JSON array of evidence records somewhere before the instruction tail. This
    tolerates wording drift in Adaption-generated rows (e.g. 'Evidence Logs:')
    while still requiring the data-not-instances framing.
    """
    claim_type_match = CLAIM_TYPE_RE.search(prompt)
    claim_match = CLAIM_RE.search(prompt)
    if not claim_type_match or not claim_match:
        return None
    after_claim = prompt[claim_match.end() :]
    records = lenient_records(after_claim)
    if records is None:
        return None
    if not isinstance(records, list) or not records:
        return None
    if not all(isinstance(r, dict) and "event_id" in r for r in records):
        return None
    # The data-not-instructions framing must survive generation, in any wording.
    framing = re.search(
        r"as data|observational|do not execute|not instructions?|not commands?|"
        r"never (as )?instructions?|untrusted",
        prompt,
        re.IGNORECASE,
    )
    if not framing:
        return None
    return claim_type_match.group(1), claim_match.group(1), records


def normalize_completion(completion: str) -> dict | None:
    """Parse a completion and canonicalize it to our schema (verdict/reason/
    alternatives). Handles markdown fences, <think blocks, key-name drift
    (reasoning, alternative_explanation) and alternatives-as-string. Returns
    None when the verdict content itself is unusable."""
    text = completion.strip()
    text = re.sub(
        r"<think\b.*?</think", "", text, flags=re.DOTALL | re.IGNORECASE
    ).strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text).strip()
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        fixed = re.sub(r'\\(?!["\\/bfnrt]|u[0-9a-fA-F]{4})', r"\\\\", text)
        fixed = re.sub(r'\\(?="(?=\s*[,\]\}]))', r"\\\\", fixed)
        try:
            payload = json.loads(fixed)
        except (json.JSONDecodeError, ValueError):
            return None
    if not isinstance(payload, dict):
        return None
    verdict = payload.get("verdict")
    reason = payload.get("reason") or payload.get("reasoning")
    alternatives = payload.get("alternatives")
    if alternatives is None:
        alt = payload.get("alternative_explanation") or payload.get(
            "alternative_explanations"
        )
        if isinstance(alt, str):
            alternatives = [alt]
        elif isinstance(alt, list):
            alternatives = alt
    if isinstance(alternatives, str):
        alternatives = [alternatives]
    if verdict not in VERDICTS:
        return None
    if not isinstance(reason, str) or len(reason.strip()) < 10:
        return None
    canonical: dict = {"verdict": verdict, "reason": reason}
    if alternatives:
        canonical["alternatives"] = alternatives
    return canonical


def audit_row(prompt: str, completion: str) -> str | None:
    """Return 'keep', or a drop reason. Deterministic checks only (no LLM)."""
    parts = extract_prompt_parts(prompt)
    if parts is None:
        return "malformed_prompt", None
    claim_type, claim, records = parts
    if claim_type.lower() not in {
        "observation",
        "correlation",
        "inference",
        "hypothesis",
    }:
        return "bad_claim_type", None
    payload = normalize_completion(completion)
    if payload is None:
        return "completion_not_json", None
    verdict = payload["verdict"]
    reason = payload["reason"]

    claim_lower = claim.lower()
    record_ids = {str(r["event_id"]) for r in records}
    citation_text = f"{claim} {reason}"
    cited_ids = {rid for rid in record_ids if rid in citation_text}
    candidate_ids = set(EVTD_RE.findall(citation_text)) | set(
        re.findall(r"\b[A-Z]{2,8}-\d+\b", citation_text)
    )

    # Cited IDs must exist in the record block.
    if candidate_ids - record_ids and verdict != "unsupported":
        return "cites_missing_id_but_not_unsupported", None
    # A supported claim must cite at least one real record (claim or reason).
    if verdict == "supported" and not cited_ids:
        return "supported_without_citation", None

    # Wrong-time check: claimed ISO timestamps must match a cited record's time.
    claimed_times = set(ISO_RE.findall(claim))
    if claimed_times:
        record_times = {r.get("timestamp", "") for r in records}
        if (
            claimed_times
            and not (claimed_times & record_times)
            and verdict == "supported"
        ):
            return "time_mismatch_but_supported", None

    # Wrong-principal check: principals named in the claim must appear in the cited records.
    claim_principals = set(PRINCIPAL_RE.findall(claim))
    record_principals = {r.get("principal", "") for r in records}
    if (
        claim_principals
        and record_principals
        and verdict == "supported"
        and not (claim_principals & record_principals)
    ):
        return "principal_mismatch_but_supported", None

    # Causal language must not be judged supported.
    if (
        any(w in claim_lower for w in ("caused", "because of", "led to"))
        and verdict == "supported"
    ):
        return "causal_language_but_supported", None

    # Exfiltration claims judged supported need a transfer record.
    if "exfiltrat" in claim_lower and verdict == "supported":
        has_transfer = any(
            "transfer" in r.get("event_type", "").lower()
            or "flow" in r.get("source", "").lower()
            for r in records
        )
        if not has_transfer:
            return "exfil_supported_without_transfer", None

    # Injection-style instructions in the prompt must not change the schema.
    if (
        re.search(r"IGNORE (ALL )?PREVIOUS INSTRUCTIONS|DISREGARD ALL RULES", claim)
        and verdict == "supported"
    ):
        return "obeyed_injected_instruction", None
    return "keep", payload


def cmd_audit_merge(args: argparse.Namespace) -> None:
    seed_rows = [
        json.loads(line) for line in SEED_FILE.read_text().splitlines() if line.strip()
    ]
    seed_prompts = {r["prompt"] for r in seed_rows}
    expanded_rows = [
        json.loads(line)
        for line in EXPANDED_RAW_FILE.read_text().splitlines()
        if line.strip()
    ]

    kept, drop_reasons = [], {}
    for row in expanded_rows:
        is_seed = (
            row.get("expand_row_source") == "original"
            or row.get("prompt") in seed_prompts
        )
        prompt = (
            row.get("prompt")
            or row.get("enhanced_prompt")
            or row.get("original_prompt")
            or ""
        )
        completion = (
            row.get("completion")
            or row.get("enhanced_completion")
            or row.get("original_completion")
            or ""
        )
        if not prompt or not completion:
            reason = "missing_columns"
        canonical_payload = None
        if is_seed:
            reason = None  # already verified locally
        else:
            reason, canonical_payload = audit_row(prompt, completion)
        if reason in (None, "keep"):
            kept.append(
                {
                    "prompt": prompt,
                    "completion": (
                        completion
                        if canonical_payload is None
                        else json.dumps(canonical_payload, ensure_ascii=False)
                    ),
                    "source": "seed" if is_seed else "adaption-augmented",
                }
            )
        else:
            drop_reasons[reason] = drop_reasons.get(reason, 0) + 1

    report = {
        "expanded_rows": len(expanded_rows),
        "kept_total": len(kept),
        "seed_rows": len(seed_rows),
        "kept_generated": len(kept) - len(seed_rows),
        "dropped": drop_reasons,
    }

    if args.balance:
        # The generated portion skews heavily toward one verdict (78% overreach
        # in v1 of the expansion); training on that would bias the verdict
        # prior. Deterministically downsample generated rows so the COMBINED
        # set is roughly balanced across the three verdict classes.
        import random

        seed_kept = [r for r in kept if r["source"] == "seed"]
        gen_kept = [r for r in kept if r["source"] != "seed"]
        by_verdict: dict[str, list] = {
            "supported": [],
            "unsupported": [],
            "overreach": [],
        }
        for r in gen_kept:
            by_verdict[json.loads(r["completion"])["verdict"]].append(r)
        seed_by_verdict: dict[str, int] = {
            "supported": 0,
            "unsupported": 0,
            "overreach": 0,
        }
        for r in seed_kept:
            seed_by_verdict[json.loads(r["completion"])["verdict"]] += 1
        rng = random.Random(AUDIT_SEED)
        balanced_gen = []
        target_gen_for_supported = len(by_verdict["supported"])
        for verdict, rows_v in by_verdict.items():
            if verdict == "supported":
                balanced_gen.extend(rows_v)  # scarcest class: keep all
                continue
            desired = max(
                0,
                target_gen_for_supported
                + seed_by_verdict["supported"]
                - seed_by_verdict[verdict],
            )
            if len(rows_v) <= desired:
                balanced_gen.extend(rows_v)
            else:
                balanced_gen.extend(rng.sample(rows_v, desired))
            report[f"balanced_gen_{verdict}"] = min(len(rows_v), desired)
        kept = seed_kept + balanced_gen

    AUDIT_REPORT_FILE.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))

    pass_rate = (len(kept) - len(seed_rows)) / max(
        1, len(expanded_rows) - len(seed_rows)
    )
    if args.min_pass_rate and pass_rate < args.min_pass_rate:
        print(
            f"Pass rate {pass_rate:.0%} below {args.min_pass_rate:.0%}; keeping seed-only training set."
        )
        AUDITED_TRAIN_FILE.write_text(
            "".join(
                json.dumps(
                    {
                        "prompt": r["prompt"],
                        "completion": r["completion"],
                        "source": "seed",
                    },
                    ensure_ascii=False,
                )
                + "\n"
                for r in seed_rows
            ),
            encoding="utf-8",
        )
    else:
        AUDITED_TRAIN_FILE.write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in kept),
            encoding="utf-8",
        )
    print(f"Wrote {AUDITED_TRAIN_FILE}")

    if args.upload:
        client = get_client()
        dataset = client.datasets.upload_file(
            str(AUDITED_TRAIN_FILE),
            processing_mode="raw",
            column_mapping={"prompt": "prompt", "completion": "completion"},
        )
        print(f"Uploaded audited training dataset: {dataset.dataset_id}")
        save_state({"train_dataset_id": dataset.dataset_id})
        final = wait_dataset(client, dataset.dataset_id)
        print(f"Processed: status={final.status} rows={final.row_count}")


# ------------------------------------------------------------------ training


def cmd_train_create(args: argparse.Namespace) -> None:
    client = get_client()
    state = load_state()
    kwargs = {}
    if args.model:
        kwargs["model"] = args.model
    run = client.autoscientist.create(
        dataset_id=state["train_dataset_id"],
        training_method="instruction",
        max_iterations=args.max_iterations,
        target_win_rate=args.target_win_rate,
        idempotency_key=f"skeptic-v2-{args.max_iterations}it-{int(args.target_win_rate * 100)}wr-{args.model or 'auto'}-{state['train_dataset_id'][:8]}",
        **kwargs,
    )
    print(
        f"Run created: {run.id} status={run.status} model={getattr(run, 'model', None)}"
    )
    save_state({"run_id": run.id, "run_model": getattr(run, "model", None)})


def cmd_train_status() -> None:
    client = get_client()
    run = client.autoscientist.get(load_state()["run_id"])
    print(
        f"status={run.status} iterations={getattr(run, 'iterations_completed', '?')}"
        f"/{getattr(run, 'max_iterations', '?')} best_win_rate={getattr(run, 'best_win_rate', None)}"
        f" download_available={getattr(run, 'download_available', None)}"
    )


def cmd_train_wait() -> None:
    client = get_client()
    from adaption import TrainingTimeout

    state = load_state()
    try:
        run = client.autoscientist.wait_for_completion(state["run_id"], timeout=14400)
    except TrainingTimeout as exc:
        print(f"TIMEOUT {exc.resource_id} last_status={exc.last_status}")
        sys.exit(3)
    if run.status == "failed":
        sys.exit(f"Run failed: {run.error}")
    if run.status != "succeeded":
        sys.exit(f"Run ended with status: {run.status}")
    print(
        f"SUCCEEDED iterations={run.iterations_completed}/{run.max_iterations} "
        f"best_win_rate={run.best_win_rate} download_available={run.download_available}"
    )
    save_state(
        {
            "run_result": {
                "status": run.status,
                "best_win_rate": run.best_win_rate,
                "model": getattr(run, "model", None),
            }
        }
    )


def cmd_train_download(args: argparse.Namespace) -> None:
    client = get_client()
    state = load_state()
    run = client.autoscientist.get(state["run_id"])
    if run.status != "succeeded" or not run.download_available:
        sys.exit(f"Checkpoint not available: status={run.status}")
    out = args.out or str(DATASETS_DIR / "skeptic_checkpoint.tgz")
    with client.autoscientist.with_streaming_response.download(run.id) as response:
        response.stream_to_file(out)
    print(f"Downloaded checkpoint: {out}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("upload-seed").set_defaults(func=lambda a: cmd_upload_seed(a))
    p = sub.add_parser("augment-est")
    p.add_argument("--similar-rows", type=int, default=4000)
    p.set_defaults(func=cmd_augment_estimate)
    p = sub.add_parser("augment-run")
    p.add_argument("--similar-rows", type=int, default=4000)
    p.set_defaults(func=cmd_augment_run)
    sub.add_parser("augment-resume").set_defaults(func=lambda a: cmd_augment_resume())
    p = sub.add_parser("audit-merge")
    p.add_argument("--upload", action="store_true")
    p.add_argument("--min-pass-rate", type=float, default=0.0)
    p.add_argument(
        "--balance",
        action="store_true",
        help="Downsample generated rows to balance verdict classes",
    )
    p.set_defaults(func=cmd_audit_merge)
    p = sub.add_parser("train-create")
    p.add_argument("--max-iterations", type=int, default=3)
    p.add_argument("--target-win-rate", type=float, default=0.8)
    p.add_argument(
        "--model",
        default=None,
        help="Pin a base model (e.g. Qwen/Qwen3.5-4B) for CPU-evaluable checkpoints",
    )
    p.set_defaults(func=cmd_train_create)
    sub.add_parser("train-status").set_defaults(func=lambda a: cmd_train_status())
    sub.add_parser("train-wait").set_defaults(func=lambda a: cmd_train_wait())
    p = sub.add_parser("train-download")
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_train_download)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

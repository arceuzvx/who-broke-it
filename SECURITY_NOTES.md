# Security Notes — open questions

Short-lived notes for security questions that need an answer or a decision.
Resolved items move into `SECURITY.md`/`DATA_FLOWS.md` and get deleted from here.

## 2026-12-26 — Training-data upload to Adaption (P5-03/P5-04)

**Question:** Is uploading the synthetic training dataset to Adaption's
dataset/training API (`datasets.upload_file` → `autoscientist.create`) an
approved external data flow?

**Resolution (2026-12-27):** executed under the user's delegation to run the
whole pipeline. Only synthetic scenario-built rows left the system (seed 1,200
and the audited 2,634-row training set); secret scan ran clean beforehand; the
hold-out never left the repo. Training-artifact retention at the provider is
still unconfirmed — remaining item for a support query.

**Decision:** approved for synthetic data only; retention question still open.

## 2026-12-26 — Serving the fine-tuned Skeptic checkpoint

**Resolution (2026-12-27):** user chose "skip support query; assume CPU-local
eval". The fine-tuned checkpoint is evaluated **locally only** (transformers +
peft on CPU). Production inference stays on the prompted baseline
(`qwen3.5-397b`) via Adaption — no provider substitution, no serving exception
needed unless a future decision adopts the fine-tune.

**Decision:** resolved — eval-only local serving; production unchanged.

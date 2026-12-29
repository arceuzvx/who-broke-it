"""Report Writer — LLM-based executive summary generator.

Generates executive summaries and next steps from VERIFIED findings only.
Unsupported and contradicted findings are excluded from the narrative
but may be noted as gaps or resolved issues.

The report writer:
1. Takes only verifier-verified findings
2. Writes an executive summary (what happened, impact, confidence)
3. Lists concrete next steps (remediation, further investigation)
4. Notes missing evidence or unresolved questions
"""

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from who_broke_it_backend.agents.llm_support import (
    parse_llm_json,
    run_bounded,
    serialise_facts,
)


class ReportWriter:
    """LLM-based report writer for executive summaries.

    Writes reports from VERIFIED findings only, following the principle
    that only code-verified claims can appear in the narrative.
    """

    llm_runner: Any | None = None
    model_name: str | None = None

    def __init__(self, db_session: AsyncSession):
        self.db_session = db_session
        self._wire_llm_runner()

    def _wire_llm_runner(self) -> None:
        """Attach LLM runner when inference is configured."""
        from who_broke_it_backend.agents.llm_support import (
            AdaptionLlmRunner,
            llm_enabled,
        )
        from who_broke_it_backend.config import settings

        if not llm_enabled():
            return

        try:
            self.llm_runner = AdaptionLlmRunner(
                role="chat",  # Use chat model for report writing
                agent_name="report_writer",
                instruction=(
                    "You write executive security investigation reports from "
                    "VERIFIED findings only. Never include unsupported or "
                    "contradicted claims in the narrative. Be concise, "
                    "factual, and actionable. Cite evidence IDs for every "
                    "claim. Never attribute to people or threat actors "
                    "(logs show principals only). Never claim exfiltration "
                    "without a recorded transfer event. Structure output as "
                    "JSON with: executive_summary, impact_assessment, "
                    "verified_timeline, next_steps, missing_evidence."
                ),
                tools=[],  # Report writer needs no tools - facts are provided
                case_id=0,  # Not used
            )
            self.model_name = settings.adaption_model_for("chat")
        except Exception:  # noqa: BLE001 - heuristic path must survive
            pass

    async def write_report(
        self,
        verified_findings: list[dict],
        unsupported_findings: list[dict],
        contradicted_findings: list[dict],
        context: dict | None = None,
    ) -> dict:
        """Write an executive report from verified findings.

        Args:
            verified_findings: Verifier-verified findings (the only ones in narrative)
            unsupported_findings: Unsupported findings (noted as gaps)
            contradicted_findings: Contradicted findings (noted as resolved)
            context: Infrastructure context from chat

        Returns:
            Report dict with executive_summary, next_steps, etc.
        """
        # Build facts block from verified findings only
        facts = {
            "verified_findings": [
                {
                    "statement": f.get("statement", ""),
                    "claim_type": f.get("claim_type", ""),
                    "evidence_ids": f.get("evidence_ids", []),
                    "verdict_reason": f.get("verdict_reason", ""),
                }
                for f in verified_findings
            ],
            "unsupported_count": len(unsupported_findings),
            "contradicted_count": len(contradicted_findings),
            "context": context or {},
        }

        prompt = (
            "Write an executive security investigation report from these "
            "VERIFIED findings only. Do not include unsupported or contradicted "
            "claims in the narrative.\n\n"
            "Output JSON with:\n"
            "- executive_summary: 3-5 sentences on what happened\n"
            "- impact_assessment: business impact (low/medium/high) with justification\n"
            "- verified_timeline: ordered list of verified events\n"
            "- next_steps: 3-5 concrete remediation/investigation actions\n"
            "- missing_evidence: gaps noted from unsupported findings\n"
            "- confidence: overall confidence (0.0-1.0) based on evidence coverage\n\n"
            "Rules:\n"
            "- Cite evidence IDs for every claim\n"
            "- Never attribute to people or threat actors\n"
            "- Never claim exfiltration without transfer evidence\n"
            "- Be concise and actionable\n\n"
            f"FACTS: {serialise_facts(facts)}\n\n"
            "JSON only:"
        )

        # Try LLM first
        if self.llm_runner:
            response = await run_bounded(self.llm_runner, prompt)
            if response:
                parsed = parse_llm_json(response)
                if parsed and isinstance(parsed, dict):
                    return {
                        "agent": "report_writer",
                        "status": "completed",
                        "report": {
                            "executive_summary": parsed.get("executive_summary", ""),
                            "impact_assessment": parsed.get("impact_assessment", ""),
                            "verified_timeline": parsed.get("verified_timeline", []),
                            "next_steps": parsed.get("next_steps", []),
                            "missing_evidence": parsed.get("missing_evidence", []),
                            "confidence": parsed.get("confidence", 0.5),
                            "llm_generated": True,
                            "model_name": self.model_name,
                        },
                    }

        # Heuristic fallback: assemble report from verified findings
        return self._heuristic_report(
            verified_findings,
            unsupported_findings,
            contradicted_findings,
            context,
        )

    def _heuristic_report(
        self,
        verified_findings: list[dict],
        unsupported_findings: list[dict],
        contradicted_findings: list[dict],
        context: dict | None = None,
    ) -> dict:
        """Generate a heuristic report when LLM is unavailable."""
        if not verified_findings:
            return {
                "agent": "report_writer",
                "status": "completed",
                "report": {
                    "executive_summary": "No verified findings to report.",
                    "impact_assessment": "No verified impact.",
                    "verified_timeline": [],
                    "next_steps": [
                        "Review unsupported findings for further investigation."
                    ],
                    "missing_evidence": [
                        f.get("statement", "") for f in unsupported_findings
                    ],
                    "confidence": 0.0,
                    "llm_generated": False,
                },
            }

        # Build timeline from verified findings
        timeline = []
        for f in verified_findings:
            timeline.append(
                {
                    "statement": f.get("statement", ""),
                    "evidence_ids": f.get("evidence_ids", []),
                }
            )

        # Next steps from claim types
        next_steps = []
        claim_types = {f.get("claim_type") for f in verified_findings}
        if "authentication_failure" in str(claim_types).lower():
            next_steps.append("Review authentication logs and enforce MFA.")
        if "iam_change" in str(claim_types).lower():
            next_steps.append("Audit IAM changes and revoke unnecessary permissions.")
        if "sensitive_access" in str(claim_types).lower():
            next_steps.append("Review data access logs and implement DLP controls.")
        if not next_steps:
            next_steps.append("Continue monitoring for anomalous activity.")

        # Missing evidence from unsupported findings
        missing = [f.get("statement", "") for f in unsupported_findings]

        summary_parts = []
        for f in verified_findings[:3]:  # Top 3 findings
            summary_parts.append(f.get("statement", ""))

        return {
            "agent": "report_writer",
            "status": "completed",
            "report": {
                "executive_summary": "; ".join(summary_parts)
                if summary_parts
                else "Investigation completed.",
                "impact_assessment": f"Based on {len(verified_findings)} verified findings.",
                "verified_timeline": timeline,
                "next_steps": next_steps,
                "missing_evidence": missing,
                "confidence": min(0.9, 0.5 + 0.1 * len(verified_findings)),
                "llm_generated": False,
            },
        }

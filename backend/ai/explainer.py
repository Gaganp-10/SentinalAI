from typing import Optional
from backend.detectors.schema import Finding
from backend.ai.provider import get_ai_provider, is_ai_deadline_expired, mark_ai_call_outcome

def generate_vulnerability_explanation(finding: Finding, deadline: Optional[float] = None) -> str:
    """
    Invokes the AI provider to generate a structured explanation for the finding.
    Falls back to static templates if AI provider is offline/not configured.
    Respects any active shared AI deadline (via ``deadline`` or ``ai_deadline_scope``).
    """
    if is_ai_deadline_expired(deadline):
        mark_ai_call_outcome(timed_out=True, failed=True)
        raise TimeoutError("AI explanation timed out: shared AI deadline exceeded")

    provider = get_ai_provider()
    return provider.explain(
        type_name=finding.type,
        description=finding.description,
        severity=finding.severity,
        cwe_id=finding.cwe_id,
        code_snippet=finding.code_snippet
    )

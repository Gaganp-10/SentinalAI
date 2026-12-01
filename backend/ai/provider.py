import os
import time
import inspect
import logging
import contextvars
from contextlib import contextmanager
from abc import ABC, abstractmethod
from typing import Optional, List, Dict, Any
from openai import OpenAI, APIConnectionError, APITimeoutError, AuthenticationError
from backend.utils.config import settings

logger = logging.getLogger(__name__)

# Shared per-scan AI deadline and outcome state propagated across explain/fix/cascade calls
_ai_deadline_var: contextvars.ContextVar[Optional[float]] = contextvars.ContextVar("_ai_deadline_var", default=None)
_ai_state_var: contextvars.ContextVar[Optional[Dict[str, bool]]] = contextvars.ContextVar("_ai_state_var", default=None)


@contextmanager
def ai_deadline_scope(deadline: Optional[float]):
    """Context manager establishing a shared monotonic AI deadline for a scan."""
    state: Dict[str, bool] = {"call_timed_out": False, "call_failed": False}
    deadline_token = _ai_deadline_var.set(deadline)
    state_token = _ai_state_var.set(state)
    try:
        yield state
    finally:
        _ai_state_var.reset(state_token)
        _ai_deadline_var.reset(deadline_token)


def get_active_ai_deadline(deadline: Optional[float] = None) -> Optional[float]:
    return deadline if deadline is not None else _ai_deadline_var.get()


def get_remaining_ai_budget(deadline: Optional[float] = None) -> Optional[float]:
    active = get_active_ai_deadline(deadline)
    if active is None:
        return None
    return max(0.0, active - time.monotonic())


def is_ai_deadline_expired(deadline: Optional[float] = None) -> bool:
    active = get_active_ai_deadline(deadline)
    if active is None:
        return False
    return time.monotonic() >= active


def mark_ai_call_outcome(timed_out: bool = False, failed: bool = False) -> None:
    state = _ai_state_var.get()
    if state is not None:
        if timed_out:
            state["call_timed_out"] = True
            state["call_failed"] = True
        elif failed:
            state["call_failed"] = True

def _cap_prompt_text(text: Optional[str], max_len: int = 4000) -> str:
    """Caps prompt input text to avoid token exhaustion and huge context payloads."""
    if not text:
        return ""
    if len(text) <= max_len:
        return text
    return text[:max_len] + "\n# ... [truncated for AI prompt size limit] ...\n"

class AIProvider(ABC):
    @abstractmethod
    def explain(self, type_name: str, description: str, severity: str, cwe_id: Optional[str], code_snippet: Optional[str]) -> str:
        pass

    @abstractmethod
    def generate_fix(self, type_name: str, description: str, code_snippet: Optional[str], full_file_source: str) -> str:
        """Returns the corrected code snippet or file content."""
        pass

    @abstractmethod
    def ask_question(self, question: str, type_name: str, description: str, code_snippet: Optional[str], full_file_source: Optional[str]) -> str:
        pass

    @abstractmethod
    def ask_dependency_question(
        self,
        question: str,
        dep_context: str,
        dep_name: str,
        dep_version: str,
    ) -> str:
        """
        Answers a question about a vulnerable dependency finding.
        MUST only use the verified advisory data in dep_context.
        MUST NOT fabricate CVE IDs, version numbers, patch dates, or
        'latest version' claims that are not present in dep_context.
        """
        pass


class FallbackTemplateProvider(AIProvider):
    def explain(self, type_name: str, description: str, severity: str, cwe_id: Optional[str], code_snippet: Optional[str]) -> str:
        return f"""### Issue
A vulnerability of type **{type_name}** was detected.

### Reason
{description or "No detail provided by the linter."}

### Impact
Exploiting this could lead to unauthorized access, code execution, or information disclosure, depending on the context of the vulnerability.

### Severity
This is rated as **{severity}** based on common weakness classifications (like CWE/OWASP).

### Fix
Refactor the code snippet `{code_snippet or ""}` to follow industry secure coding guidelines:
- For SQL injections: use parameterized queries.
- For secrets: extract them to environment configuration files.
- For weak hashing: upgrade to bcrypt/argon2/PBKDF2.
- For dangerous calls (eval/exec): avoid parsing raw strings as executable code.
"""

    def generate_fix(self, type_name: str, description: str, code_snippet: Optional[str], full_file_source: str) -> str:
        # Static fallback: just return the code as-is with a comment, or try basic regex replace
        comment = f"# [FALLBACK] Please review and fix this {type_name} finding:\n# Snippet: {code_snippet}\n"
        return comment + full_file_source

    def ask_question(self, question: str, type_name: str, description: str, code_snippet: Optional[str], full_file_source: Optional[str]) -> str:
        if type_name and type_name != "General security question":
            desc_text = f" ({description})" if description else ""
            return f"AI Mentor is running in offline template-fallback mode because no AI API key was configured. The finding is a {type_name}{desc_text}. Please check standard OWASP top 10 rules for advice on how to address it."
        return "AI Mentor is running in offline template-fallback mode because no AI API key was configured. For general security questions, please consult OWASP Top 10 guidelines and industry secure coding practices."

    def ask_dependency_question(
        self,
        question: str,
        dep_context: str,
        dep_name: str,
        dep_version: str,
    ) -> str:
        return (
            f"AI Mentor is running in offline template-fallback mode (no AI API key configured). "
            f"The package `{dep_name}=={dep_version}` has known vulnerabilities. "
            f"Refer to the advisory records in the scan report and consult osv.dev or the package "
            f"changelog for verified remediation steps. "
            f"No CVE details or version recommendations can be provided without a live AI provider."
        )


class OpenAIProvider(AIProvider):
    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: Optional[str] = None,
        timeout: Optional[float] = None,
        deadline: Optional[float] = None,
    ):
        # Resolve effective per-call timeout.  Callers should pass timeout=None
        # so that the central AI_TIMEOUT_SECONDS setting is authoritative.
        # Explicit timeout overrides are accepted for compatibility.
        self._effective_timeout = (
            float(timeout) if timeout is not None
            else float(getattr(settings, "AI_TIMEOUT_SECONDS", 15.0) or 15.0)
        )
        self._deadline = deadline

        # Clamp OpenAI client timeout and retries to the active shared deadline
        # so neither a single attempt nor a retry can overshoot the scan budget.
        client_timeout = self._effective_timeout
        max_retries = 1
        active_deadline = get_active_ai_deadline(deadline)
        if active_deadline is not None:
            remaining = max(0.0, active_deadline - time.monotonic())
            if remaining < self._effective_timeout * 2:
                # Avoid a retry that could double latency past remaining budget
                max_retries = 0
                client_timeout = max(0.01, min(self._effective_timeout, remaining))

        self.client = (
            OpenAI(api_key=api_key, base_url=base_url, timeout=client_timeout, max_retries=max_retries)
            if base_url
            else OpenAI(api_key=api_key, timeout=client_timeout, max_retries=max_retries)
        )
        self.model = model
        self.base_url = base_url
        self._fallback = FallbackTemplateProvider()
        self.last_call_timed_out = False
        self.last_call_failed = False
        self.last_request_timeout = client_timeout
        self.last_request_max_retries = max_retries

    def _compute_request_budget(self, deadline: Optional[float], allow_retry: bool) -> tuple[float, int]:
        """
        Recalculate per-call timeout and retry count immediately before issuing a request.
        Raises TimeoutError if ``deadline`` has already expired.
        """
        if deadline is None:
            return self._effective_timeout, (1 if allow_retry else 0)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            self.last_call_timed_out = True
            self.last_call_failed = True
            mark_ai_call_outcome(timed_out=True, failed=True)
            raise TimeoutError("AI request timed out: shared AI deadline exceeded")

        if not allow_retry or remaining < self._effective_timeout * 2:
            req_retries = 0
            req_timeout = max(0.01, min(self._effective_timeout, remaining))
        else:
            req_retries = 1
            req_timeout = self._effective_timeout
        return req_timeout, req_retries

    def _call_chat_completion(
        self,
        model: str,
        messages: List[Dict[str, str]],
        temperature: float,
        deadline: Optional[float],
        allow_retry: bool,
    ) -> Any:
        """
        Execute a single chat completion bounded by ``deadline`` so retries or
        fallback calls cannot reuse stale timeout/retry settings (AUD5-03).
        """
        req_timeout, req_retries = self._compute_request_budget(deadline, allow_retry=allow_retry)
        self.last_request_timeout = req_timeout
        self.last_request_max_retries = req_retries

        completions_obj = self.client.chat.completions
        create_is_patched = "create" in getattr(completions_obj, "__dict__", {})
        if not create_is_patched and hasattr(self.client, "with_options"):
            bounded_client = self.client.with_options(timeout=req_timeout, max_retries=req_retries)
            return bounded_client.chat.completions.create(
                model=model,
                messages=messages,
                temperature=temperature,
            )

        # Compatibility path when tests patch provider.client.chat.completions.create directly:
        try:
            self.client.timeout = req_timeout
            self.client.max_retries = req_retries
        except Exception:
            pass
        create_fn = completions_obj.create
        target_fn = getattr(create_fn, "side_effect", None)
        inspect_target = target_fn if callable(target_fn) else create_fn
        try:
            params = inspect.signature(inspect_target).parameters
            accepts_timeout = "timeout" in params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
        except (ValueError, TypeError):
            accepts_timeout = False

        if accepts_timeout:
            return create_fn(
                model=model,
                messages=messages,
                temperature=temperature,
                timeout=req_timeout,
            )
        return create_fn(
            model=model,
            messages=messages,
            temperature=temperature,
        )

    def _create_completion(self, messages: List[Dict[str, str]], temperature: float) -> Any:
        self.last_call_timed_out = False
        self.last_call_failed = False
        active_deadline = get_active_ai_deadline(self._deadline)

        try:
            return self._call_chat_completion(
                model=self.model,
                messages=messages,
                temperature=temperature,
                deadline=active_deadline,
                allow_retry=True,
            )
        except Exception as e:
            if isinstance(e, (APITimeoutError, TimeoutError)):
                raise
            err_msg = str(e)
            # If the requested model is not found/deprecated on Groq, attempt fallback to available Groq models
            if "model_not_found" in err_msg or "does not exist or you do not have access" in err_msg:
                if self.base_url and "groq.com" in self.base_url:
                    alt_candidates = ["openai/gpt-oss-20b", "qwen/qwen3.8-27b", "openai/gpt-oss-120b"]
                    # Shared deadline enforcement across the fallback cascade (FINDING-4C / AUD5-03):
                    # never reset or exceed either the local cascade cap or the shared scan deadline.
                    local_cap = time.monotonic() + self._effective_timeout * 2
                    cascade_deadline = min(local_cap, active_deadline) if active_deadline is not None else local_cap
                    last_timeout_exc: Optional[Exception] = None
                    for alt_model in alt_candidates:
                        if alt_model != self.model:
                            if time.monotonic() >= cascade_deadline:
                                logger.warning(
                                    "Groq model fallback cascade: deadline exceeded; "
                                    "stopping at model '%s'.",
                                    alt_model,
                                )
                                if active_deadline is not None and time.monotonic() >= active_deadline:
                                    raise TimeoutError("AI model fallback timed out: shared AI deadline exceeded") from (last_timeout_exc or e)
                                if last_timeout_exc is not None:
                                    raise last_timeout_exc
                                break
                            try:
                                logger.info(f"Model '{self.model}' not available on Groq, trying fallback model '{alt_model}'")
                                res = self._call_chat_completion(
                                    model=alt_model,
                                    messages=messages,
                                    temperature=temperature,
                                    deadline=cascade_deadline,
                                    allow_retry=False,
                                )
                                self.model = alt_model
                                settings.GROQ_MODEL = alt_model
                                return res
                            except Exception as alt_exc:
                                if isinstance(alt_exc, (APITimeoutError, TimeoutError)):
                                    last_timeout_exc = alt_exc
                                    if active_deadline is not None and time.monotonic() >= active_deadline:
                                        raise TimeoutError("AI model fallback timed out: shared AI deadline exceeded") from alt_exc
                                    if time.monotonic() >= cascade_deadline:
                                        raise TimeoutError("AI model fallback timed out: cascade deadline exceeded") from alt_exc
                                continue
                    if last_timeout_exc is not None:
                        raise last_timeout_exc
            raise e

    def _handle_error(self, e: Exception, operation: str) -> None:
        err_msg = str(e)
        is_timeout = (
            isinstance(e, (APITimeoutError, TimeoutError))
            or "timeout" in err_msg.lower()
            or "timed out" in err_msg.lower()
        )
        self.last_call_timed_out = is_timeout
        self.last_call_failed = True
        mark_ai_call_outcome(timed_out=is_timeout, failed=True)

        if is_timeout:
            logger.warning(f"AI Provider request timed out ({e}), falling back to templates")
        elif isinstance(e, APIConnectionError) or "connection" in err_msg.lower() or "connect" in err_msg.lower():
            if (settings.AI_PROVIDER == "ollama") or (self.base_url and ("11434" in self.base_url or "ollama" in self.base_url.lower())):
                logger.warning(f"Ollama not reachable at {self.base_url}, falling back to templates")
            elif self.base_url:
                logger.warning(f"AI Provider not reachable at {self.base_url} ({e}), falling back to templates")
            else:
                logger.warning(f"AI Provider connection failed ({e}), falling back to templates")
        elif isinstance(e, AuthenticationError) or "401" in err_msg or "auth" in err_msg.lower() or "invalid api key" in err_msg.lower():
            logger.warning(f"AI Provider authentication failed (invalid API key: {e}), falling back to templates")
        elif "429" in err_msg or "rate limit" in err_msg.lower() or "ratelimit" in err_msg.lower():
            logger.warning(f"AI Provider rate limit (429) hit during {operation}, gracefully falling back to deterministic templates.")
        else:
            logger.warning(f"AI Provider {operation} failed ({e}), falling back to templates")

    def explain(self, type_name: str, description: str, severity: str, cwe_id: Optional[str], code_snippet: Optional[str]) -> str:
        safe_snippet = _cap_prompt_text(code_snippet, max_len=2000)
        prompt = f"""
Analyze the following security finding and write a detailed explanation.
Vulnerability Type: {type_name}
Severity: {severity}
CWE ID: {cwe_id or "N/A"}
Description: {description}
Code Snippet:
```python
{safe_snippet or "N/A"}
```

You MUST structure your response exactly as follows:
### Issue
Describe the specific issue clearly.

### Reason
Explain why this code pattern is insecure and how the vulnerability arises.

### Impact
Explain the security impact and what an attacker could achieve if they exploit this.

### Severity
Justify the severity rating based on exploitability and impact.

### Fix
Give general guidance on how to fix this class of vulnerability.
"""
        try:
            response = self._create_completion(
                messages=[
                    {"role": "system", "content": "You are an expert Application Security Engineer. Answer questions clearly and structure them strictly using markdown headers."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.2
            )
            return response.choices[0].message.content or "No explanation generated."
        except Exception as e:
            self._handle_error(e, "explanation generation")
            return self._fallback.explain(type_name, description, severity, cwe_id, code_snippet)

    def generate_fix(self, type_name: str, description: str, code_snippet: Optional[str], full_file_source: str) -> str:
        safe_snippet = _cap_prompt_text(code_snippet, max_len=2000)
        safe_full_source = _cap_prompt_text(full_file_source, max_len=8000)
        prompt = f"""
You are an expert secure coder. Fix the security vulnerability in the provided source code.
Vulnerability Type: {type_name}
Description: {description}
Code Snippet with vulnerability:
```
{safe_snippet or "N/A"}
```

Here is the full source code of the file containing the vulnerability. Modify it to fix the issue securely.

Full File Source:
```
{safe_full_source}
```

Instructions:
1. Fix the vulnerability described.
2. Return ONLY the complete corrected file content. Do NOT wrap it in markdown code blocks (like ```python ... ```), do NOT write any introductory or explanatory text. Return the raw code ready to be written directly to a file.
"""
        try:
            response = self._create_completion(
                messages=[
                    {"role": "system", "content": "You are a secure coding assistant. You only output raw, valid source code for files, without any explanation or markdown formatting."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.1
            )
            # Remove any accidentally included markdown formatting
            content = response.choices[0].message.content or ""
            content = content.strip()
            if content.startswith("```"):
                # strip out block markers
                lines = content.splitlines()
                if lines[0].startswith("```"):
                    lines = lines[1:]
                if lines and lines[-1].startswith("```"):
                    lines = lines[:-1]
                content = "\n".join(lines).strip()
            return content
        except Exception as e:
            self._handle_error(e, "fix generation")
            return self._fallback.generate_fix(type_name, description, code_snippet, full_file_source)

    def ask_question(self, question: str, type_name: str, description: str, code_snippet: Optional[str], full_file_source: Optional[str]) -> str:
        safe_snippet = _cap_prompt_text(code_snippet, max_len=2000)
        safe_full_source = _cap_prompt_text(full_file_source, max_len=8000)
        context_parts = []
        if type_name and type_name != "General security question":
            context_parts.append(f"- Type: {type_name}")
        if description:
            context_parts.append(f"- Description: {description}")
        if safe_snippet:
            context_parts.append(f"- Code Snippet:\n```\n{safe_snippet}\n```")
        if safe_full_source:
            context_parts.append(f"- Full File Source:\n```\n{safe_full_source}\n```")

        if context_parts:
            context_section = "Vulnerability details:\n" + "\n".join(context_parts) + "\n\n"
            intro = "You are a security mentor answering a developer's question about a specific vulnerability finding."
        else:
            context_section = ""
            intro = "You are a security mentor answering a developer's question about application security."

        prompt = f"""{intro}
{context_section}Question:
{question}

Provide concise, helpful security advice explaining what the developer should do or clarifying the concept.
"""
        try:
            response = self._create_completion(
                messages=[
                    {"role": "system", "content": "You are a helpful AppSec mentor guiding developers on secure coding practices."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.3
            )
            text = response.choices[0].message.content or "No response generated."
            text = text.replace("```\n\n```", "").replace("```\r\n\r\n```", "")
            return text
        except Exception as e:
            self._handle_error(e, "Q&A")
            return self._fallback.ask_question(question, type_name, description, code_snippet, full_file_source)

    def ask_dependency_question(
        self,
        question: str,
        dep_context: str,
        dep_name: str,
        dep_version: str,
    ) -> str:
        """
        Answers a developer's question about a vulnerable dependency finding.

        Strict grounding rules enforced by the prompt:
        - Answer ONLY from the verified advisory records supplied in dep_context.
        - NEVER fabricate CVE IDs, version strings, patch dates, release names,
          or 'latest version' / 'currently supported' claims that are not
          explicitly present in dep_context.
        - If the context does not contain enough information to answer
          confidently, say so explicitly rather than inventing data.
        - Distinguish clearly between what the advisory records state and
          general remediation guidance.
        """
        system_prompt = (
            "You are a security advisor helping developers understand vulnerable dependency findings. "
            "You MUST base your response strictly on the verified advisory records provided in the user "
            "message. You MUST NOT fabricate, infer, or hallucinate: CVE IDs, package version numbers, "
            "release dates, patch versions, 'latest version' claims, or remediation steps that are NOT "
            "explicitly stated in those records. "
            "If the provided records do not contain enough information to answer a question, clearly say "
            "\"The available advisory data does not confirm this\" or similar, and suggest the developer "
            "check authoritative sources (osv.dev, PyPI changelog, npm advisory database, etc.) directly. "
            "Always distinguish between facts drawn from the advisory records and general guidance."
        )

        user_prompt = f"""Verified advisory records for `{dep_name}=={dep_version}`:

{dep_context}

---
IMPORTANT: Base your answer ONLY on the advisory records above. Do NOT introduce CVE IDs,
version numbers, patch dates, or release claims that do not appear in those records.
If the records are insufficient to answer, say so explicitly.
---

Developer question:
{question}
"""
        try:
            response = self._create_completion(
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                temperature=0.1  # Low temperature: maximise faithfulness to provided records
            )
            return response.choices[0].message.content or "No response generated."
        except Exception as e:
            self._handle_error(e, "dependency Q&A")
            return self._fallback.ask_dependency_question(question, dep_context, dep_name, dep_version)


def get_ai_provider() -> AIProvider:
    provider_type = (settings.AI_PROVIDER or "template").strip().lower()

    if provider_type == "groq":
        if settings.GROQ_API_KEY and settings.GROQ_API_KEY.strip():
            return OpenAIProvider(
                api_key=settings.GROQ_API_KEY.strip(),
                model=settings.GROQ_MODEL,
                base_url="https://api.groq.com/openai/v1",
                # timeout=None → reads settings.AI_TIMEOUT_SECONDS (FINDING-4B fix)
            )
        else:
            logger.warning("GROQ_API_KEY is not set. Falling back to local templates.")
            return FallbackTemplateProvider()

    elif provider_type == "ollama":
        return OpenAIProvider(
            api_key="ollama",
            model=settings.OLLAMA_MODEL,
            base_url=settings.OLLAMA_BASE_URL,
            # timeout=None → reads settings.AI_TIMEOUT_SECONDS (FINDING-4B fix)
        )

    elif provider_type == "openai":
        if settings.OPENAI_API_KEY and settings.OPENAI_API_KEY.strip():
            return OpenAIProvider(
                api_key=settings.OPENAI_API_KEY.strip(),
                model=settings.OPENAI_MODEL,
                # timeout=None → reads settings.AI_TIMEOUT_SECONDS (FINDING-4B fix)
            )
        else:
            logger.warning("OPENAI_API_KEY is not set. Falling back to local templates.")
            return FallbackTemplateProvider()

    else:
        return FallbackTemplateProvider()

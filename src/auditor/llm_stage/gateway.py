import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv
from google import genai
from google.genai import errors, types
from pydantic import BaseModel, Field

load_dotenv()

ROOT_DIR = Path(__file__).resolve().parents[3]
LOG_FILE = ROOT_DIR / "logs" / "llm_token_usage.jsonl"

FREE_TIER_MODELS = [
    "gemini-3.8-flash",
    "gemini-4-hydrogen",
    "gemini-3.6-flash",
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
]


# --- Structured Output Schema enforced by Gemini ---
class LLMFindingItem(BaseModel):
    rule_id: str = Field(description="Short snake_case rule name, e.g. 'fix_bare_except'.")
    severity: str = Field(description="One of: CRITICAL, MAJOR, MINOR.")
    line_offset: int = Field(description="0-based line offset inside the target function.")
    message: str = Field(description="Concise explanation of the root cause and fix.")
    patched_function: str | None = Field(
        default=None,
        description="Complete corrected Python function preserving exact name and signature, or null if no fix is safe.",
    )
    confidence: float = Field(description="Confidence score between 0.0 and 1.0.")


class LLMReviewResult(BaseModel):
    findings: list[LLMFindingItem]


class GeminiGateway:
    """Handles Gemini API calls, Free-Tier model fallback, and JSONL token logging."""

    def __init__(self, log_file: Path = LOG_FILE) -> None:
        self.api_key = os.getenv("GEMINI_API_KEY")
        self.client = genai.Client() if self.api_key else None
        self.log_file = log_file

    @property
    def is_available(self) -> bool:
        return self.client is not None

    def send_prompt(
        self,
        prompt: str,
        *,
        file_name: str = "unknown",
        function_name: str = "unknown",
    ) -> LLMReviewResult:
        if not self.client:
            raise RuntimeError("GEMINI_API_KEY is not configured in .env or environment.")

        preferred = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
        candidates = [preferred] + [m for m in FREE_TIER_MODELS if m != preferred]

        last_error: Exception | None = None
        for model_name in candidates:
            try:
                response = self.client.models.generate_content(
                    model=model_name,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                        response_schema=LLMReviewResult,
                        temperature=0.1,
                    ),
                )
                self._log_usage(model_name, file_name, function_name, response.usage_metadata)

                if response.parsed is not None:
                    return response.parsed
                return LLMReviewResult.model_validate_json(response.text)

            except errors.APIError as err:
                last_error = err
                if err.code in (429, 503):
                    time.sleep(1)
                    continue
                raise

        assert last_error is not None
        raise last_error

    def _log_usage(self, model: str, file_name: str, function_name: str, usage) -> None:
        if usage is None:
            return
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "model": model,
            "file": file_name,
            "function": function_name,
            "prompt_tokens": usage.prompt_token_count or 0,
            "output_tokens": usage.candidates_token_count or 0,
            "thinking_tokens": getattr(usage, "thoughts_token_count", 0) or 0,
            "total_tokens": usage.total_token_count or 0,
        }
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        with self.log_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def health_check(self) -> tuple[bool, str]:
        """Verify API key and connectivity across Free-Tier models without using generation tokens."""
        if not self.client:
            return False, "GEMINI_API_KEY is missing."

        preferred = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
        candidates = [preferred] + [m for m in FREE_TIER_MODELS if m != preferred]

        last_err = "Unknown error"
        print("health_check")
        for model_name in candidates:
            try:
                # Lightweight metadata/token check: verifies auth + network + model status
                self.client.models.count_tokens(model=model_name, contents="ping")
                return True, f"Connected ({model_name})"
            except errors.APIError as err:
                last_err = f"{err.code} {err.message}"
                if err.code in (429, 503):
                    continue
                # 400/401/403 (bad API key) fails immediately—no point trying other models
                return False, f"Auth/API error: {last_err}"
            except Exception as err:
                return False, f"Network error: {err}"

        return False, f"All models unavailable: {last_err}"
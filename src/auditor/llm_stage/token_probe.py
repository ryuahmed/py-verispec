import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv
from google import genai
from google.genai import errors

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


def call_with_auto_fallback(client: genai.Client, prompt: str):
    preferred = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
    candidates = [preferred] + [m for m in FREE_TIER_MODELS if m != preferred]

    last_error = None
    for model_name in candidates:
        try:
            pre_count = client.models.count_tokens(model=model_name, contents=prompt)
            response = client.models.generate_content(model=model_name, contents=prompt)
            return model_name, pre_count, response
        except errors.APIError as err:
            last_error = err
            if err.code in (429, 503):
                time.sleep(1)
                continue
            raise
    raise last_error


def probe_and_log(target_file: Path) -> dict:
    if not os.getenv("GEMINI_API_KEY"):
        raise RuntimeError("GEMINI_API_KEY not found. Check your .env file.")

    client = genai.Client()
    source_code = target_file.read_text(encoding="utf-8")

    prompt = (
        "Read this Python file and list any bugs in 2 short bullet points. "
        "Do not rewrite the file.\n\n"
        f"```python\n{source_code}\n```"
    )

    # <-- Used right here instead of a single hardcoded model call
    used_model, pre_count, response = call_with_auto_fallback(client, prompt)
    usage = response.usage_metadata

    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "model": used_model,  # Logs whichever model actually answered
        "file": target_file.name,
        "pre_estimated_input_tokens": pre_count.total_tokens,
        "prompt_tokens": usage.prompt_token_count,
        "output_tokens": usage.candidates_token_count,
        "thinking_tokens": getattr(usage, "thoughts_token_count", 0) or 0,
        "total_tokens": usage.total_token_count,
        "estimated_cost_usd": 0.0,
    }

    LOG_FILE.parent.mkdir(exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(log_entry) + "\n")

    print(f"Used Model: {used_model}\n")
    print("API Reply:\n", response.text)
    print("\nLogged Token Usage:", json.dumps(log_entry, indent=2))
    return log_entry


if __name__ == "__main__":
    sample_fixture = ROOT_DIR / "tests" / "fixtures" / "case_bare_except.py"
    probe_and_log(sample_fixture)
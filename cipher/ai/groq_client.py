"""AI triage and explanation through the Groq chat-completions API.
The model receives finding metadata and short code snippets only. It is asked for explanations and
remediation, never exploit payloads. Without a key the tool still runs and reports rule-based advice."""
import json

import requests

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
SYSTEM_PROMPT = (
    "You are a defensive application security assistant. For each finding, explain the risk in plain "
    "English, rank the priority, and give concrete remediation steps. Do not write exploit code, "
    "attack payloads or step-by-step abuse instructions."
)


def chat(api_key: str, model: str, messages: list, timeout: float = 60.0) -> str:
    response = requests.post(
        GROQ_URL,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json={"model": model, "messages": messages, "temperature": 0.2},
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]


def review_findings(settings, findings: list, max_items: int = 30) -> str:
    if not findings:
        return "No findings to review."
    if not settings.groq_api_key:
        return ("AI review skipped: GROQ_API_KEY is not set. The rule-based remediation in the "
                "table above still applies.")
    items = [{"rule": f.rule_id, "title": f.title, "severity": f.severity,
              "location": f.location, "evidence": f.evidence[:160]} for f in findings[:max_items]]
    user_prompt = ("Summarise these findings. Group related issues, state the top three priorities, "
                   "and explain why each matters.\n\n" + json.dumps(items, indent=1))
    try:
        return chat(settings.groq_api_key, settings.groq_model,
                    [{"role": "system", "content": SYSTEM_PROMPT},
                     {"role": "user", "content": user_prompt}])
    except requests.RequestException as exc:
        return f"AI review failed ({exc.__class__.__name__}). Rule-based results are unaffected."

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

DEFAULT_MODEL = "llama-3.3-70b-versatile"


def load_dotenv(path: str = ".env") -> None:
    """Load KEY=VALUE pairs from a local .env file without overriding real environment variables."""
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass
class Settings:
    groq_api_key: Optional[str]
    groq_model: str = DEFAULT_MODEL
    request_timeout: float = 10.0
    max_path_probes: int = 12
    probe_delay: float = 1.0
    user_agent: str = "Cipher/1.0 (authorised security assessment)"


def get_settings() -> Settings:
    load_dotenv()
    return Settings(
        groq_api_key=os.getenv("GROQ_API_KEY") or None,
        groq_model=os.getenv("GROQ_MODEL", DEFAULT_MODEL),
    )

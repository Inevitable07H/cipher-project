from pathlib import Path
from urllib.parse import urlparse

AUTH_PHRASE = "I AM AUTHORISED"


class ScopeError(ValueError):
    """Raised when a target falls outside what Cipher will assess."""


def validate_target_url(url: str) -> str:
    url = url.strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ScopeError("Only http:// and https:// targets are allowed.")
    if not parsed.hostname:
        raise ScopeError("The URL has no host name.")
    return url


def validate_codebase(path: str) -> Path:
    root = Path(path).expanduser().resolve()
    if not root.is_dir():
        raise ScopeError(f"Not a folder: {root}")
    return root


def confirm_authorisation(target: str, ask=input) -> bool:
    """The user must explicitly confirm they may test the target."""
    print(f"\nYou are about to assess: {target}")
    print("Only test systems you own or have written permission to test.")
    answer = ask(f'Type "{AUTH_PHRASE}" to continue: ')
    return answer.strip().upper() == AUTH_PHRASE

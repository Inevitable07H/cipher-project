# Cipher

Cipher is a terminal security assessment tool with two modes:

1. **White-box**: scans a codebase folder with rule-based checks, asks Groq for an explanation of each
   finding, and can apply safe, rule-defined fixes to a copy of the code.
2. **Black-box**: non-intrusive checks on a URL (security headers, cookies, HTTPS redirect, and GET probes
   for exposed files with baseline comparison). It sends no attack payloads.

## Authorised use only
Cipher requires you to type `I AM AUTHORISED` before any test. Only assess systems you own or have
written permission to test. A suitable public practice target is OWASP Juice Shop
(https://owasp.org/www-project-juice-shop/).

## Setup (GitHub Codespaces or local)
```bash
pip install -r requirements.txt
cp .env.example .env        # then put your key in .env
python -m cipher            # choose 1 (white-box) or 2 (black-box)
```
Never commit `.env`. Use a new key if one has ever been shared publicly.

## Try it
- White-box: enter `dummy_app` as the folder. The sample contains intentional flaws for testing.
- Black-box: enter the Juice Shop URL, for example `https://demo.owasp-juice.shop` or a local instance
  started with `docker run -p 3000:3000 bkimminich/juice-shop` and `http://localhost:3000`.

## Tests
```bash
pytest -q
```

## Output
Reports are written to `cipher_reports/` as Markdown and JSON. Fixed copies are written next to the
original folder as `<name>_cipher_fixed/`.

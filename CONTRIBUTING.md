# Contributing to Open Agent Control Plane

Thank you for helping improve `open-agent-control-plane`!

## Development Setup

```bash
git clone https://github.com/AkulaGowtham/open-agent-control-plane.git
cd open-agent-control-plane
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Required Checks Before Opening a PR

1. **Linter:**
   ```bash
   ruff check .
   ```
2. **OPA Rego Policy Tests:**
   ```bash
   opa test policies/ -v
   ```
3. **Python Test Suite:**
   ```bash
   pytest -v
   ```
4. **Security & Code Quality Rules:**
   - All `.rego` policy changes must keep `default allow := false` and include unit tests in `policies/agent_authz_test.rego`.
   - New endpoints or tools must enforce tenant isolation, JSON Schema validation, and immutable audit logging.
   - Never commit real secrets, API keys, or `.env` files.

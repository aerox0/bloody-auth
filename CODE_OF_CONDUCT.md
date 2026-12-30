# Code of Conduct

## Our Pledge

We as contributors and maintainers pledge to make participation in **Bloody Auth** a respectful, harassment-free, and technically constructive experience for everyone, regardless of background, experience level, or identity.

We are committed to maintaining a welcoming community focused on engineering rigor, security, and faithful compatibility with [Better Auth](https://github.com/better-auth/better-auth).

## Expected Behavior

- Be respectful, constructive, and empathetic in issues, pull requests, and discussions.
- Focus feedback on technical merit, protocol fidelity, and security invariants rather than individuals.
- Accept constructive criticism gracefully and prioritize what is best for the project and its users.
- Respect project scope, security boundaries, and disclosure policies.

## Unacceptable Behavior

- Harassment, personal attacks, insults, derogatory comments, or discriminatory language.
- Publishing others' private information, credentials, or undisclosed security vulnerabilities publicly.
- Submitting unverified, spam, or drive-by pull requests without testing or understanding the changes.
- Misrepresenting compatibility coverage, test results, or security audit status.

---

## Project Scope: 1:1 Better Auth Port

For the foreseeable future, **Bloody Auth is strictly a 1:1 port of Better Auth** (currently pinned to `v1.7.31`).

- **Parity first:** HTTP routes, request/response payloads, status codes, error codes, cookie formats, session semantics, and database schemas are intentionally kept compatible with upstream Better Auth so existing Better Auth clients and shared databases work seamlessly.
- **No ad-hoc divergence:** Feature requests that introduce custom auth flows or diverge from Better Auth's API contract are generally out of scope until adopted upstream—except where Blood's language model requires typed declarative equivalents for JavaScript callbacks or non-JS runtime wiring.
- **Unsupported drivers:** Database backends without native Blood drivers (such as MySQL, MSSQL, and MongoDB) are currently out of scope until pure-Blood or official Blood drivers exist.

## Opening Quality Issues

To help maintainers reproduce and fix bugs quickly, please include complete diagnostic data and a direct comparison against upstream Better Auth whenever reporting a bug or compatibility mismatch:

1. **Environment & versions:**
   - `blood --version`
   - Bloody Auth commit SHA or release tag
   - Database backend and version (PostgreSQL version or pure-Blood SQLite)
   - Better Auth client SDK / server reference version (if comparing side-by-side)
2. **Minimal reproduction & redacted config:**
   - Exact configuration (`Config` struct or `config.toml`) and minimal request/code steps to reproduce.
   - **Never post real secrets:** Redact `BETTER_AUTH_SECRET`, `BETTER_AUTH_SECRETS`, `DATABASE_URL` credentials, `REDIS_URL` credentials, OAuth client secrets, session cookies, API keys, and passwords.
3. **`bloody-auth` vs `better-auth` behavior comparison:**
   - Clearly document what **Better Auth** returns (HTTP status, headers, `Set-Cookie`, JSON response body, error code, and DB row state).
   - Clearly document what **Bloody Auth** returns for the exact same input and configuration.
   - Include relevant redacted logs, unit test failures, or `compat/` report snippets.

Issues lacking reproduction steps or comparing against an unverified expectation may be labeled `needs-info` until diagnostic details are provided.

## Mandatory AI Disclosure on Pull Requests

**Every opened pull request MUST disclose any AI tools, agents, or models used** in creating, editing, reviewing, or generating code, tests, or documentation.

In your PR description, clearly state:
- Whether AI assistance was used (`None`, or the specific tool(s) and model(s) used, e.g. `Claude / Gemini / DeepSeek / Codex`).
- Which parts of the PR were AI-assisted vs hand-written.
- How you personally reviewed, understood, and verified the changes (e.g., `blood check`, `blood test`, `compat/` parity tests).

AI-assisted contributions are welcome when thoroughly reviewed and verified by the author. Pull requests that fail to disclose AI usage—or that dump unverified AI output onto maintainers—may be closed without review.

## Security Disclosures

Do **not** open public GitHub issues for suspected security vulnerabilities, authentication bypasses, cryptographic weaknesses, or secret leaks.

Instead, report security issues privately via GitHub Security Advisories on this repository with reproduction details, affected commit/version, and impact assessment. See [docs/security.md](docs/security.md) for the project's threat model and current pre-alpha cryptography/TLS status.

## Enforcement

Maintainers are responsible for clarifying and enforcing these standards. Instances of abusive, harassing, or otherwise unacceptable behavior may be reported to the repository maintainers via GitHub. Maintainers may edit, lock, or remove comments, issues, or pull requests that violate this Code of Conduct, and may temporarily or permanently ban repeat offenders from participating in the repository.

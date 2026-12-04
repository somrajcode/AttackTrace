# AttackTrace — Security Architecture & Threat Model

This document outlines the security architecture, controls, and secure development practices implemented across the AttackTrace platform.

---

## 1. Authentication & Session Management

- **Password Hashing:** Passwords are never stored in plaintext. They are hashed using **bcrypt** with a work factor of 12 (`passlib.context.CryptContext(schemes=["bcrypt"])`).
- **Stateless Tokens:** Authentication issues signed **JSON Web Tokens (JWT)** using the HMAC-SHA256 (`HS256`) algorithm.
- **Configurable Lifespan:** Access tokens carry a strict UTC expiration claim (`exp`) configured via `ACCESS_TOKEN_EXPIRE_MINUTES`.
- **Role-Based Access Control (RBAC):** Users are assigned granular roles (`analyst_l1`, `admin`). Sensitive operations (rule threshold tuning, user management, containment dispatch) are restricted to authorized roles.

---

## 2. API Security & Input Validation

- **Strong Type Validation:** All incoming REST payloads are validated using **Pydantic v2** models before reaching domain services. Malformed inputs, unexpected fields, or invalid types are rejected with HTTP 422 Unprocessable Entity.
- **SQL Injection Prevention:** All database operations utilize **SQLAlchemy ORM** parameterized queries. Raw string concatenation in SQL queries is strictly prohibited across the entire codebase.
- **Cross-Origin Resource Sharing (CORS):** The FastAPI application restricts cross-origin access to explicitly configured domains via `CORS_ORIGINS`. Wildcard `*` origins are disabled in production configurations.
- **Audit Trail Logging:** All containment operations, rule modifications, and user logins are logged through the compliance audit module (`app/core/audit.py`).

---

## 3. Simulation Guardrails & Data Ethics

AttackTrace enforces strict simulation boundaries to ensure technical integrity:
1. **Simulation Lab Guardrail:** All containment actions (host isolation, account lock, IP blocking) execute strictly inside the AttackTrace database boundary. The application does not communicate with or alter live production EDR agents, Active Directory Domain Controllers, or physical perimeter firewalls.
2. **Zero Fabricated Threat Intelligence:** The platform never fabricates live threat intelligence scores, external reputation lookups, or unverified WHOIS data. Missing telemetry fields remain explicitly `null` rather than being invented.
3. **Transparent Decision Engine:** The analyst decision assistant operates deterministically using rule catalogs and time deltas, ensuring 100% explainability without opaque generative hallucinations.

---

## 4. Reporting Security Vulnerabilities

To report a vulnerability or security flaw in AttackTrace, please open an issue in the project repository or contact the lead maintainer directly.

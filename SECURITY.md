# Security Policy

## Supported Versions

Security fixes are provided for the latest released minor line and, when
practical, the previous minor line:

| Version | Supported |
|---------|-----------|
| 0.17.x  | Yes       |
| 0.16.x  | Best effort |
| < 0.16  | No        |

## Reporting a Vulnerability

Please do **not** open a public issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting for this repository:

- Open the repository **Security** tab and choose **Report a vulnerability**.
- Include affected version/tag, a concise reproduction, impact, and any
  suggested mitigation. Do not include real credentials, private keys, or
  production hostnames.

If private reporting is unavailable, contact the maintainers through a private
channel listed on the repository profile before disclosing details publicly.

## Scope and Security Model

intrax is an mTLS-based reverse tunnel. Useful areas to review include:

- TLS certificate validation, client certificate fingerprint / identity binding,
  and authentication token comparisons.
- `clients.json` registry permissions (expected `0600`), token hashing, TOFU
  binding, revocation/expiry handling, and tunnel ACL enforcement.
- Client enrollment and certificate rotation (`v0.15`): one-time enrollment
  tokens in `enrollment.json` (salted hash only), independent TLS 1.3 endpoint
  with ALPN `intrax-enroll`, CA private key file/permission checks
  (`ca_key_path`, `0600`), CSR validation and allowed key algorithms, renewal
  fingerprint checks, old-certificate rejection, and redaction of secrets from
  errors/audit/logs.
- Dashboard token roles (`viewer`/`admin`), loopback binding, and audit logging.
- ACME account/certificate storage permissions (`0600`), HTTP-01 challenge
  path handling, renewal atomicity, and HTTPS termination certificate isolation
  from the internal mTLS CA.
- Traffic limits, quotas, tunnel admission controls, and data-plane relay
  isolation (TCP/UDP/HTTP/HTTPS and optional TCP mux).
- HTTP/HTTPS request policy, temporary share links/sessions, visitor OIDC
  sessions, and Inspector metadata redaction (`v0.9`–`v0.11`).
- Reverse-proxy trust boundary (`v0.16`): independent listener binds
  (`control_bind`/`http_bind`/`https_bind`/`tunnel_bind`), `trusted_proxies`
  gating of `X-Forwarded-For`/`X-Forwarded-Proto`/`X-Request-Id`, and optional
  TCP PROXY protocol v1/v2 parsing (trusted source check, length/header bounds,
  malformed header rejection, per-tcp-tunnel override validation and ACL
  enforcement on extracted client IP).
- Service catalog / remote client configuration (`v0.17`): `services.json`
  permissions (`0600`) and atomic writes, service id/field validation, CA path
  confinement to the server certificate directory, static `[access.tunnels]`
  conflict rejection, capability-gated `RemoteConfig` delivery, client-side
  conflict rejection (local tunnels are never overridden), and audit records
  without token/key material.
- Kubernetes connector packaging (`v0.17`): non-root container/Helm defaults,
  read-only root filesystem, optional writable certificate rotation volume, and
  no externally exposed dashboard Service.
- Release artifacts, checksums (`sha256.sum`), GPG signatures when configured,
  and GitHub artifact attestations for public releases.

Please avoid testing against third-party systems you do not own or have
explicit permission to test.

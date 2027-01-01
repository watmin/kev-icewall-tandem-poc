# Security policy

## Scope

This repository is a lab prototype replica of the `wave_f_adjud_v28` tandem
decision candidate. It is not a live production deployment, and production EC2
hardware behavior is not claimed. Quality and security gates cover the replica
code, scripts, configuration, documentation, build artifacts, and pinned
development toolchain.

## Reporting a vulnerability

- Use the repository hosting provider's private vulnerability reporting or
  security advisory workflow.
- Do not open a public issue containing exploit details, credentials, or raw
  customer transcripts.
- Include affected file, revision, impact, and minimal reproduction steps; avoid
  attaching secrets or full transcripts.

## CI/CD security controls

- GitHub Actions workflows use least-privilege top-level permissions and grant
  write scopes only to the specific release, attestation, or CodeQL jobs that
  need them.
- Pull requests run dependency review, secret scanning, Bandit, pip-audit, and
  CodeQL Python analysis.
- Release artifacts carry a CycloneDX SBOM and build provenance attestation;
  releases run from a protected `release` environment on version tags.
- Dependabot tracks pip, npm, and GitHub Actions updates weekly.
- Production deployments should authenticate with OIDC federation rather than
  long-lived cloud keys, use protected environments with required reviewers, and
  enforce branch protection and signed tags or commits.

## Data handling and privacy

- Reviewed-scope evidence records summary counts and minimal excerpts only; no
  raw transcripts are stored in parity reports.
- Candidate inputs are label-blind rec-only units; adjudicator requests do not
  receive gate hints or gold labels.
- Secret scanning uses `.secrets.baseline` generated without exposing raw secret
  values; the baseline records hashed reviewed false positives from fixture
  candidate cue strings and no live credentials. Do not commit credentials,
  tokens, or private keys.
- Runtime code has no third-party runtime dependencies; pinned development tools
  are audited by pip-audit.

## Known limitations

- `bandit` skips are documented in `.bandit.yaml` for test asserts, taxonomy
  label false positives, and intentional decode fallback handling.
- Dependency review and CodeQL availability depend on repository hosting plan
  and permissions.
- Lab throughput and precision measurements are not production capacity or
  production security guarantees.

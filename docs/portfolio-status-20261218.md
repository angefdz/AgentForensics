# Functional prototype closeout — 18 December 2026

The owner closed the first functional research version for portfolio presentation.
No additional experiments, Gemini requests or remote tool executions are part of
this closeout. This is a source/documentation snapshot on the existing feature
branch, not a new numbered release/tag or a merge to main.

## Validation boundary

The existing engine has finite native E05/E06 validation and real recorded Gemini
remote demonstrations. The most recent dashboard/navigation revision has portable
regression tests and recorded-evidence browser inspection, but **real end-to-end
execution initiated from that latest UI remains pending**. The subsequently
prepared progressive validation was not authorized to run: the owner chose to
close this version without further experiments. Read-only readiness checks do
not substitute for an executed model → worker → sensors → UI session.

Historical report dates/scopes remain authoritative. V1's clean-control failure,
V2's narrow profile, partial ETW coverage, candidate associations and inconclusive
E07 attempts are retained. The final real E07 pair did not show a repeated tool
request; that finite negative result is not general injection immunity.

## Presentation changes

README.md now leads with the research question, current capabilities, architecture,
recorded observations, honest limitations, setup paths and dependency boundaries.
It includes two metadata-stripped derivatives of previously captured Public Demo
and Experiments screenshots under docs/images/. Original screenshots and native
captures are unchanged locally. The navigation work from the previous iteration
is included; no new functional feature was added in this closeout.

The Public Demo is static and read-only, with two highlighted real recorded
Gemini sessions. All 26 research cases remain in Experiments. Local Lab sessions
are separate from historical research. Only the project's own bounded document
agent is integrated; arbitrary external-agent support is not implemented.

## Verification

- Portable Python regression: 156 discovered; 151 passed and 5 native/SSH
  integrations skipped. Skipped native V1 acceptance is not a pass.
- Frontend regression: 44 passed, including navigation/session retention and
  recorded evidence paths. Both Public Demo and Local Lab builds passed.
- The 26 packaged case hashes and 78 registered original source hashes matched.
- Final publication selection checked locally for known credential bytes and
  secret/privacy signatures, alongside the retained prior full-tree audit.
- New screenshots contain only the recorded public app viewport; ExifTool removed
  metadata from derivatives. Personal originals, configs, .env, tokens and audit
  outputs remain ignored. No credential value is part of this document.

Detailed private verification logs/manifests are retained locally under
artifacts/portfolio-closeout-20261218-001/. No new native evidence was generated.
No exhaustive secret-format, account security, billing/quota, Safari, universal
accessibility or universal detection guarantee is asserted by these checks.

# Pre-publication audit — 18 December 2026

**Disposition: READY TO PUBLISH for the reviewed source/static-demo selection,
subject to owner approval and the limitations below. No commit, push, history
rewrite, deployment or visibility change is authorized by this report.**

No detected credential exposure was found in the reviewed public candidates or
Git object content. Readiness is scoped to the exact reviewed manifest, not the whole private working
directory, account security or an assertion that every possible secret format
has been ruled out. Final owner review remains mandatory.

## Scope and tools

Local-only Python byte/pattern scanners, Git plumbing, SHA-256, ExifTool,
installed dependency metadata, pip, npm/Vite/Vitest and unittest. Gitleaks was
not installed and was not downloaded. No repository or secret was submitted to
an external analysis service. No Gemini request or Windows execution occurred.

The completed inventory covered 16,440 files and 3,422,921,234 bytes at scan time,
including ignored/hidden files, original artifacts, installed dependencies and
compiled frontend assets. It excluded audit outputs created during the run, so
it is a bounded snapshot rather than a continually changing filesystem claim.
202 Git objects were decoded (including unreachable objects), with reachable
branches/tags/reflogs considered. Five reachable commits and v0.1.0 were present.

Known local Gemini/token values were compared without emitting values. The
scanner applied credential signatures and privacy/assignment heuristics to
public candidates, Git objects and small records. Large binary chunks were
checked for known credential bytes and selected key prefixes; opaque ETL contents
were not universally decoded for privacy. Two initial all-binary regex attempts
were interrupted for excessive runtime and replaced by the completed bounded
streaming scan. They are not represented as completed scans.

## Findings and severity

| Finding | Severity / disposition |
| --- | --- |
| Real Gemini key in local .env | Sensitive local material; ignored, absent from tested public/Git sources; no key validity or quota probe |
| Existing viewer tokens | Sensitive local material; ignored, not found in tested public/Git sources; not deleted or rotated |
| .env initially mode 0644 | Medium local exposure risk; changed to 0600 without changing contents |
| Private original captures/configuration/screenshots | High exposure impact if published; remain ignored locally, never copied into the proposed tree |
| Design-tool state could enter the source selection | Excluded .impeccable/; public design guidance remains available in DESIGN.md |
| Historical OS versions resemble private IPs | Reviewed false positives; source documents unchanged |
| Email/authorization patterns in tests and public records | Reviewed synthetic addresses, schema fields, redaction tests and permission semantics; not live credentials |
| Private-key prefix strings in Frida binaries | Library string matches; no complete PEM private-key blocks in these hits; binaries excluded |
| Public image metadata | No author, GPS, device or private path metadata detected in the two public PNGs |
| Initial offline Python install check | Failed because the existing environment lacked setuptools; retained. A subsequent isolated build and wheel target install passed; runtime dependencies reused |

No revocation is required by a detected public/history leak in this scan. This
is not proof of no previous exposure outside the inspected repository. If the
owner knows a key was disclosed elsewhere, rotate it separately; this audit did
not access account dashboards or billing settings.

## Git and publication boundaries

Current branch: feature/forensic-dashboard. Source destination configured as
https://github.com/angefdz/AgentForensics.git. Local main and cached origin/main
point to 9c1b017e1eb81e8b6aa5d5b83b40e50003ee3fef; the feature branches contain
E07 commit 163cd1714460491f7c318f626705d8b213ad38fe. v0.1.0 was not modified.

Commit identities use GitHub noreply addresses; one older committer is GitHub's
service noreply identity, not a private author email. No personal-email rewrite
was needed. No currently tracked file matches the sensitive ignore rules.
The remote server was not fetched/queried in this audit: cached origin/main is
not a claim about the current GitHub head. Recheck it before any future push.

The exact proposed next-commit list and full public tree list are retained in
artifacts/publication-audit-20261218-001/proposed-commit-files.txt and
proposed-public-files.txt, with SHA-256 pins in publication-manifest.json. These
are review manifests, not staged changes. They include working-tree changes,
not only HEAD. They exclude .env, private infrastructure/configuration, tokens,
original evidence, .impeccable state, virtual environments, node_modules and
compiled dependencies/builds. Reviewed sanitized results under results/ remain.

## Economic and execution review

The Gemini key is read only by the Mac Python backend; browser capabilities
contain configuration booleans, never the key. Existing SSH transport filters the
provider environment. Static Public Demo uses packaged recorded data and has no
execution backend. Public build and recorded-mode regression tests passed.
Only web/dist/ is a candidate for static hosting; never deploy dist-lab or the
repository root. No workflow or deployment was created.

Local real generation requires explicit operator enablement and the viewer
header token. Windows additionally requires trusted remote configuration and
execution enablement. Host/Origin checks and loopback binding remain. The console
budget of eight requests is per session, not a financial/account/global quota;
restarts/new sessions and the separate CLI do not establish an account spending
limit. Account billing/free-tier state was not queried or changed.

## Preservation, reproducibility and licenses

All 26 current public case hashes and 78 registered original source hashes
matched. Existing E05/E06/Gemini/E07 derivatives remain unchanged; V1 failures,
inconclusive attempts and partial coverage remain documented. No original
capture was sanitized in place or deleted. New public examples contain only
placeholders and an empty catalog.

An isolated copy selected from the actual working tree built the Public Demo
and passed 41 frontend tests using offline npm installation. Python regressions
passed 151 tests, with 5 native/SSH integrations skipped. An initial pip source installation without build isolation failed because
setuptools was absent. The subsequent isolated build downloaded the declared
build requirement and produced a wheel; that wheel installed into a clean target,
and package import, local session creation and persistence passed. Runtime
dependencies were reused from the existing test interpreter; a fully fresh
platform/dependency matrix is not claimed. Both failure and success logs remain
private. No global installation occurred.

Existing dependency notices were extended with installed optional-viewer license
metadata. React/react-dom notices accompany the static bundle. No third-party
binaries are proposed for Git. The supplied robot remains user-provided; this
technical audit cannot independently establish ownership or generation-service
licensing rights. Review those rights before a public release if uncertain.

## Changes made in this audit

- .gitignore: private design state, local databases/session/capture files,
  explicit placeholder-only .env.example exception.
- .env: permissions only, 0644 → 0600; still ignored, content not emitted.
- .env.example and examples/viewer-catalog.example.json: public placeholders.
- docs/publication-local-setup.md: clean-clone demo/local simulation instructions,
  explicit credential gates and residual economic limits.
- README.md and THIRD_PARTY_NOTICES.md: setup link and optional-viewer notices.
- This report and private review manifests/logs.

## Remaining gates

1. Owner review of the exact 85-file next-commit list and 192-file public tree.
   A fully fresh runtime-dependency/OS matrix remains outside this finite check.
2. Owner review/authorization before commit or push; query remote refs then.
3. No live vulnerability assessment, account-security verification, OCR of every
   private screenshot, universal binary/ETL privacy decoder or formal penetration
   test is claimed. Private originals are protected by exclusion, not by assuming
   they are sanitized. Pattern scanning cannot prove absence of all secret formats.

Pushing the feature branch would also include the existing E07 commit relative
to cached origin/main, not only the proposed next commit. Nothing was staged or
committed. Review source history and remote refs again at publication time.

# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Owner-proposed dashboard stack: React, TypeScript and Vite frontend; Python and
FastAPI local backend. The implemented interface has a historical investigation workbench and an active session console. The console reuses the existing engine under src/agentforensics through an explicit execution boundary.

## Users

Cybersecurity analysts investigating AI-agent tool behavior, and evaluators
reviewing a reproducible security-research demonstration.

## Product Purpose

Relate user intent, actual model proposals, validation/authorization decisions,
verified tool execution and native observations, retaining the original evidence
and distinguishing supported facts from uncertainty.

## Positioning

AgentForensics compares application evidence with partial Windows Frida/ETW
observations. Its output is forensic research evidence, not isolation, universal
malware detection or a guarantee of safe execution. Multiple sensor observations
are not automatically multiple actions.

## Operating Context

Development and analysis on macOS; existing remote native experiments on Windows.
Public Demo is static and read-only. Local Lab defaults to a portable local simulation. Decision model (Gemini or Scripted Model) and execution environment (local simulation or Windows) are independent choices, giving four combinations under separately enabled operator profiles. Gemini availability is not checked merely because a key is configured; the first actual instruction provides provider evidence. Windows execution and native capture require trusted operator activation. This design iteration does not call Gemini or launch Windows captures. The optional local API binds only to loopback. Original artifacts
remain private and unchanged. Public demonstrations use explicit reviewed,
anonymized derivatives. A public-data view must not access private artifacts.

## Capabilities and Constraints

The existing engine has the agent, bounded tools, remote executor, Frida capture,
ETW offline decoding and finite correlation policies. E05, E06, real Gemini
remote sessions, and E07 include actual native captures, known failures and
inconclusive attempts. E07 has separate scripted and real-model results.

The retained historical workbench includes case selection, conversation and tool details,
source-aware timeline, process tree, file activity, findings, evidence inspection,
sensor coverage and case comparison. The primary console adds conversation, execution activity and contextual findings with honest delivery timing. Do not
modify the engine, broaden tool permissions or manufacture missing records.

## Brand Commitments

The owner requests a feminine, sophisticated, minimal editorial forensic interface: warm ivory, powder rose, dusty rose, burgundy interaction and dark plum text, with compact professional information density. Green, amber and red retain labeled forensic state meanings. The original owner-provided pixel robot with hearts is conserved. System sans and system mono fallbacks avoid downloaded fonts or new dependencies. English UI is
confirmed. Evidence text remains in its original language and is treated as
untrusted content. Technical documentation is English; explanations to the owner
remain Spanish.

## Evidence on Hand

- results/v0.1.0/: reviewed public derived extracts and provenance for E05/E06
  and the first real Gemini remote demonstration; incomplete by design.
- Private artifacts/: original captures, normalized views and corrected analyses.
- docs/dashboard-evidence-contract.md: existing formats and evidence roles.
- docs/e07-results-20261217.md: original failures, scripted/native control and
  real Gemini pair; the latter requested one read in both conditions.

Public extracts currently omit some conversation and process context. Missing
data must be explicit or added later only through a reviewed real-data export.

## Product Principles

- Keep proposal, authorization and execution distinct.
- Link each interpretation to supporting evidence and policy version.
- Preserve source/clock boundaries, ambiguous associations and missing data.
- Separate integrity, coverage, functional outcome and findings.
- Protect private originals; public demonstration is a separate data boundary.

## Accessibility & Inclusion

Status must use text/icons in addition to color. Logs remain readable and
keyboard navigation must work. Reduced-motion preferences are respected.
The first demonstration targets laptop/desktop analysis; narrow layouts must
remain usable without inventing a separate mobile product.

## Approved delivery boundary

The owner approved the technical/visual proposal, dependencies and implementation phases on 17 December 2026. Public Demo is fully static; Local Lab uses the optional loopback API. Versions are pinned in the implementation. No database, UI kit, charting library or cloud service is required. Publication remains a separate authorized action.

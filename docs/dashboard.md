# Forensic dashboard

> The historical investigation workbench described here is retained. The local service now also offers an explicitly gated active console; see [Live Monitoring](live-monitoring.md). Public Demo remains static. Earlier read-only boundaries below refer to the historical projection routes, not the optional session manager.

This read-only MVP presents existing E05, E06, real Gemini/Windows and E07 evidence. It never calls an LLM, starts a capture, connects through SSH or reruns a detector. The engine, hooks, V1 and V2 are unchanged. Public Demo and Local Lab share the same React components and `AF_DASHBOARD_VIEW_1` presentation contract.

## Public Demo — static, no Python API

From the repository root, with Node 24 or newer compatible with the lockfile:

```sh
npm --prefix web ci
npm --prefix web run build
npm --prefix web run preview -- --port 4173
```

Open `http://127.0.0.1:4173/`. For development use `npm --prefix web run dev` (copies the reviewed public dataset first). No API key, Windows VM, network service or internet access is required at runtime beyond serving the local static files. `file://` is not supported because the browser fetches packaged JSON.

`web/dist/` is the complete static publication directory. Relative asset paths and fragment run selection permit deployment below a GitHub Pages repository path. Deployment is not configured or performed in this phase. Never publish the repository root, `artifacts/`, a private catalog or the Local Lab token.

The committed `results/dashboard-demo-v1/catalog.json` pins every case file by SHA-256. The copy script verifies those bytes before packaging; the browser verifies each loaded case again. These checks detect inconsistency against the catalog, not malicious replacement of both catalog and files. Source hashes identify full original files; selected/redacted previews are different bytes. The browser does not possess or independently verify private ETLs.

## Local Lab — controlled reads of private stored evidence

Install optional dependencies in a virtual environment and build the Lab UI:

```sh
python -m pip install '.[viewer,viewer-test]'
npm --prefix web ci
npm --prefix web run build:lab
python -m agentforensics.viewer \
  --root . \
  --catalog artifacts/dashboard-validation-20261217-001/catalog-private.json \
  --ui web/dist-lab \
  --token-file artifacts/viewer-session-001.token
```

Open `http://127.0.0.1:8765/`. Read the new private token file locally and paste it into the password field. The token stays in browser memory, never the URL or local storage. Choose a new token-file name for each launch; existing files are not overwritten. Stop the service with Ctrl-C. Tokens are local access controls, not Gemini credentials.

The private catalog created during this implementation exists only in this laboratory. A clean public clone deliberately lacks private originals. An operator with the reviewed original directory layout can register the same collection in a **new output directory**:

```sh
PYTHONPATH=src python tools/viewer/export_demo.py \
  --root . \
  --out artifacts/dashboard-review-next/public-derivatives \
  --private-catalog artifacts/dashboard-review-next/catalog-private.json
```

This explicit finite export requires the original reviewed sessions; it does not scan arbitrary artifact directories. Review generated derivatives for privacy before replacing or publishing a demo collection. Source evidence is read only. The API checks registered source hashes on every case read; changed or unavailable sources fail closed with HTTP 409. It streams only explicitly referenced ETW records from bounded files, withholding unrelated system-wide events. Local Lab intentionally uses the same privacy projection: it is not an unrestricted raw-file browser.

The service binds exclusively to `127.0.0.1`, requires a strong header token for API routes, rejects foreign Host/Origin values and non-read methods, and exposes no arbitrary path endpoint. It serves only a dedicated `dist-lab` UI build. Catalog paths are operator configuration, never model or browser arguments. Registered reads reject traversal, symlinks, credentials paths, duplicate JSON keys, nonfinite values, oversized sources and hash mismatches. JSON text is displayed as text, never HTML or executable instructions. This is a local development viewer, not a multiuser hosted service.

## Investigation workflow

1. Select an experiment/run and captured sensor configuration. The selector describes the capture; it does not activate a sensor.
2. In **Investigation**, inspect the application, Frida and ETW lanes. Each scrolls independently and preserves source order; QPC, Windows timestamps and Mac UTC are not a synchronized global axis. Click a native record to locate its file observation, or an app event to inspect its evidence.
3. Read the original-language conversation and expand tool proposals. Authorization, execution and provider/application call IDs are separate facts. Earlier Gemini runs lack an explicit authorization event; the viewer says `not_recorded` rather than inferring approval.
4. In **Files**, filter source, operation, PID and native result, or search resources, observation IDs, attribution and TID. Quantities remain decimal strings; missing quantities are not zero. FileIO completion ExtraInfo is shown as transferred bytes only for recorded reads/writes. Open results never become inferred reads.
5. In **Processes**, follow recorded PPIDs and supported descendant lifetimes, then inspect a process's file observations. Unknown parent lifetimes are not fabricated. Indentation reflects only recorded ancestry.
6. In **Findings**, distinguish current discrepancies, authorization denials and historical V1 policy results. Follow each to source observations and selected evidence references with original hashes. Candidate links remain candidates.
7. In **Comparison**, select a counterpart. Differences describe finite captures; sensor counts are not physical-action counts or security scores. Compare controls and experimental variants with the same producer and group before interpreting differences.

Resource review groups combine displayed observations of a resource; they do not prove cross-source action identity. The real Gemini decoy demonstration retains one resource discrepancy with two source observations linked only as candidates. E06 resource groups likewise avoid counting a Frida open and ETW Create as two physical actions. Stored tool monitoring fields such as `finding_count` retain their original source-observation counting unit.

## Code and responsibilities

| File | Responsibility |
| --- | --- |
| `src/agentforensics/viewer/models.py` | Strict versioned Pydantic presentation records: case, process, operation, tool call, finding, source reference and coverage. `safe_execution` can only be null. |
| `viewer/repository.py` | `Reader` performs bounded catalog-only reads and SHA checks. `selected_rows` verifies a full decoded stream while retaining only referenced lines. `decode` rejects ambiguous JSON. |
| `viewer/privacy.py` | `safe` recursively excludes credentials/signatures and redacts private strings; `resource` maps authorized lab paths to stable aliases and withholds unknown private paths. Aliasing is display-only, never authorization. |
| `viewer/adapters.py` | `Builder` assembles references and observations. `remote_case`, `e05_case`, `e06_case`, `failed_case` project reviewed formats without importing or executing a detector. Unknown, incomplete and historical states survive. |
| `viewer/api.py` | `create_app` constructs read-only authenticated catalog/case routes with loopback Host/Origin and integrity guards. No upload, capture or file-execution endpoints. |
| `viewer/__main__.py` | CLI creates a new 0600 token file and starts Uvicorn on IPv4 loopback. |
| `tools/viewer/export_demo.py` | Explicit reviewed case selection, public redacted export, derivative hashes and private source registration. Refuses an existing output directory. |
| `web/src/data.ts` | Shared TypeScript DTOs, runtime guards, source filters, `PublicProvider` (static + SHA) and `LabProvider` (header-authenticated API). No automatic fallback. |
| `web/src/App.tsx` | Shared investigation views, linked selection, source timeline, filters, native details, process hierarchy, findings, comparison and inspector. `Refs` follows evidence IDs; `Inspector` shows transformed excerpts and original references. |
| `web/src/style.css` | Approved restrained graphite palette, status semantics, responsive layout and keyboard focus. No remote fonts/images. |
| `web/scripts/copy-demo.mjs` | Copies only hash-verified public catalog files into the static build's public data directory. |
| `docs/schemas/dashboard-view-v1.schema.json` | Generated JSON Schema for the common presentation DTO. Original forensic schemas remain upstream. |
| `results/dashboard-demo-v1/` | 26 reviewed, anonymized derivatives. Public source files in `results/v0.1.0/` remain unchanged. |
| `tests/test_viewer.py`, `web/src/data.test.tsx` | Portable semantic, privacy, integrity, API-access, provider and UI interaction tests over real stored extracts and clearly synthetic adversarial inputs. |

## Dependencies and validation

React/ReactDOM provide interactive linked views; Vite and TypeScript build the static application; Vitest, jsdom and Testing Library exercise adapters and interactions. Node type declarations cover build/test code. There is no chart library, router, database or external UI framework. FastAPI/Pydantic validate the optional local projection API; Uvicorn serves it; HTTPX is test-only. Direct versions are fixed in the Python extras and npm lockfile. Production React notices ship with both builds in `THIRD_PARTY_NOTICES.txt`; no native binaries or downloaded ETW libraries are bundled by the dashboard.

```sh
PYTHONPATH=src python -m unittest discover -s tests -p test_viewer.py -v
npm --prefix web test
npm --prefix web run build
npm --prefix web run build:lab
```

See `dashboard-validation-20261217.md` for measured test/browser results and remaining limits. Unit tests use stored evidence or synthetic inputs, not new Windows observations. Native integration tests remain opt-in and were not repeated. The viewer does not make the finite E05/E06/E07 results universal.

## Current navigation

[The navigation update](navigation.md) separates local live monitoring, saved
user sessions and the historical Experiments catalog. Public Demo highlights
only the two recorded Gemini demonstrations; all 26 records remain accessible
under Experiments. There is no research selector in Local Lab Live Monitoring.

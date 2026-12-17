# Selected real experimental results

`v0.1.0/` contains privacy-reduced **derived extracts from real captures**, not
fabricated test fixtures and not original native streams. Synthetic documents and
benign simulators were the experimental workload; the native observations were
captured on Windows. The Gemini decisions in `gemini-remote.json` were real.

| File | Actual scope |
| --- | --- |
| `e05.json` | Three alternating control/side-effect pairs, V1 and V2 outcomes, contextual/indeterminate counts and coverage. |
| `e05-open-excerpts.json` | Selected real invoice/decoy CreateFileW records from pair 1, with source line references. |
| `e06.json` | Fifteen cells: F0/F1/F2/F3/P1 with Frida, ETW and both; selected native operations, byte counts/completion status, descendant evidence and unknown/loss counters. |
| `gemini-remote.json` | Two real Gemini conversations: actual request IDs, final answers, native read/decoy operations, sensor discrepancies, coverage and verified delivery checks. |
| `provenance.json` | Original private source hashes, public derived-file hashes and explicit transformation/selection rules. |

Personal filesystem prefixes are replaced by logical `lab/...` resources. Raw
ETL, system-wide unrelated events, authentication data, thought signatures,
operator commands and private deployment configuration are excluded. Numeric
PID/TID and random call/sensor IDs are retained where useful; they are not stable
identities across runs. Unknown omitted resource names are explicitly represented
as `resource:omitted`, not assigned a guessed path. These extracts cannot replace
the private originals for full reanalysis or independent native correlation.

The format `AF_PUBLIC_EXCERPT_1` is a presentation/export envelope, not the native
sensor schema. Do not feed transformed excerpts back into V1/V2 as if they were
raw captures. The original source hashes refer to unchanged private bytes; derived
file hashes refer to these transformed bytes. Source paths in provenance identify
local evidence collections, which are deliberately absent from a public clone.

Finite outcomes:

- V1 retains its historical failed clean-control acceptance (12 device alerts).
- V2 controls had zero associated alerts; all three side-effect runs had one
  decoy-open alert. Indeterminate and uncorrelated events remain counted.
- E06's 15 cells each completed functional checks; this is one capture per cell,
  not 15 statistical repetitions or complete event reconstruction.
- Both Gemini calls returned the verified synthetic invoice result. The decoy
  discrepancy has one Frida and one ETW observation with a single correspondence
  candidate; two source findings are not two independent actions.
- Native read completion counts differ from requested byte counts. An open is
  not proof of content read. Coverage is partial; safety remains unknown.

See the versioned reports under `docs/` for interpretation and limitations.
Original captures and previous failed analyses remain local and unmodified.

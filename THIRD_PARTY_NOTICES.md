# Dependencies and redistribution scope

AgentForensics does not vendor third-party binaries, source distributions, NuGet
archives, wheels, .NET assemblies or virtual environments in this public tree.
The Python controllers, JavaScript sensors and `tools/traceevent/Reader.cs` are
project source; the reader references upstream APIs rather than embedding their
implementation. Upstream components retain their own licenses independently of
any license selected for AgentForensics.

| Component | Role / reviewed version | Upstream license and source |
| --- | --- | --- |
| Frida Python package | Only Python runtime dependency; native validation pins 17.31.1 | wxWindows Library Licence 3.1, confirmed in the installed 17.31.1 wheel metadata and COPYING; [version metadata](https://pypi.org/pypi/frida/17.31.1/json), [upstream COPYING](https://github.com/frida/frida-python/blob/main/COPYING) |
| Microsoft.Diagnostics.Tracing.TraceEvent | Project-local offline ETL decoder, package 3.2.8 | MIT, confirmed in the SHA-256-verified NuGet package nuspec; [versioned package](https://www.nuget.org/packages/Microsoft.Diagnostics.Tracing.TraceEvent/3.2.8), [upstream license](https://github.com/microsoft/perfview/blob/main/LICENSE.TXT) |
| Microsoft.Diagnostics.FastSerialization | DLL supplied by that same TraceEvent 3.2.8 package | Covered by that package's MIT declaration; no separately downloaded DLL or additional package is committed |
| System.Runtime.CompilerServices.Unsafe | Reader dependency, package 6.1.2 / assembly 6.0.3.0 | MIT, confirmed in the SHA-256-verified package nuspec; [versioned package and license](https://www.nuget.org/packages/System.Runtime.CompilerServices.Unsafe/6.1.2) |
| setuptools | Python build dependency, >=77 (not needed by the running tool) | MIT; [upstream license](https://github.com/pypa/setuptools/blob/main/LICENSE) |
| Python / standard library | Interpreter and unittest; no separate test framework dependency | Python licensing applies to interpreter distributions; [official license](https://docs.python.org/3/license.html) |
| Windows WPR, tracerpt, .NET Framework compiler/runtime and OpenSSH | Existing OS/environment tools, not redistributed here | Subject to their upstream/platform terms; no Windows/VM image or SDK is included |

Exact package and selected DLL SHA-256 values remain in
`tools/traceevent/dependencies.json`. The offline reader intentionally stages a
bounded subset, not a full TraceEvent SDK or arbitrary dependency resolver.
Download upstream packages locally into ignored `artifacts/` directories and
verify the existing hashes. See `tools/traceevent/README.md` for reproduction.

If a later release distributes binaries or a container/VM image, review the
licenses and notices for the exact redistributed artifacts and their transitive
components first. In particular Frida must not be relabelled as MIT, and its
upstream license includes LGPL-related terms and an exception. Do not remove
upstream license/copyright notices when redistribution requires them. This source
release does not grant rights to third-party components under a project license.

Gemini is accessed through the existing REST adapter without a provider SDK.
Access to the hosted service and free/paid quotas is governed separately by
provider terms. No API credentials, account configuration or billing settings
are part of this source distribution. Ollama is optional and user-managed; no
Ollama binary, model or model weights are distributed.

## Optional local viewer and static dashboard

Local installed metadata reviewed for this audit: FastAPI 0.168.2 (MIT),
Starlette 1.10.0 (BSD-3-Clause), Uvicorn 0.58.0 (BSD-3-Clause), HTTPX 0.29.0
(BSD-3-Clause, test-only extra), and Pydantic 2.14.4 (MIT). Python distributions
are installed by the operator, not vendored in this source publication.

React 19.3.1 and react-dom 19.3.1 are MIT. Their license notices accompany the
static application in web/public/THIRD_PARTY_NOTICES.txt. Frontend development
packages and exact resolutions are recorded in web/package-lock.json; node_modules
and downloaded binaries are excluded. This audit is not a live vulnerability
or upstream license-change feed.

The robot/logo was supplied by the project owner. Its source file is not a
third-party dependency; user-supplied provenance alone does not independently
establish copyright ownership or upstream generation-service rights.

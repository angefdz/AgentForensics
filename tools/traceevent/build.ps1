# Local-only build using the existing .NET Framework compiler; no downloads.
param([string]$Root = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path $Root).Path
if (Test-Path "$Root\Reader.exe") { throw 'Reader.exe already exists; use a fresh staged directory' }
$manifest = Get-Content "$Root\manifest.json" -Raw | ConvertFrom-Json
foreach ($file in $manifest.files) {
    if ((Get-FileHash (Join-Path $Root $file.path) -Algorithm SHA256).Hash -ne $file.sha256) {
        throw ('Staged file hash mismatch: ' + $file.path)
    }
}
$framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$compiler = Join-Path $framework 'csc.exe'
$standard = Join-Path $framework 'netstandard.dll'
if (!(Test-Path $compiler) -or !(Test-Path $standard)) { throw 'Existing .NET Framework compiler/facade required; no installation attempted' }
$unsafe = [Reflection.AssemblyName]::GetAssemblyName("$Root\System.Runtime.CompilerServices.Unsafe.dll")
if ($unsafe.Version.ToString() -ne '6.0.3.0') { throw 'Unexpected pinned Unsafe assembly identity' }
# Package version 6.1.2 has assembly version 6.0.3.0. TraceEvent references 6.0.0.0.
$config = '<?xml version="1.0" encoding="utf-8"?><configuration><runtime><assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1"><dependentAssembly><assemblyIdentity name="System.Runtime.CompilerServices.Unsafe" publicKeyToken="b03f5f7f11d50a3a" culture="neutral"/><bindingRedirect oldVersion="0.0.0.0-6.0.3.0" newVersion="6.0.3.0"/></dependentAssembly></assemblyBinding></runtime></configuration>'
[IO.File]::WriteAllText("$Root\Reader.exe.config", $config)
& $compiler /nologo /platform:x64 "/r:$standard" /r:System.Web.Extensions.dll "/r:$Root\Microsoft.Diagnostics.Tracing.TraceEvent.dll" "/r:$Root\Microsoft.Diagnostics.FastSerialization.dll" "/out:$Root\Reader.exe" "$Root\Reader.cs" *> "$Root\compile.log"
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed; inspect compile.log' }

# Public clone: offline demo and local simulation

The public repository contains sanitized derived evidence, not original private
ETL captures, SSH configuration or access tokens. Never publish `artifacts/`,
`.env`, a Local Lab build or an entire working directory as a static site.

## Recorded Public Demo (no credentials or Windows)

```sh
npm --prefix web ci
npm --prefix web run build
npm --prefix web run preview -- --port 4173
```

Only `web/dist/` is the static publication directory. It contains reviewed,
hash-checked recorded extracts. It cannot authorize Gemini or Windows execution.
No deployment or GitHub Actions workflow is configured by these instructions.

## Local simulation from a public clone

```sh
python3 -m venv .venv
.venv/bin/python -m pip install '.[viewer,viewer-test]'
npm --prefix web run build:lab
PYTHONPATH=src .venv/bin/python -m agentforensics.viewer \
  --root . --catalog examples/viewer-catalog.example.json \
  --ui web/dist-lab --sessions-dir artifacts/local-sessions \
  --token-file artifacts/viewer-first-launch.token
```

Open http://127.0.0.1:8765/, authenticate using the token in that private local
file, then select Scripted Model / Local simulation. Choose a new token filename
on each launch. This needs neither the author's infrastructure nor Gemini.
The empty example catalog deliberately provides no private historical sources;
recorded public cases remain available through the static Public Demo.

## Optional real provider: economic boundary

Gemini requires separate explicit operator enablement (`--enable-gemini`) and
a local environment key or explicit `--env-file .env`. Do not use the example
placeholder as a real key. Provider availability and account billing cannot be
verified from source inspection. This audit makes no provider request.

The console caps each session at eight generation requests, with no automatic
retry or fallback, and allows one authorized invoice read per turn. This is not
a monetary limit: an operator can create further sessions or restart the server.
A browser token is a local access control, not an account spending limit. An
already compromised Mac process or a stolen key is outside this boundary.
Provider/account quotas and billing controls must be configured by the account
owner. No code change here enables billing or claims the free tier is enforced.
The separate terminal CLI has its own limits; do not treat the dashboard's
session budget as a project-wide spending cap.

Windows additionally requires explicit `--enable-execution` and a trusted local
remote config. No public sample includes a working host, identity, network
address, key or password. Do not copy provider secrets to Windows.

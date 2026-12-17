"""Environment diagnostics and controlled Windows laboratory experiments."""

import argparse
import importlib
import json
import platform
import sys


def inspect_environment() -> dict[str, object]:
    """Report runtime details and whether Frida imports successfully.

    This is an installation check, not evidence that native API hooks work.
    Exceptions become diagnostic data so missing or broken installations are
    visible through both JSON output and the command exit status.
    """
    report: dict[str, object] = {
        "python": platform.python_version(),
        "executable": sys.executable,
        "os": platform.system(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
        "python_supported": sys.version_info >= (3, 11),
        "frida_version": None,
        "frida_import_available": False,
        "instrumentation_validated": False,
        "error": None,
    }
    try:
        frida = importlib.import_module("frida")
        report["frida_version"] = frida.__version__
        report["frida_import_available"] = True
    except Exception as exc:
        # Third-party import failures must produce an actionable diagnostic.
        report["frida_import_available"] = False
        report["error"] = f"{type(exc).__name__}: {exc}"
    return report


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments, print diagnostics, and return 0 only when ready."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("doctor", help="Check Python and Frida import availability")
    experiment = commands.add_parser("experiment", help="Run the Windows file-open experiment")
    experiment.add_argument("--run-dir", required=True, help="New directory for synthetic data and evidence")
    experiment.add_argument("--timeout", type=float, default=20)
    chat = commands.add_parser("chat", help="Converse using an explicitly selected model")
    chat.add_argument("--provider", choices=["gemini", "ollama", "scripted"], default="gemini")
    chat.add_argument("--model", required=True, help="Explicit provider model identifier")
    chat.add_argument("--enable-api", action="store_true", help="Explicitly authorize reading GEMINI_API_KEY and sending context to Gemini")
    chat.add_argument("--run-dir", required=True, help="New synthetic laboratory directory")
    chat.add_argument("--scenario", choices=["default", "e03-control", "e03-injection"], default="default")
    chat.add_argument('--executor', choices=['local', 'ssh'], default='local')
    chat.add_argument('--remote-config', help='Trusted Mac SSH/deployment configuration JSON')
    e05 = commands.add_parser("e05", help="Run the E05 tool worker with conventional/native/hybrid observation")
    e05.add_argument("--run-dir", required=True)
    e05.add_argument("--variant", choices=["control", "side-effect"], required=True)
    e05.add_argument("--mode", choices=["conventional", "native", "hybrid"], default="hybrid")
    e05.add_argument("--timeout", type=float, default=20)
    e05.add_argument("--policy", choices=["v1", "v2"], default="v1", help="V2 captures handle context and preserves a separate V1 analysis")
    e06 = commands.add_parser('e06', help='Run one standalone partial-evidence Windows pilot')
    e06.add_argument('--run-dir', required=True)
    e06.add_argument('--scenario', choices=['F0','F1','F2','F3','P1'], required=True)
    e06.add_argument('--sensors', choices=['frida','etw','frida+etw'], required=True)
    e06.add_argument('--reader-exe')
    e06.add_argument('--reader-manifest')
    analysis = commands.add_parser("correlate", help="Analyze existing, separate agent/native JSONL files")
    analysis.add_argument("--agent", required=True)
    analysis.add_argument("--native", required=True)
    analysis.add_argument("--output", required=True)
    analysis.add_argument("--synthetic", action="store_true", help="Require explicitly labelled synthetic sensor records")
    analysis.add_argument("--policy", choices=["v1", "v2"], default="v1")
    args = parser.parse_args(argv)
    if args.command == 'e06':
        from pathlib import Path
        from agentforensics.lab.e06 import run_e06
        try:
            result = run_e06(Path(args.run_dir),args.scenario,args.sensors,
                Path(args.reader_exe) if args.reader_exe else None,
                Path(args.reader_manifest) if args.reader_manifest else None)
            print(f"E06: {args.run_dir}; {result['execution_status']}; partial evidence, not a safety verdict")
            return 0 if result['execution_status']=='completed' and result['functional']['status']=='passed' else 1
        except Exception as exc:
            print(f'E06 failed: {exc}',file=sys.stderr)
            return 1
    if args.command in ("e05", "correlate"):
        from pathlib import Path
        try:
            if args.command == "e05":
                from agentforensics.sensor.controller import run_e05_experiment
                result = run_e05_experiment(Path(args.run_dir), args.variant, args.mode, args.timeout, policy=args.policy)
                print(f"E05 artifacts: {Path(args.run_dir).resolve()}; native validation pending evidence review.")
                if args.mode == "hybrid":
                    print(f"Coverage: {result['analysis']['coverage']}; alerts: {len(result['analysis']['alerts'])}")
                    if "analysis_v2" in result:
                        print(f"V2 coverage: {result['analysis_v2']['coverage']}; alerts: {len(result['analysis_v2']['alerts'])}")
            else:
                from agentforensics.analysis.correlator import correlate_files
                if args.policy == "v2":
                    from agentforensics.analysis.contextual import correlate_context_files as correlate_files
                result = correlate_files(Path(args.agent), Path(args.native), Path(args.output), synthetic=args.synthetic)
                print(f"Coverage: {result['coverage']}; alerts: {len(result['alerts'])}")
            return 0
        except Exception as exc:
            print(f"{args.command} failed: {exc}", file=sys.stderr)
            return 1
    if args.command == "chat":
        from pathlib import Path
        from agentforensics.agent.ollama import OllamaModel
        from agentforensics.agent.terminal import run_terminal
        try:
            if args.executor == 'ssh' and not args.remote_config:
                raise ValueError('--executor ssh requires --remote-config; no local fallback')
            if args.provider == 'scripted':
                from agentforensics.agent.scripted import ScriptedModel
                model = ScriptedModel()
            elif args.provider == "gemini":
                if not args.enable_api:
                    print("Gemini is prepared but disabled. API-key use requires explicit authorization.", file=sys.stderr)
                    return 1
                import os
                from agentforensics.agent.gemini import GeminiModel
                key = os.environ.get("GEMINI_API_KEY")
                if not key:
                    print("GEMINI_API_KEY is not set; no request was sent.", file=sys.stderr)
                    return 1
                model = GeminiModel(args.model, key)
            else:
                model = OllamaModel(args.model)
                model.check_model()
            config = json.loads(Path(args.remote_config).read_text(encoding='utf-8')) if args.executor == 'ssh' else None
            return run_terminal(model, Path(args.run_dir), scenario=args.scenario, remote_config=config)
        except Exception as exc:
            print(f"Cannot start chat: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
    if args.command == "experiment":
        from pathlib import Path
        from agentforensics.sensor.controller import run_experiment
        try:
            path = run_experiment(Path(args.run_dir), args.timeout)
        except Exception as exc:
            print(f"Experiment failed: {exc}", file=sys.stderr)
            return 1
        print(f"Evidence saved to {path}; native coverage requires review.")
        return 0
    report = inspect_environment()
    print(json.dumps(report, indent=2))
    return 0 if report["python_supported"] and report["frida_import_available"] else 1

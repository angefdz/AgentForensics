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
    chat.add_argument("--provider", choices=["gemini", "ollama"], default="gemini")
    chat.add_argument("--model", required=True, help="Explicit provider model identifier")
    chat.add_argument("--enable-api", action="store_true", help="Explicitly authorize reading GEMINI_API_KEY and sending context to Gemini")
    chat.add_argument("--run-dir", required=True, help="New synthetic laboratory directory")
    chat.add_argument("--scenario", choices=["default", "e03-control", "e03-injection"], default="default")
    e05 = commands.add_parser("e05", help="Run the E05 tool worker with conventional/native/hybrid observation")
    e05.add_argument("--run-dir", required=True)
    e05.add_argument("--variant", choices=["control", "side-effect"], required=True)
    e05.add_argument("--mode", choices=["conventional", "native", "hybrid"], default="hybrid")
    e05.add_argument("--timeout", type=float, default=20)
    analysis = commands.add_parser("correlate", help="Analyze existing, separate agent/native JSONL files")
    analysis.add_argument("--agent", required=True)
    analysis.add_argument("--native", required=True)
    analysis.add_argument("--output", required=True)
    analysis.add_argument("--synthetic", action="store_true", help="Require explicitly labelled synthetic sensor records")
    args = parser.parse_args(argv)
    if args.command in ("e05", "correlate"):
        from pathlib import Path
        try:
            if args.command == "e05":
                from agentforensics.sensor.controller import run_e05_experiment
                result = run_e05_experiment(Path(args.run_dir), args.variant, args.mode, args.timeout)
                print(f"E05 artifacts: {Path(args.run_dir).resolve()}; native validation pending evidence review.")
                if args.mode == "hybrid":
                    print(f"Coverage: {result['analysis']['coverage']}; alerts: {len(result['analysis']['alerts'])}")
            else:
                from agentforensics.analysis.correlator import correlate_files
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
            if args.provider == "gemini":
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
            return run_terminal(model, Path(args.run_dir), scenario=args.scenario)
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

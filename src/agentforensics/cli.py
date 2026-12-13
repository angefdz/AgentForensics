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
    args = parser.parse_args(argv)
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

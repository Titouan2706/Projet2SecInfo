"""Run the CICIDS2017 pipeline and optionally launch its dashboard."""

import argparse
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
PIPELINES = SCRIPTS / "pipelines"
DEFAULT_INPUT = ROOT / "data" / "cicids2017" / "traffic_labels"


def stage_commands(input_path, processed, output, *, pcap=False, offline=False):
    input_path = Path(input_path).resolve()
    processed = Path(processed).resolve()
    output = Path(output).resolve()
    return {
        "download": [sys.executable, str(PIPELINES / "download_cicids2017.py")]
                    + (["--pcap"] if pcap else []),
        "preprocessing": [sys.executable, str(PIPELINES / "preprocessing.py"),
                          "--input", str(input_path), "--output", str(processed)],
        "discovery": [sys.executable, str(PIPELINES / "agent_discovery_classification.py"),
                      "--processed", str(processed), "--output", str(output)],
        "vulnerabilities": [sys.executable, str(PIPELINES / "agent_vulnerability.py"),
                            "--assets", str(output / "assets.json"),
                            "--output", str(output), "--cache", str(ROOT / "cache")]
                           + (["--offline"] if offline else []),
        "risk": [sys.executable, str(PIPELINES / "agent_risk.py"),
                 "--assets", str(output / "assets.csv"),
                 "--vulnerabilities", str(output / "vulns.json"),
                 "--knowledge-base", str(output / "vulnerability_kb.csv"),
                 "--processed", str(processed), "--output", str(output)],
        "remediation": [sys.executable, str(PIPELINES / "agent_remediation.py"),
                        "--assets", str(output / "assets.csv"),
                        "--risks", str(output / "risks.csv"),
                        "--vulnerabilities", str(output / "vulns.json"),
                        "--knowledge-base", str(output / "vulnerability_kb.csv"),
                        "--processed", str(processed), "--output", str(output)],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-download", action="store_true", help="use existing input files")
    parser.add_argument("--pcap", action="store_true", help="also download raw PCAPs (about 52 GB)")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT,
                        help="TrafficLabelling CSV or Parquet directory")
    parser.add_argument("--processed", type=Path, default=ROOT / "processed",
                        help="directory for preprocessed outputs")
    parser.add_argument("--output", type=Path, default=ROOT / "outputs",
                        help="directory for asset classification outputs")
    parser.add_argument("--skip-vulns", action="store_true",
                        help="skip the vulnerability agent (NVD, CISA KEV, EPSS)")
    parser.add_argument("--offline", action="store_true",
                        help="vulnerability agent uses only its local cache")
    parser.add_argument("--dashboard", action="store_true",
                        help="launch the dashboard after the pipeline completes")
    parser.add_argument("--dashboard-only", action="store_true",
                        help="launch the dashboard using existing pipeline outputs")
    args = parser.parse_args()
    if args.skip_download and args.pcap:
        parser.error("--pcap cannot be used with --skip-download")
    if args.dashboard_only and args.pcap:
        parser.error("--pcap cannot be used with --dashboard-only")

    stages = []
    if not args.dashboard_only:
        commands = stage_commands(args.input, args.processed, args.output,
                                  pcap=args.pcap, offline=args.offline)
        if not args.skip_download:
            stages.append(commands["download"])
        stages.extend([commands["preprocessing"], commands["discovery"]])
        if not args.skip_vulns:
            stages.append(commands["vulnerabilities"])
            stages.extend([commands["risk"], commands["remediation"]])
    if args.dashboard or args.dashboard_only:
        stages.append([
            sys.executable, "-m", "streamlit", "run",
            str(SCRIPTS / "orchestrators" / "dashboard.py"), "--",
            "--input", str(args.input.resolve()), "--processed", str(args.processed.resolve()),
            "--output", str(args.output.resolve()),
        ])
    for command in stages:
        name = "dashboard" if command[1] == "-m" else Path(command[1]).name
        print(f"\nRunning {name}...", flush=True)
        subprocess.run(command, check=True, cwd=ROOT)


def run():
    try:
        main()
    except subprocess.CalledProcessError as error:
        name = "dashboard" if error.cmd[1] == "-m" else Path(error.cmd[1]).name
        print(f"Pipeline stopped: {name} exited with code {error.returncode}", file=sys.stderr)
        sys.exit(error.returncode)


if __name__ == "__main__":
    run()

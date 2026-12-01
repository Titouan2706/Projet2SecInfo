"""Run the CICIDS2017 pipeline and optionally launch its dashboard."""

import argparse
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parent
SCRIPTS = ROOT / "scripts"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-download", action="store_true", help="use existing input files")
    parser.add_argument("--pcap", action="store_true", help="also download raw PCAPs (about 52 GB)")
    parser.add_argument("--input", type=Path, default=ROOT / "data" / "cicids2017" / "traffic_labels",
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
        if not args.skip_download:
            stages.append([sys.executable, str(SCRIPTS / "download_cicids2017.py")]
                          + (["--pcap"] if args.pcap else []))
        stages.extend([
            [sys.executable, str(SCRIPTS / "preprocessing.py"),
             "--input", str(args.input.resolve()), "--output", str(args.processed.resolve())],
            [sys.executable, str(SCRIPTS / "agent_discovery_classification.py"),
             "--processed", str(args.processed.resolve()), "--output", str(args.output.resolve())],
        ])
        if not args.skip_vulns:
            stages.append([sys.executable, str(SCRIPTS / "agent_vulnerability.py"),
                           "--assets", str(args.output.resolve() / "assets.json"),
                           "--output", str(args.output.resolve()),
                           "--cache", str(ROOT / "cache")]
                          + (["--offline"] if args.offline else []))
    if args.dashboard or args.dashboard_only:
        stages.append([
            sys.executable, "-m", "streamlit", "run", str(SCRIPTS / "dashboard.py"), "--",
            "--processed", str(args.processed.resolve()), "--output", str(args.output.resolve()),
        ])
    for command in stages:
        name = "dashboard" if command[1] == "-m" else Path(command[1]).name
        print(f"\nRunning {name}...", flush=True)
        subprocess.run(command, check=True, cwd=ROOT)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        name = "dashboard" if error.cmd[1] == "-m" else Path(error.cmd[1]).name
        print(f"Pipeline stopped: {name} exited with code {error.returncode}",
              file=sys.stderr)
        sys.exit(error.returncode)

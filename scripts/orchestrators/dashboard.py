"""Streamlit dashboard for the pipeline's generated outputs."""

import argparse
from pathlib import Path
import sys

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.dashboard import attacks, dependencies, overview, pipeline, report, vulnerabilities
from scripts.dashboard.data import load_csv
from scripts.orchestrators.pipeline import DEFAULT_INPUT


def load_assets(output):
    try:
        return load_csv(output / "assets.csv")
    except (OSError, ValueError) as error:
        st.warning(f"Impossible de charger l'inventaire des actifs : {error}. "
                   "Exécutez les étapes du pipeline depuis le tableau de bord.")
        return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--processed", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    st.set_page_config(page_title="Projet 2 - Actifs et risques", layout="wide")
    st.title("Découverte des actifs et gestion des vulnérabilités (CICIDS2017)")
    tabs = st.tabs(["Tableau de bord", "Cartographie", "Vulnérabilités",
                    "Attaques", "Risques et remédiations"],
                   key="dashboard_tab", on_change="rerun")
    if tabs[0].open:
        with tabs[0]:
            pipeline.render("overview", args.input.resolve(), args.processed.resolve(), args.output.resolve())
            assets = load_assets(args.output)
            if assets is not None:
                overview.render(assets)
    if tabs[1].open:
        with tabs[1]:
            assets = load_assets(args.output)
            if assets is not None:
                dependencies.render(assets, args.processed)
    if tabs[2].open:
        with tabs[2]:
            pipeline.render("vulnerabilities", args.input.resolve(), args.processed.resolve(), args.output.resolve())
            vulnerabilities.render(args.output)
    if tabs[3].open:
        with tabs[3]:
            attacks.render(args.processed)
    if tabs[4].open:
        with tabs[4]:
            pipeline.render("risk", args.input.resolve(), args.processed.resolve(), args.output.resolve())
            report.render(args.output.resolve(), args.processed.resolve())


if __name__ == "__main__":
    main()

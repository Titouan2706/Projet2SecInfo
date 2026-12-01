"""Streamlit dashboard for the pipeline's generated outputs."""

import argparse
from pathlib import Path
import sys

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.dashboard import attacks, dependencies, overview, pipeline, report, vulnerabilities
from scripts.dashboard.data import load_csv
from scripts.orchestrators.pipeline import DEFAULT_INPUT


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--processed", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    st.set_page_config(page_title="Projet 2 - Actifs et risques", layout="wide")
    st.title("Découverte des actifs et gestion des vulnérabilités (CICIDS2017)")
    st.sidebar.caption(f"Résultats : {args.output}")
    st.sidebar.caption(f"Prétraitement : {args.processed}")
    st.sidebar.caption(f"Données d'entrée : {args.input}")
    pipeline.render(args.input.resolve(), args.processed.resolve(), args.output.resolve())

    try:
        assets = load_csv(args.output / "assets.csv")
    except (OSError, ValueError) as error:
        assets = None
        st.warning(f"Impossible de charger l'inventaire des actifs : {error}. "
                   "Exécutez les étapes du pipeline depuis la barre latérale.")

    tabs = st.tabs(["Tableau de bord", "Cartographie", "Vulnérabilités", "Attaques", "Rapport"])
    with tabs[0]:
        if assets is not None:
            overview.render(assets)
    with tabs[1]:
        if assets is not None:
            dependencies.render(assets, args.processed)
    with tabs[2]:
        vulnerabilities.render(args.output)
    with tabs[3]:
        attacks.render(args.processed)
    with tabs[4]:
        report.render()


if __name__ == "__main__":
    main()

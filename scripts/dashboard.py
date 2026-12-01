"""Streamlit dashboard for the pipeline's generated outputs."""

import argparse
from pathlib import Path

import streamlit as st

import dashboard_attacks
import dashboard_dependencies
import dashboard_overview
import dashboard_report
import dashboard_vulnerabilities
from dashboard_data import load_csv


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--processed", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    st.set_page_config(page_title="Projet 2 - Actifs et risques", layout="wide")
    st.title("Découverte des actifs et gestion des vulnérabilités (CICIDS2017)")
    st.sidebar.caption(f"Résultats : {args.output}")
    st.sidebar.caption(f"Prétraitement : {args.processed}")

    try:
        assets = load_csv(args.output / "assets.csv")
    except (OSError, ValueError) as error:
        st.error(f"Impossible de charger l'inventaire des actifs : {error}. "
                 "Exécutez d'abord le pipeline.")
        st.stop()

    tabs = st.tabs(["Tableau de bord", "Cartographie", "Vulnérabilités", "Attaques", "Rapport"])
    with tabs[0]:
        dashboard_overview.render(assets)
    with tabs[1]:
        dashboard_dependencies.render(assets, args.processed)
    with tabs[2]:
        dashboard_vulnerabilities.render(args.output)
    with tabs[3]:
        dashboard_attacks.render(args.processed)
    with tabs[4]:
        dashboard_report.render()


if __name__ == "__main__":
    main()

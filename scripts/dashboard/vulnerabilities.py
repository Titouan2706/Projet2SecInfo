"""Vulnerability findings from the pipeline's vulnerability agent."""

from pathlib import Path

import pandas as pd
import streamlit as st

from scripts.dashboard.data import load_csv


def render(output: Path):
    try:
        vulnerabilities = load_csv(output / "asset_vulns.csv")
    except (OSError, ValueError) as error:
        st.error(f"Impossible de charger les vulnérabilités : {error}. "
                 "Exécutez l'agent de vulnérabilités.")
        return

    if vulnerabilities.empty:
        st.info("Aucune vulnérabilité associée aux actifs.")
        return

    kev = vulnerabilities["kev"].astype(str).str.lower().isin({"true", "1", "yes"})
    cvss = pd.to_numeric(vulnerabilities["cvss_score"], errors="coerce")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("CVE associées", vulnerabilities["cve_id"].nunique())
    c2.metric("Actifs concernés", vulnerabilities["asset_id"].nunique())
    c3.metric("CVE dans CISA KEV", int(kev.sum()))
    c4.metric("CVSS maximal", f"{cvss.max():.1f}" if cvss.notna().any() else "—")
    st.dataframe(vulnerabilities, width="stretch", hide_index=True)

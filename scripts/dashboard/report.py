"""Risk and remediation dashboard."""

from pathlib import Path

import streamlit as st

from scripts.dashboard.data import load_csv


def render(output: Path, processed: Path):
    try:
        risks = load_csv(output / "risks.csv")
    except (OSError, ValueError) as error:
        st.warning(f"Impossible de charger les risques : {error}. "
                   "Exécutez « Évaluer les risques » depuis la barre latérale.")
        return

    if risks.empty:
        st.info("Aucun actif à évaluer.")
        return

    c1, c2, c3 = st.columns(3)
    c1.metric("Actifs évalués", len(risks))
    c2.metric("Risques critiques", int((risks["niveau"] == "Critique").sum()))
    maximum = risks["risque"].max()
    c3.metric("Risque maximal", f"{maximum:.1f} / 100" if risks["risque"].notna().any() else "—")

    if "donnees_manquantes" not in risks:
        st.warning("Cette évaluation ne signale pas les données manquantes. Relancez-la.")
    else:
        incomplete = risks["donnees_manquantes"].fillna("").ne("").sum()
        if incomplete:
            st.warning(f"Données manquantes pour {incomplete} actif(s) : "
                       "consultez la colonne « donnees_manquantes ».")
    risk_path = output / "risks.csv"
    for name in ("assets.csv", "vulns.json", "vulnerability_kb.csv"):
        source = output / name
        if not source.exists() or source.stat().st_mtime_ns > risk_path.stat().st_mtime_ns:
            st.warning("Les données nécessaires sont absentes ou plus récentes que les risques. "
                       "Relancez les étapes nécessaires.")
            break
    parquet = processed / "flows_clean.parquet"
    flows = parquet if parquet.exists() else processed / "flows_clean.csv"
    if not flows.exists() or flows.stat().st_mtime_ns > risk_path.stat().st_mtime_ns:
        st.warning("Les flux sont absents ou plus récents que les risques. Relancez les étapes nécessaires.")

    st.subheader("Classement des risques")
    if risks["risque"].notna().any():
        st.bar_chart(risks.set_index("ip")["risque"])
    st.dataframe(risks, width="stretch", hide_index=True)

    report = output / "rapport_recommandations.md"
    st.subheader("Rapport de remédiation")
    if report.exists():
        if report.stat().st_mtime_ns < risk_path.stat().st_mtime_ns:
            st.warning("Le rapport est antérieur à l'évaluation des risques. Régénérez-le.")
        st.markdown(report.read_text(encoding="utf-8"))
    else:
        st.info("Aucun rapport de remédiation disponible. "
                "Exécutez « Générer les remédiations » depuis la barre latérale.")

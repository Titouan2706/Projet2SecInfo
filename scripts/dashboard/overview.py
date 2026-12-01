"""Asset discovery and criticality dashboard."""

import streamlit as st


def render(assets):
    c1, c2, c3 = st.columns(3)
    c1.metric("Actifs internes", len(assets))
    c2.metric("Actifs critiques", int((assets["criticality_level"] == "Critique").sum()))
    maximum = assets["criticality_score"].max()
    c3.metric("Criticité maximale", f"{maximum:.1f} / 100" if not assets.empty else "—")
    st.dataframe(assets, width="stretch", hide_index=True)
    if not assets.empty:
        st.subheader("Criticité par actif")
        st.bar_chart(assets.set_index("ip")["criticality_score"])
    st.caption("La criticité est calculée à partir du rôle, des données, de l'utilisation "
               "et de l'exposition. Elle ne représente pas un score de risque CVE.")

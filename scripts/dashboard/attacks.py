"""Observed attacks from the pipeline's cleaned flows."""

import streamlit as st

from scripts.dashboard.data import load_attacks


def render(processed):
    try:
        attacks = load_attacks(processed)
    except (OSError, ValueError, KeyError) as error:
        st.error(f"Impossible de charger les flux d'attaque : {error}")
        return
    if attacks.empty:
        st.info("Aucun flux d'attaque observé.")
        return
    st.subheader("Flux par type d'attaque")
    st.bar_chart(attacks.groupby("Label")["flows"].sum().sort_values(ascending=False))
    st.subheader("Cibles les plus visées")
    targets = (attacks.groupby("Destination IP")["flows"].sum()
               .sort_values(ascending=False).reset_index())
    st.dataframe(targets, width="stretch", hide_index=True)

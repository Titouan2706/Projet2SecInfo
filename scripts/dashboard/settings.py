"""Preserve sidebar settings when their tab is hidden."""

import streamlit as st


def _save(key, widget_key):
    st.session_state[key] = st.session_state[widget_key]


def sidebar_setting(widget, key, label, *args, value, **kwargs):
    widget_key = f"_{key}"
    return widget(label, *args, value=st.session_state.get(key, value),
                  key=widget_key, on_change=_save, args=(key, widget_key), **kwargs)

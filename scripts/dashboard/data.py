"""Cached readers for pipeline artifacts."""

from pathlib import Path

import pandas as pd
import streamlit as st


@st.cache_data
def _read_csv(path, modified, size):
    return pd.read_csv(path)


def load_csv(path: Path):
    stat = path.stat()
    return _read_csv(str(path), stat.st_mtime_ns, stat.st_size)


@st.cache_data
def _read_attacks(path, modified, size):
    columns = ["Source IP", "Destination IP", "Label", "is_attack"]
    if path.endswith(".parquet"):
        flows = pd.read_parquet(path, columns=columns)
    else:
        flows = pd.read_csv(path, usecols=columns)
    attacks = flows[flows["is_attack"] == 1]
    return (attacks.groupby(["Source IP", "Destination IP", "Label"])
            .size().reset_index(name="flows"))


def load_attacks(processed: Path):
    parquet = processed / "flows_clean.parquet"
    csv = processed / "flows_clean.csv"
    path = parquet if parquet.exists() else csv
    stat = path.stat()
    return _read_attacks(str(path), stat.st_mtime_ns, stat.st_size)

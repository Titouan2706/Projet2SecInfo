"""Dependency graph built from preprocessing output."""

import json

import streamlit as st

from scripts.dashboard.data import load_csv
from scripts.dashboard.settings import sidebar_setting

COLORS = {"Critique": "#d62728", "Élevée": "#ff7f0e",
          "Moyenne": "#f2c200", "Faible": "#2ca02c"}


def build_dot(assets, edges, min_flows, max_edges):
    internal = set(assets["ip"])
    levels = assets.set_index("ip")["criticality_level"].to_dict()
    attackers = set(edges.loc[edges["attack_flows"] > 0, "Source IP"])
    selected = edges[edges["Destination IP"].isin(internal)
                     & (edges["Source IP"].isin(internal) | edges["Source IP"].isin(attackers))]
    pairs = (selected.groupby(["Source IP", "Destination IP"], as_index=False)
             .agg(flows=("flows", "sum"), attack_flows=("attack_flows", "sum")))
    pairs = pairs[pairs["flows"] >= min_flows].nlargest(max_edges, "flows")
    services = selected.merge(pairs[["Source IP", "Destination IP"]],
                              on=["Source IP", "Destination IP"])
    services = services[services["service"].notna() & (services["service"] != "unknown")]
    services = (services.groupby(["Source IP", "Destination IP", "service"], as_index=False)
                ["flows"].sum().sort_values("flows", ascending=False))
    labels = (services.groupby(["Source IP", "Destination IP"])["service"]
              .apply(lambda names: ", ".join(names.head(3))).to_dict())
    lines = ["digraph G {", "rankdir=LR;", 'node [fontname="Helvetica", fontsize=10];']
    for ip in sorted(set(pairs["Source IP"]) | set(pairs["Destination IP"])):
        if ip in internal:
            color = COLORS.get(levels.get(ip), "#999999")
            lines.append(f'{json.dumps(ip)} [shape=box, style=filled, fillcolor="{color}"];')
        else:
            lines.append(f'{json.dumps(ip)} [shape=ellipse, style=filled, fillcolor="#eeeeee"];')
    for source, destination, flows, attack_flows in pairs.itertuples(index=False, name=None):
        color = "#d62728" if attack_flows > 0 else "#555555"
        label = f'{labels.get((source, destination), "autres ports")}\n{int(flows):,}'
        lines.append(f'{json.dumps(source)} -> {json.dumps(destination)} '
                     f'[label={json.dumps(label)}, fontsize=8, color="{color}"];')
    return "\n".join(lines + ["}"])


def render(assets, processed):
    st.subheader("Dépendances entre actifs (client -> serveur)")
    min_flows = sidebar_setting(st.sidebar.slider, "map_min_flows",
                                "Cartographie : flux minimum par relation", 1, 20000, value=500)
    max_edges = sidebar_setting(st.sidebar.slider, "map_max_edges",
                                "Cartographie : nombre maximum de relations", 5, 80, value=40)
    try:
        edges = load_csv(processed / "edges.csv")
        st.graphviz_chart(build_dot(assets, edges, min_flows, max_edges), width="stretch")
    except (OSError, ValueError, KeyError) as error:
        st.error(f"Impossible de charger les dépendances : {error}")
        return
    st.caption("Cases colorées = actifs internes (criticité). Flèches rouges = trafic "
               "d'attaque observé. Étiquette : services principaux et nombre total de flux.")

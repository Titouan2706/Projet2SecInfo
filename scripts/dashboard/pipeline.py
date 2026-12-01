"""Controls for running individual pipeline stages."""

import os
from pathlib import Path
import subprocess
import tempfile
import threading

import streamlit as st

from scripts.dashboard.settings import sidebar_setting
from scripts.orchestrators.pipeline import DEFAULT_INPUT, ROOT, stage_commands


@st.cache_resource
def _stage_lock():
    return threading.Lock()


def _run_stage(label, command):
    lock = _stage_lock()
    if not lock.acquire(blocking=False):
        st.session_state["stage_result"] = {
            "label": label, "error": "Une autre étape est déjà en cours."
        }
        return
    try:
        with st.spinner(f"Exécution : {label}..."):
            with tempfile.TemporaryFile() as log:
                try:
                    result = subprocess.run(
                        command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                        env={**os.environ, "PYTHONIOENCODING": "utf-8"}, check=False,
                    )
                except OSError as error:
                    st.session_state["stage_result"] = {"label": label, "error": str(error)}
                    return
                size = log.tell()
                log.seek(max(0, size - 20000))
                text = log.read().decode("utf-8", errors="replace")
                if size > 20000:
                    text = "[Début du journal tronqué]\n" + text
                st.session_state["stage_result"] = {
                    "label": label, "returncode": result.returncode, "log": text,
                }
    finally:
        lock.release()


def render(section: str, input_path: Path, processed: Path, output: Path):
    st.sidebar.header("Exécution du pipeline")
    st.sidebar.caption("Les étapes peuvent remplacer les résultats existants.")
    pcap = False
    offline = False
    if section == "overview":
        st.sidebar.caption(f"Données d'entrée : {input_path}")
        st.sidebar.caption(f"Prétraitement : {processed}")
        st.sidebar.caption(f"Résultats : {output}")
        if input_path != DEFAULT_INPUT:
            st.sidebar.caption(f"Le téléchargement écrit dans {DEFAULT_INPUT}, pas dans {input_path}.")
        pcap = sidebar_setting(st.sidebar.checkbox, "download_pcap",
                               "Télécharger les PCAP (environ 52 Go)", value=False)
        stages = [
            ("Télécharger les données", "download"),
            ("Prétraiter les données", "preprocessing"),
            ("Découvrir et classifier les actifs", "discovery"),
        ]
    elif section == "vulnerabilities":
        st.sidebar.caption(f"Résultats : {output}")
        offline = sidebar_setting(st.sidebar.checkbox, "vulnerabilities_offline",
                                  "Vulnérabilités : cache uniquement", value=False)
        stages = [("Analyser les vulnérabilités", "vulnerabilities")]
    elif section == "risk":
        st.sidebar.caption(f"Résultats : {output}")
        ollama_model = sidebar_setting(st.sidebar.text_input, "ollama_model", "Modèle Ollama",
                                       value="llama3.2")
        remediation_top = sidebar_setting(st.sidebar.number_input, "remediation_top",
                                         "Actifs à remédier", 1, 20, value=5)
        stages = [
            ("Évaluer les risques", "risk"),
            ("Générer les remédiations", "remediation"),
        ]
    else:
        raise ValueError(f"Section inconnue : {section}")

    commands = stage_commands(input_path, processed, output, pcap=pcap, offline=offline)
    if section == "risk":
        commands["remediation"].extend(["--model", ollama_model, "--top", str(remediation_top)])
    for label, key in stages:
        if st.sidebar.button(label, key=f"stage_{key}", width="stretch"):
            _run_stage(label, commands[key])

    result = st.session_state.get("stage_result")
    if result and result["label"] in {label for label, _ in stages}:
        if "error" in result:
            st.sidebar.error(f"{result['label']} : {result['error']}")
        elif result["returncode"] == 0:
            st.sidebar.success(f"{result['label']} : terminé.")
        else:
            st.sidebar.error(f"{result['label']} : échec (code {result['returncode']}). "
                             "Les fichiers produits peuvent être incomplets.")
        if result.get("log"):
            with st.sidebar.expander("Journal de la dernière étape"):
                st.code(result["log"])

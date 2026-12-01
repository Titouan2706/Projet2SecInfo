# Projet2SecInfo

## Run the pipeline

On Windows, install Miniconda with winget if needed, create a local conda
environment, and install the dependencies:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
```

Then run the downloader, preprocessing, and asset discovery/classification:

```powershell
.\.conda\python.exe main.py
```

The pipeline writes intermediate files to `processed\` and asset inventories to
`outputs\`. Use `powershell -ExecutionPolicy Bypass -File scripts\run.ps1 --skip-download`
to reuse existing data without accessing the mirror. Run
`powershell -ExecutionPolicy Bypass -File scripts\run.ps1 --help` for
input and output options.
Preprocessing accepts either the mirror's Parquet files or the original
TrafficLabelling CSV files, but not both in the same directory.

## Dashboard

Launch the Streamlit dashboard after the pipeline:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run.ps1 --skip-download --dashboard
```

To display existing outputs without rerunning the pipeline, run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run.ps1
```

With custom directories, pass `--dashboard-only --input <path> --processed <path>
--output <path>`. The sidebar can run download, preprocessing, discovery and
classification, and vulnerability analysis individually, in that order. Each
stage can overwrite existing outputs; its exit status and log are shown in the
sidebar. Downloads always go to `data\cicids2017`, even with a custom input
directory. The PCAP and offline options apply to their respective stages.
The dashboard can start before any pipeline outputs exist. Only expose it to
trusted users: its controls execute pipeline commands on the host. The
dashboard uses the current asset inventory, dependency edges, cleaned flows and
the vulnerability agent's `asset_vulns.csv`, not the unrelated precomputed
snapshot in `Projet_Groupe_6\sortie`. Use `--skip-vulns` to omit the vulnerability
agent; in that case, the dashboard reports that its output is unavailable.
Dashboard tabs are implemented separately in the `scripts\dashboard\` modules.

## CICIDS2017 dataset

Download the labeled network flows and machine-learning features (about 550 MB)
with Python 3:

```powershell
python scripts\pipelines\download_cicids2017.py
```

The files are stored in `data\cicids2017` and ignored by Git. Run the same
command again to verify and reuse existing files. To also download the five raw
packet captures (about 52 GB), use:

```powershell
python scripts\pipelines\download_cicids2017.py --pcap
```

The [public mirror](https://huggingface.co/datasets/bvsam/cic-ids-2017)
converts the original CSVs to Parquet and normalizes labeled-flow timestamps to
UTC. The captures are the original PCAPs. See the
[official dataset page](https://www.unb.ca/cic/datasets/ids-2017.html) for
dataset details and citation requirements.
## Agent 3 : intelligence des vulnérabilités

`scripts\pipelines\agent_vulnerability.py` lit `outputs/assets.json` (agents 1 et 2) et
associe à chaque actif ses vulnérabilités connues :

1. **Empreinte** : produits probables de chaque actif (OS, Apache, OpenSSH,
   OpenSSL, vsftpd, Samba…) et leur CPE. CICIDS2017 ne contient pas de versions
   logicielles : on utilise la topologie publiée par l'UNB (IP → OS) et les
   services observés. Avec `--llm`, un LLM propose des CPE pour les actifs inconnus.
2. **NVD (API 2.0)** : CVE graves (CVSS v3 HIGH/CRITICAL, v2 HIGH) par CPE.
3. **CISA KEV** : CVE activement exploitées, usage par des rançongiciels.
4. **FIRST EPSS** : probabilité d'exploitation dans les 30 jours.

Sorties dans `outputs/` :

| Fichier | Contenu | Pour qui |
|---|---|---|
| `vulns.json` | par actif : produits, nb de CVE / KEV, CVSS et EPSS max, top 50 des CVE triées (KEV > EPSS > CVSS) | agent 4 (risque) |
| `asset_vulns.csv` | une ligne par couple actif × CVE | dashboard |
| `vulnerability_kb.csv` | base de connaissances : une ligne par CVE, actifs touchés, liens de correctifs | livrable, agent 5 |

Lancement seul :

```powershell
$env:NVD_API_KEY = "..."   # optionnel mais recommandé (gratuit)
.conda\python.exe scripts\pipelines\agent_vulnerability.py --assets outputs\assets.json --output outputs
```

Sans clé NVD (https://nvd.nist.gov/developers/request-an-api-key), la NVD limite
le débit et le premier lancement prend quelques minutes. Les réponses sont gardées
7 jours dans `cache/` ; `--offline` n'utilise que ce cache (utile pour la démo).
`main.py` lance cet agent après la classification (`--skip-vulns` pour l'ignorer).

Limite : Ubuntu corrige souvent les failles sans changer le numéro de version
amont, donc la liste est une liste de vulnérabilités *potentielles* à vérifier.

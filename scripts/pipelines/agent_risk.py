"""
Agent 4 - Evaluation du risque a partir de la criticite et des vulnerabilites.

Sortie : outputs/risks.csv
"""
import argparse
import json
from pathlib import Path

import pandas as pd


RULES = [
    (50, "Critique"),
    (30, "Élevé"),
    (15, "Moyen"),
    (0, "Faible"),
]

RISK_COLUMNS = [
    "ip", "asset_id", "role", "criticality_score", "criticality_level",
    "nb_cve", "nb_cve_kev", "cvss_max", "epss_max", "flux_attaques_recus",
    "proba_exploitation", "risque", "niveau", "donnees_manquantes",
]


def level(score):
    return next(label for threshold, label in RULES if score >= threshold)


def calculate_risks(assets, vulnerability_doc, knowledge_base, attacks):
    errors = vulnerability_doc["errors"]
    if errors:
        raise ValueError("Analyse des vulnerabilites incomplete : " + "; ".join(errors))

    vuln_assets = vulnerability_doc["assets"]
    by_ip = {asset["ip"]: asset for asset in vuln_assets}
    if len(by_ip) != len(vuln_assets) or assets["ip"].duplicated().any():
        raise ValueError("Adresses IP en double dans l'inventaire ou les vulnerabilites.")
    if set(assets["ip"]) != set(by_ip):
        raise ValueError("Les actifs ne correspondent pas aux vulnerabilites ; relancez l'analyse.")
    if knowledge_base["cve_id"].duplicated().any():
        raise ValueError("CVE en double dans la base de connaissances.")
    kb = knowledge_base.set_index("cve_id")

    rows = []
    for _, asset in assets.iterrows():
        ip = asset["ip"]
        vuln_asset = by_ip[ip]
        if asset["asset_id"] != vuln_asset["asset_id"]:
            raise ValueError(f"{ip} : identifiant d'actif incoherent ; relancez l'analyse.")
        ids = vuln_asset["all_cve_ids"]
        if len(set(ids)) != len(ids) or len(ids) != vuln_asset["vuln_count"]:
            raise ValueError(f"{ip} : inventaire de CVE incomplet.")
        missing_ids = set(ids) - set(kb.index)
        if missing_ids:
            raise ValueError(f"{ip} : {len(missing_ids)} CVE absentes de la base de connaissances.")

        findings = kb.loc[ids]
        cvss = pd.to_numeric(findings["cvss_score"], errors="raise")
        epss = pd.to_numeric(findings["epss"], errors="raise")
        kev = findings["kev"].astype(str).str.lower().map(
            {"true": True, "false": False, "1": True, "0": False}
        )
        if ((cvss.dropna() < 0) | (cvss.dropna() > 10)).any():
            raise ValueError(f"{ip} : score CVSS hors limites.")
        if ((epss.dropna() < 0) | (epss.dropna() > 1)).any():
            raise ValueError(f"{ip} : score EPSS hors limites.")

        missing = []
        if not vuln_asset["products"]:
            missing.append("aucun produit identifié")
        for name, count in (("CVSS", cvss.isna().sum()), ("EPSS", epss.isna().sum()),
                            ("KEV", kev.isna().sum())):
            if count:
                missing.append(f"{name} absent pour {count} CVE")
        cvss_max = float(cvss.max()) if cvss.notna().any() else None
        epss_max = float(epss.max()) if epss.notna().any() else None
        kev_count = int(kev.eq(True).sum())
        attack_count = int(attacks.get(ip, 0))

        if kev_count:
            probability = 0.9
        elif epss_max is not None and epss_max >= 0.5:
            probability = 0.7
        elif cvss_max is not None and cvss_max >= 7:
            probability = 0.4
        else:
            probability = 0.2
        if attack_count:
            probability = min(1.0, probability + 0.1)

        criticality = float(asset["criticality_score"])
        if pd.isna(criticality) or not 0 <= criticality <= 100:
            raise ValueError(f"{ip} : criticite absente ou hors limites.")
        if not ids and not missing:
            cvss_max = 0.0
        score = (round(criticality * (cvss_max / 10) * probability, 1)
                 if cvss_max is not None else None)
        rows.append({
            "ip": ip,
            "asset_id": asset["asset_id"],
            "role": asset["roles"],
            "criticality_score": criticality,
            "criticality_level": asset["criticality_level"],
            "nb_cve": len(ids),
            "nb_cve_kev": kev_count,
            "cvss_max": cvss_max,
            "epss_max": epss_max,
            "flux_attaques_recus": attack_count,
            "proba_exploitation": round(probability, 2),
            "risque": score,
            "niveau": level(score) if score is not None else "Indéterminé",
            "donnees_manquantes": "; ".join(missing),
        })

    return pd.DataFrame(rows, columns=RISK_COLUMNS).sort_values(
        ["risque", "criticality_score"], ascending=False, na_position="last"
    )


def main():
    parser = argparse.ArgumentParser(description="Agent 4 : evaluation du risque")
    parser.add_argument("--assets", default="./outputs/assets.csv")
    parser.add_argument("--vulnerabilities", default="./outputs/vulns.json")
    parser.add_argument("--knowledge-base", default="./outputs/vulnerability_kb.csv")
    parser.add_argument("--processed", default="./processed")
    parser.add_argument("--output", default="./outputs")
    args = parser.parse_args()

    assets_path = Path(args.assets)
    vulnerabilities_path = Path(args.vulnerabilities)
    knowledge_path = Path(args.knowledge_base)
    assets = pd.read_csv(assets_path)
    with vulnerabilities_path.open(encoding="utf-8") as file:
        vulnerability_doc = json.load(file)
    knowledge_base = pd.read_csv(knowledge_path, usecols=["cve_id", "cvss_score", "epss", "kev"])
    if any(path.stat().st_mtime_ns < assets_path.stat().st_mtime_ns
           for path in (vulnerabilities_path, knowledge_path)):
        raise ValueError("Les vulnerabilites precedent l'inventaire ; relancez leur analyse.")

    processed = Path(args.processed)
    flows = processed / "flows_clean.parquet"
    csv_flows = processed / "flows_clean.csv"
    if flows.exists():
        attacks = pd.read_parquet(flows, columns=["Destination IP", "is_attack"])
        flows_path = flows
    else:
        attacks = pd.read_csv(csv_flows, usecols=["Destination IP", "is_attack"])
        flows_path = csv_flows
    if flows_path.stat().st_mtime_ns > assets_path.stat().st_mtime_ns:
        raise ValueError("Les flux sont plus recents que l'inventaire ; relancez la decouverte.")
    attack_counts = attacks.loc[attacks["is_attack"] == 1, "Destination IP"].value_counts()

    risks = calculate_risks(assets, vulnerability_doc, knowledge_base, attack_counts)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    risks.to_csv(output / "risks.csv", index=False)
    incomplete = int((risks["donnees_manquantes"] != "").sum())
    print(f"[done] {len(risks)} actifs evalues dans {output / 'risks.csv'}")
    if incomplete:
        print(f"[!] Donnees manquantes pour {incomplete} actif(s) : voir donnees_manquantes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""
Agent 5 - Remediation hybride : recommandations deterministes + texte local Ollama.
"""
import argparse
import json
import re
from pathlib import Path

import pandas as pd
import requests


RULES = {
    "DNS": "Restreindre la recursion DNS et filtrer les requetes anormales.",
    "HTTP": "Appliquer les correctifs du serveur web, activer un pare-feu applicatif et limiter le debit.",
    "HTTPS": "Mettre a jour TLS/OpenSSL, appliquer les derniers correctifs et retirer les protocoles obsoletes.",
    "HTTP-alt": "Mettre a jour l'application exposee et limiter l'acces au port 8080.",
    "HTTPS-alt": "Mettre a jour TLS et restreindre l'acces a l'interface HTTPS alternative.",
    "SSH": "Desactiver l'authentification par mot de passe, utiliser des clefs et limiter les tentatives.",
    "FTP": "Remplacer FTP par SFTP/FTPS et restreindre les comptes et adresses autorises.",
    "SMB": "Appliquer les correctifs Windows/Samba, desactiver SMBv1 et restreindre les segments.",
    "MS-RPC": "Restreindre RPC aux segments internes necessaires.",
    "NetBIOS": "Desactiver NetBIOS si inutile et filtrer ces ports.",
    "LDAP": "Imposer LDAPS, restreindre les liaisons anonymes et surveiller les requetes anormales.",
    "LDAPS": "Restreindre LDAPS aux segment internes autorises et verifier les certificats.",
    "Kerberos": "Surveiller les demandes Kerberos anormales et renforcer les politiques de mots de passe.",
    "RDP": "Restreindre RDP par MFA, pare-feu et passerelle d'acces; desactiver les comptes inutilises.",
    "MSSQL": "Appliquer les correctifs SQL Server, restreindre les comptes, MFA et l'acces reseau.",
    "MySQL": "Appliquer les correctifs MySQL, retirer les comptes locaux inutilises et restreindre l'acces reseau.",
    "PostgreSQL": "Appliquer les correctifs PostgreSQL et restreindre les connexions a ce qui est necessaire.",
}


def call_ollama(prompt, model):
    try:
        response = requests.post(
            "http://localhost:11434/api/generate",
            json={"model": model, "prompt": prompt, "stream": False,
                  "options": {"temperature": 0.1, "repeat_penalty": 1.3, "num_predict": 400}},
            timeout=10,
        )
        response.raise_for_status()
        return response.json().get("response", "").strip()
    except Exception as exc:
        return None, str(exc)


def rule_recommendations(services, kev_count):
    recommendations = []
    if kev_count:
        recommendations.append("PRIORITE ABSOLUE : corriger sans delai les CVE presentes dans CISA KEV.")
    for service in services:
        recommendation = RULES.get(service)
        if recommendation:
            recommendations.append(recommendation)
    recommendations.extend([
        "Activer l'authentification multifacteur sur les acces administrateurs.",
        "Segmenter le reseau pour isoler cet actif et surveiller les flux entrants.",
    ])
    return list(dict.fromkeys(recommendations))


def main():
    parser = argparse.ArgumentParser(description="Agent 5 : remediations")
    parser.add_argument("--assets", default="./outputs/assets.csv")
    parser.add_argument("--risks", default="./outputs/risks.csv")
    parser.add_argument("--vulnerabilities", default="./outputs/vulns.json")
    parser.add_argument("--knowledge-base", default="./outputs/vulnerability_kb.csv")
    parser.add_argument("--processed", default="./processed")
    parser.add_argument("--output", default="./outputs")
    parser.add_argument("--model", default="llama3.2")
    parser.add_argument("--top", type=int, default=5)
    args = parser.parse_args()

    assets_path = Path(args.assets)
    risks_path = Path(args.risks)
    vulnerabilities_path = Path(args.vulnerabilities)
    knowledge_path = Path(args.knowledge_base)
    if args.top < 1:
        parser.error("--top doit etre superieur a zero")
    assets = pd.read_csv(assets_path).set_index("ip")
    all_risks = pd.read_csv(risks_path)
    vulnerability_doc = json.loads(vulnerabilities_path.read_text(encoding="utf-8"))
    if vulnerability_doc["errors"]:
        raise ValueError("Analyse des vulnerabilites incomplete : " + "; ".join(vulnerability_doc["errors"]))
    processed = Path(args.processed)
    parquet = processed / "flows_clean.parquet"
    flows_path = parquet if parquet.exists() else processed / "flows_clean.csv"
    if any(path.stat().st_mtime_ns > risks_path.stat().st_mtime_ns
           for path in (assets_path, vulnerabilities_path, knowledge_path, flows_path)):
        raise ValueError("L'evaluation des risques est obsolete ; relancez-la.")
    if assets.index.duplicated().any() or all_risks["ip"].duplicated().any():
        raise ValueError("Adresses IP en double dans l'inventaire ou les risques.")
    if set(all_risks["ip"]) != set(assets.index):
        raise ValueError("Les actifs ne correspondent pas aux risques ; relancez leur evaluation.")
    cves_by_ip = {item["ip"]: set(item["all_cve_ids"])
                  for item in vulnerability_doc["assets"]}
    if set(cves_by_ip) != set(assets.index):
        raise ValueError("Les actifs ne correspondent pas aux vulnerabilites ; relancez leur analyse.")
    risks = all_risks.head(args.top)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)

    md = [
        "# Rapport de remediations",
        "",
        "Les recommandations deterministes sont prioritaires. Toute analyse Ollama est facultative.",
        "",
    ]

    for _, risk in risks.iterrows():
        ip = str(risk["ip"])
        asset = assets.loc[ip]
        services = [s.strip() for s in str(asset.get("services", "")).split(",") if s.strip()]
        recommendations = rule_recommendations(services, int(risk["nb_cve_kev"]))

        risk_score = f"{risk['risque']}/100" if pd.notna(risk["risque"]) else "indéterminé"
        cvss = risk["cvss_max"] if pd.notna(risk["cvss_max"]) else "indéterminé"
        md.append(f"## {ip} - {risk['role']} (risque {risk_score}, {risk['niveau']})")
        md.append("")
        md.append(f"Criticite : {risk['criticality_score']}/100 | CVSS max : {cvss} | "
                  f"CVE KEV : {risk['nb_cve_kev']}")
        if pd.notna(risk["donnees_manquantes"]) and risk["donnees_manquantes"]:
            md.append(f"\n> Donnees manquantes : {risk['donnees_manquantes']}")
        md.append("")
        md.append("### Mesures de base")
        md.extend(f"- {item}" for item in recommendations)
        md.append("")

        cve_ids = cves_by_ip.get(ip, set())
        prompt = (
            "Tu es analyste SOC. Ecris exactement 5 recommandations numerotees, courtes, "
            "classees par urgence, en francais. N'invente aucune CVE, aucun produit, aucune version "
            "ni aucune valeur absente des donnees.\n"
            f"Actif: {ip}\nRole: {risk['role']}\nServices: {', '.join(services)}\n"
            f"Criticite: {risk['criticality_score']}/100\nRisque: {risk_score}\n"
            f"CVE candidates: {', '.join(sorted(cve_ids)) or 'Aucune'}"
        )
        text_result = call_ollama(prompt, args.model)
        if isinstance(text_result, tuple):
            text, error = text_result
            md.append(f"Ollama indisponible : {error}")
            print(f"[!] {ip} : Ollama indisponible ({error}) ; mesures de base uniquement.")
        else:
            text = text_result
            md.append("### Analyse du modele")
            md.append(text or "Aucune analyse produite.")
            unknown = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", text or "")) - cve_ids)
            if unknown:
                md.append("> CVE citees par le modele mais absentes des donnees : " + ", ".join(unknown))
        md.append("")

    report = output / "rapport_recommandations.md"
    report.write_text("\n".join(md), encoding="utf-8")
    print(f"[done] Rapport ecrit dans {report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

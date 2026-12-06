#!/usr/bin/env python3
"""
fix_meu_github.py — Higieniza descrições 'ZipToGit' e adiciona Topics de AppSec/BugBounty
nos repositórios existentes de `ticarollamas-arch` no GitHub.

Padrão: roda em modo `--dry-run` (não altera nada até você passar `--apply`).

Uso:
    export GITHUB_TOKEN=ghp_seutoken_aqui
    python3 scripts/fix_meu_github.py              # mostra o que seria atualizado
    python3 scripts/fix_meu_github.py --apply      # aplica via API oficial do GitHub
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"
OWNER = "ticarollamas-arch"

CURATED_METADATA = {
    "cyberhuntlab-arsenal--2-": {
        "description": "CyberHuntLab Arsenal — 18 ferramentas CLI de recon e auditoria para bug bounty autorizado em Python puro (zero dependências).",
        "topics": ["bug-bounty", "reconnaissance", "appsec", "python", "cli", "cyberhuntlab"],
    },
    "cyber-hunter-lab-integrated-v2": {
        "description": "Motor integrado de pesquisa para bug bounty com trava de escopo versionada, rate-limit, aprovação humana e trilha de auditoria.",
        "topics": ["bug-bounty", "scope-enforcement", "appsec", "typescript", "security-tools"],
    },
    "sentinel_auditoria_vercel_v2": {
        "description": "Sentinel — Auditoria externa passiva e não-intrusiva de exposições públicas, cabeçalhos e configurações web.",
        "topics": ["passive-recon", "security-audit", "appsec", "javascript", "bug-bounty"],
    },
    "engineering-intelligence-v2": {
        "description": "Motor determinístico de engenharia de especificações técnicas e validação estruturada com suíte de testes automatizados.",
        "topics": ["software-engineering", "qa-testing", "deterministic", "javascript", "ai-engineering"],
    },
    "cortador-916": {
        "description": "Cortador 9:16 — Pipeline client-side de recorte vertical e legendagem de vídeo com privacidade local no navegador.",
        "topics": ["privacy-first", "local-processing", "video-processing", "web-app"],
    },
    "go-traversal-detector": {
        "description": "Analisador estático (SAST) para detecção de candidatos a Path Traversal (CWE-22) em código Go verificando barreiras de contenção.",
        "topics": ["golang", "sast", "path-traversal", "cwe-22", "appsec", "static-analysis"],
    },
    "cwehunt": {
        "description": "Scanner de vulnerabilidades por templates + testador BOLA/IDOR via HAR para bug bounty autorizado em Python puro.",
        "topics": ["bug-bounty", "cwe", "bola", "idor", "vulnerability-scanner", "python", "hackerone"],
    },
    "CWE-Cover-2.0": {
        "description": "Plataforma de descoberta de superfície, detecção declarativa por MITRE CWE e empacotamento verificável de evidências.",
        "topics": ["cwe", "bug-bounty", "appsec", "python", "typescript", "cvss"],
    },
    "chattogitbounty": {
        "description": "Workspace profissional de terminal para assistência em AppSec, gestão de escopo de bug bounty e automação com auditoria.",
        "topics": ["bug-bounty", "ai-agents", "cli", "appsec", "python", "cyberhuntlab"],
    },
}


def gh_api(path: str, token: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(
        API + path,
        method=method,
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "cyberhuntlab-hygiene",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="Aplica as atualizações na API do GitHub")
    args = ap.parse_args()

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if args.apply and not token:
        print("[x] Defina GITHUB_TOKEN para usar --apply.", file=sys.stderr)
        sys.exit(1)

    mode = "APPLY" if args.apply else "DRY-RUN (simulação)"
    print(f"[fix_meu_github] Modo: {mode} · Conta: @{OWNER}\n")

    for repo_name, meta in CURATED_METADATA.items():
        print(f"  * {OWNER}/{repo_name}")
        print(f"      Nova descrição: {meta['description']}")
        print(f"      Novos topics:   {', '.join(meta['topics'])}")
        if args.apply:
            st1, _ = gh_api(f"/repos/{OWNER}/{repo_name}", token, "PATCH", {"description": meta["description"]})
            st2, _ = gh_api(f"/repos/{OWNER}/{repo_name}/topics", token, "PUT", {"names": meta["topics"]})
            print(f"      Status API:     description={st1}, topics={st2}")
        print()


if __name__ == "__main__":
    main()

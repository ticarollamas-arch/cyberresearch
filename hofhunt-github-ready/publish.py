#!/usr/bin/env python3
"""
publish.py — Publica o `hofhunt` no seu GitHub (`ticarollamas-arch`) a partir da SUA máquina.

Segurança:
- O token NUNCA fica salvo no código nem no `.git/config`.
- É lido exclusivamente da variável de ambiente `GITHUB_TOKEN` e enviado via header efêmero.
- Configura automaticamente descrição profissional + GitHub Topics (para indexação e recrutadores).

Uso:
    export GITHUB_TOKEN=ghp_seutoken_aqui
    python3 publish.py --repo hofhunt --public
    python3 publish.py --repo hofhunt --public --dry-run
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"
DEFAULT_DESC = (
    "Suíte Bug Bounty Hall of Fame (Google VRP, Meta, HackerOne & Bugcrowd): "
    "pesquisa de escopo, auditoria Android/Deep-Link, matriz GraphQL/RPC offline e relatórios CVSS 3.1 em Python puro — CyberHuntLab"
)
DEFAULT_TOPICS = [
    "bug-bounty",
    "google-vrp",
    "meta-bug-bounty",
    "hackerone",
    "bugcrowd",
    "appsec",
    "android-security",
    "python",
    "cyberhuntlab",
]


def _log(msg: str) -> None:
    print(f"  >> {msg}")


def _die(msg: str) -> None:
    print(f"  [x] {msg}", file=sys.stderr)
    sys.exit(1)


def gh_api(path: str, token: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    url = path if path.startswith("http") else API + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        method=method,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "cyberhuntlab-hofhunt-publisher",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def main() -> None:
    p = argparse.ArgumentParser(description="Publica o hofhunt no GitHub com descrição e topics")
    p.add_argument("--repo", default="hofhunt", help="Nome do repositório (padrão: hofhunt)")
    p.add_argument("--public", action="store_true", help="Cria/mantém o repositório PÚBLICO")
    p.add_argument("--owner", help="Usuário/organização alvo (padrão: dono do token)")
    p.add_argument("--branch", default="main")
    p.add_argument("--dry-run", action="store_true", help="Apenas simula os passos sem alterar nada")
    args = p.parse_args()

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        _die("Defina GITHUB_TOKEN no ambiente (ex.: export GITHUB_TOKEN=ghp_...). Nunca salve no código.")

    st, me = gh_api("/user", token)
    if st != 200:
        _die(f"Falha ao autenticar no GitHub ({st}): {me.get('message')}")
    owner = args.owner or me["login"]
    _log(f"Autenticada como @{me['login']} · Destino: {owner}/{args.repo}")

    st, repo = gh_api(f"/repos/{owner}/{args.repo}", token)
    if st == 404:
        _log(f"Criando repositório {'público' if args.public else 'privado'}: {owner}/{args.repo}")
        payload = {
            "name": args.repo,
            "private": not args.public,
            "description": DEFAULT_DESC,
            "homepage": "https://cyberhuntlab.com.br",
            "has_issues": True,
        }
        endpoint = f"/orgs/{owner}/repos" if (args.owner and args.owner != me["login"]) else "/user/repos"
        if not args.dry_run:
            st, repo = gh_api(endpoint, token, "POST", payload)
            if st not in (200, 201):
                _die(f"Erro ao criar repositório ({st}): {repo.get('message')}")
    elif st == 200:
        _log("Repositório já existe; atualizando descrição e visibilidade se solicitado...")
        patch_body: dict = {"description": DEFAULT_DESC}
        if args.public and repo.get("private"):
            patch_body["private"] = False
        if not args.dry_run:
            gh_api(f"/repos/{owner}/{args.repo}", token, "PATCH", patch_body)
    else:
        _die(f"Erro ao consultar repositório ({st}): {repo.get('message')}")

    # Configura Topics oficiais para SEO técnico no GitHub
    _log(f"Configurando GitHub Topics: {', '.join(DEFAULT_TOPICS)}")
    if not args.dry_run:
        gh_api(f"/repos/{owner}/{args.repo}/topics", token, "PUT", {"names": DEFAULT_TOPICS})

    root_dir = os.path.dirname(os.path.abspath(__file__)) or "."
    clean_remote = f"https://github.com/{owner}/{args.repo}.git"

    if not args.dry_run:
        if not os.path.isdir(os.path.join(root_dir, ".git")):
            subprocess.run(["git", "init", "-b", args.branch], cwd=root_dir, check=True)
        subprocess.run(["git", "add", "-A"], cwd=root_dir, check=True)
        subprocess.run(
            ["git", "-c", "user.name=Ana Caroline Lamas", "-c", "user.email=carollamas@cyberhuntlab.com.br",
             "commit", "-m", "feat: publica hofhunt (Bugcrowd, HackerOne, Google VRP & Meta HoF suite)"],
            cwd=root_dir,
            check=False,
        )
        subprocess.run(["git", "remote", "remove", "origin"], cwd=root_dir, capture_output=True)
        subprocess.run(["git", "remote", "add", "origin", clean_remote], cwd=root_dir, check=True)

        # Header HTTP efêmero: o token NÃO fica gravado em .git/config!
        basic = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
        res = subprocess.run(
            ["git", "-c", f"http.extraheader=AUTHORIZATION: basic {basic}", "push", "-u", "origin", args.branch, "--force"],
            cwd=root_dir,
        )
        if res.returncode != 0:
            _die("Falha durante o git push.")
    else:
        _log(f"[dry-run] git push -> {clean_remote} ({args.branch})")

    print(f"\n  [ok] Publicado com sucesso: https://github.com/{owner}/{args.repo}")


if __name__ == "__main__":
    main()

"""
scope_radar.py — Motor de Pesquisa, Trava de Escopo e Diff (HackerOne, Bugcrowd, Google VRP, Meta)
100% Python Standard Library · Escopo e Autorização Primeiro.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BOUNTY_TARGETS_URLS = {
    "bugcrowd": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json",
    "hackerone": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json",
}


def _seed_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "programs_seed.json"


def _default_cache_dir() -> Path:
    return Path(os.environ.get("HOFHUNT_CACHE_DIR", ".hofhunt/cache"))


def extract_host_or_id(raw: str) -> str:
    """Normaliza URL, wildcard ou package Android para comparação determinística."""
    s = (raw or "").strip()
    if not s:
        return ""
    if "://" in s:
        parsed = urllib.parse.urlparse(s)
        host = parsed.hostname or parsed.netloc
        return host.lower().rstrip(".")
    # Remove barra ou caminho caso venha como *.example.com/api/*
    if "/" in s and not s.startswith(("10.", "172.", "192.", "127.")):
        try:
            ipaddress.ip_network(s, strict=False)
            return s
        except ValueError:
            s = s.split("/", 1)[0]
    if ":" in s and not s.startswith("["):
        s = s.split(":", 1)[0]
    return s.lower().rstrip(".")


def normalize_bugcrowd_dump(raw_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Converte o JSON público de Bugcrowd (arkadiyt/bounty-targets-data) para o formato unificado."""
    normalized: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_list):
        name = (item.get("name") or f"bugcrowd-{idx}").strip()
        url = (item.get("url") or "").strip()
        handle = url.rstrip("/").split("/")[-1] if url else f"bc-{idx}"
        targets = item.get("targets") or {}
        in_scope = []
        for t in targets.get("in_scope") or []:
            tgt = (t.get("target") or t.get("uri") or "").strip()
            if not tgt or "█" in tgt:
                continue
            ttype = (t.get("type") or "web").lower()
            in_scope.append({
                "target": tgt,
                "type": "wildcard" if "*" in tgt else ttype,
                "tier": "Public",
                "bounty": bool((item.get("max_payout") or 0) > 0),
            })
        out_of_scope = []
        for t in targets.get("out_of_scope") or []:
            tgt = (t.get("target") or t.get("uri") or "").strip()
            if not tgt or "█" in tgt:
                continue
            out_of_scope.append({
                "target": tgt,
                "reason": t.get("name") or "Excluído explicitamente pelo programa na Bugcrowd",
            })
        if not in_scope:
            continue
        tags = sorted({t["type"] for t in in_scope})
        max_payout = int(item.get("max_payout") or 0)
        normalized.append({
            "id": f"bc-{handle.lower()}",
            "platform": "bugcrowd",
            "handle": handle,
            "name": name,
            "url": url,
            "safe_harbor": item.get("safe_harbor") or "unknown",
            "eligible_for_bounty": max_payout > 0,
            "max_payout": max_payout,
            "hall_of_fame": True,
            "focus_tags": tags,
            "qa_advantage_score": _compute_qa_score(in_scope, max_payout, str(item.get("safe_harbor") or "")),
            "notes": f"Importado de Bugcrowd · Safe Harbor: {item.get('safe_harbor', 'n/a')}",
            "in_scope": in_scope,
            "out_of_scope": out_of_scope,
        })
    return normalized


def normalize_hackerone_dump(raw_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Converte o JSON público da HackerOne (arkadiyt/bounty-targets-data) para o formato unificado."""
    normalized: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_list):
        handle = (item.get("handle") or f"h1-{idx}").strip()
        name = (item.get("name") or handle).strip()
        url = (item.get("url") or f"https://hackerone.com/{handle}").strip()
        targets = item.get("targets") or {}
        in_scope = []
        any_bounty = bool(item.get("offers_bounties"))
        for t in targets.get("in_scope") or []:
            tgt = (t.get("asset_identifier") or t.get("target") or "").strip()
            if not tgt:
                continue
            atype = (t.get("asset_type") or t.get("type") or "URL").lower()
            bounty = bool(t.get("eligible_for_bounty", any_bounty))
            if bounty:
                any_bounty = True
            mapped_type = (
                "android" if "android" in atype or "google_play" in atype
                else "api" if "api" in atype
                else "wildcard" if "*" in tgt or "wildcard" in atype
                else "web"
            )
            in_scope.append({
                "target": tgt,
                "type": mapped_type,
                "tier": t.get("max_severity") or "high",
                "bounty": bounty,
            })
        out_of_scope = []
        for t in targets.get("out_of_scope") or []:
            tgt = (t.get("asset_identifier") or t.get("target") or "").strip()
            if not tgt:
                continue
            out_of_scope.append({
                "target": tgt,
                "reason": (t.get("instruction") or "Fora do escopo na HackerOne")[:180],
            })
        if not in_scope:
            continue
        tags = sorted({t["type"] for t in in_scope})
        safe_harbor = "full" if item.get("gold_standard_safe_harbor") else "standard"
        normalized.append({
            "id": f"h1-{handle.lower()}",
            "platform": "hackerone",
            "handle": handle,
            "name": name,
            "url": url,
            "safe_harbor": safe_harbor,
            "eligible_for_bounty": any_bounty,
            "max_payout": int(item.get("max_payout") or (10000 if any_bounty else 0)),
            "hall_of_fame": True,
            "focus_tags": tags,
            "qa_advantage_score": _compute_qa_score(in_scope, 10000 if any_bounty else 0, safe_harbor),
            "notes": f"Importado da HackerOne (@{handle})",
            "in_scope": in_scope,
            "out_of_scope": out_of_scope,
        })
    return normalized


def _compute_qa_score(in_scope: List[Dict[str, Any]], max_payout: int, safe_harbor: str) -> int:
    """Pontua (0-100) o potencial para QA/AppSec: APIs, Android, Wildcards, Bounty e Safe Harbor."""
    score = 45
    types = {t.get("type", "") for t in in_scope}
    if "android" in types:
        score += 18
    if "api" in types:
        score += 14
    if "wildcard" in types:
        score += 10
    if max_payout >= 20000:
        score += 8
    elif max_payout > 0:
        score += 4
    if safe_harbor == "full":
        score += 5
    return min(99, score)


def load_catalog(cache_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Carrega o catálogo seed e mescla caches sincronizados (HackerOne/Bugcrowd), sem duplicar handles."""
    seed_data = json.loads(_seed_path().read_text(encoding="utf-8"))
    by_id: Dict[str, Dict[str, Any]] = {p["id"]: p for p in seed_data.get("programs", [])}

    cdir = cache_dir or _default_cache_dir()
    bc_file = cdir / "bugcrowd_normalized.json"
    h1_file = cdir / "hackerone_normalized.json"
    for f in (bc_file, h1_file):
        if f.is_file():
            try:
                extra = json.loads(f.read_text(encoding="utf-8"))
                for p in extra:
                    if p["id"] not in by_id:
                        by_id[p["id"]] = p
            except (OSError, ValueError):
                pass
    return list(by_id.values())


def sync_public_scopes(
    platforms: Tuple[str, ...] = ("bugcrowd", "hackerone"),
    cache_dir: Optional[Path] = None,
    timeout: int = 25,
) -> Dict[str, Any]:
    """Baixa dumps públicos de escopo (arkadiyt/bounty-targets-data) e atualiza o cache local."""
    cdir = cache_dir or _default_cache_dir()
    cdir.mkdir(parents=True, exist_ok=True)
    summary: Dict[str, Any] = {"synced": {}, "diffs": {}, "cache_dir": str(cdir)}

    for plat in platforms:
        if plat not in BOUNTY_TARGETS_URLS:
            continue
        url = BOUNTY_TARGETS_URLS[plat]
        norm_path = cdir / f"{plat}_normalized.json"
        old_list: List[Dict[str, Any]] = []
        if norm_path.is_file():
            try:
                old_list = json.loads(norm_path.read_text(encoding="utf-8"))
            except ValueError:
                old_list = []

        req = urllib.request.Request(url, headers={"User-Agent": "hofhunt-scope-sync/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_data = json.loads(resp.read().decode("utf-8"))

        new_list = (
            normalize_bugcrowd_dump(raw_data)
            if plat == "bugcrowd"
            else normalize_hackerone_dump(raw_data)
        )
        norm_path.write_text(json.dumps(new_list, ensure_ascii=False, indent=2), encoding="utf-8")
        summary["synced"][plat] = len(new_list)
        if old_list:
            summary["diffs"][plat] = diff_scopes(old_list, new_list)

    return summary


def search_programs(
    programs: List[Dict[str, Any]],
    platform: Optional[str] = None,
    query: Optional[str] = None,
    tag: Optional[str] = None,
    min_payout: int = 0,
    bounty_only: bool = False,
    android_only: bool = False,
) -> List[Dict[str, Any]]:
    """Filtra e ordena programas pelo maior QA Advantage Score e recompensa máxima."""
    q = (query or "").strip().lower()
    t = (tag or "").strip().lower()
    plat = (platform or "").strip().lower()

    results = []
    for p in programs:
        if plat and p.get("platform", "").lower() != plat:
            continue
        if bounty_only and not p.get("eligible_for_bounty", False):
            continue
        if int(p.get("max_payout") or 0) < min_payout:
            continue
        if android_only:
            has_android = any(x.get("type") == "android" for x in p.get("in_scope", []))
            if not has_android and "android" not in p.get("focus_tags", []):
                continue
        if t:
            tags_lower = [x.lower() for x in p.get("focus_tags", [])]
            types_lower = [x.get("type", "").lower() for x in p.get("in_scope", [])]
            if t not in tags_lower and t not in types_lower:
                continue
        if q:
            haystack = " ".join([
                p.get("id", ""),
                p.get("handle", ""),
                p.get("name", ""),
                p.get("notes", ""),
                " ".join(p.get("focus_tags", [])),
                " ".join(x.get("target", "") for x in p.get("in_scope", [])),
            ]).lower()
            if q not in haystack:
                continue
        results.append(p)

    results.sort(key=lambda x: (int(x.get("qa_advantage_score", 0)), int(x.get("max_payout", 0))), reverse=True)
    return results


def _rule_matches_target(rule_raw: str, candidate_raw: str) -> bool:
    """Avalia se `candidate_raw` casa com `rule_raw` (host exato, wildcard *.dom, CIDR ou Android pkg)."""
    rule = extract_host_or_id(rule_raw)
    cand = extract_host_or_id(candidate_raw)
    if not rule or not cand:
        return False

    # CIDR check
    if "/" in rule:
        try:
            net = ipaddress.ip_network(rule, strict=False)
            ip = ipaddress.ip_address(cand)
            return ip in net
        except ValueError:
            pass

    if rule == cand:
        return True

    if rule.startswith("*."):
        base = rule[2:]
        # *.example.com casa sub.example.com e a.b.example.com (não evil-example.com)
        if cand.endswith("." + base):
            return True
        return False

    if "*" in rule:
        return fnmatch.fnmatchcase(cand, rule)

    return False


def parse_scope_file(path: Path) -> Tuple[List[str], List[str]]:
    """Lê escopo em JSON (hofhunt/ctgb) ou TXT (cwehunt `-host` / chl `!host`)."""
    raw = path.read_text(encoding="utf-8").strip()
    if path.suffix.lower() == ".json" or raw.startswith("{"):
        data = json.loads(raw)
        inc = [
            x["target"] if isinstance(x, dict) else str(x)
            for x in data.get("in_scope", data.get("include", []))
        ]
        exc = [
            x["target"] if isinstance(x, dict) else str(x)
            for x in data.get("out_of_scope", data.get("exclude", []))
        ]
        return inc, exc

    inc_list: List[str] = []
    exc_list: List[str] = []
    for line in raw.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean:
            continue
        if clean.startswith(("-", "!")):
            exc_list.append(clean[1:].strip())
        else:
            inc_list.append(clean)
    return inc_list, exc_list


def check_target_scope(
    target: str,
    in_scope_rules: List[str],
    out_of_scope_rules: List[str],
) -> Dict[str, Any]:
    """
    Trava determinística de escopo:
    1) Se bater em QUALQUER regra de exclusão -> BLOQUEADO (exclusão vence qualquer wildcard).
    2) Se bater em regra de inclusão -> AUTORIZADO.
    3) Caso contrário -> BLOQUEADO (default deny).
    """
    cand = extract_host_or_id(target)
    if not cand:
        return {"allowed": False, "target": target, "matched_rule": None, "reason": "Alvo vazio ou inválido."}

    for exc in out_of_scope_rules:
        if _rule_matches_target(exc, cand):
            return {
                "allowed": False,
                "target": cand,
                "matched_rule": f"-{exc}",
                "reason": f"BLOQUEADO: o alvo casa com a exclusão explícita '{exc}' (exclusão vence wildcard).",
            }

    for inc in in_scope_rules:
        if _rule_matches_target(inc, cand):
            return {
                "allowed": True,
                "target": cand,
                "matched_rule": inc,
                "reason": f"AUTORIZADO: o alvo está coberto pela regra '{inc}' e não viola exclusões.",
            }

    return {
        "allowed": False,
        "target": cand,
        "matched_rule": None,
        "reason": "BLOQUEADO: o alvo não consta em nenhuma regra de inclusão do escopo (default-deny).",
    }


def diff_scopes(
    old_programs: List[Dict[str, Any]],
    new_programs: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compara dois snapshots de escopo para achar novos ativos ('First-Blood') e novas exclusões."""
    old_map = {p["id"]: p for p in old_programs}
    new_map = {p["id"]: p for p in new_programs}

    added_programs = [new_map[k]["name"] for k in sorted(new_map.keys() - old_map.keys())]
    added_assets: List[Dict[str, str]] = []
    added_exclusions: List[Dict[str, str]] = []

    for pid in sorted(new_map.keys() & old_map.keys()):
        old_in = {extract_host_or_id(x["target"]) for x in old_map[pid].get("in_scope", [])}
        new_in = {extract_host_or_id(x["target"]) for x in new_map[pid].get("in_scope", [])}
        for asset in sorted(new_in - old_in):
            if asset:
                added_assets.append({"program_id": pid, "program": new_map[pid]["name"], "asset": asset})

        old_out = {extract_host_or_id(x["target"]) for x in old_map[pid].get("out_of_scope", [])}
        new_out = {extract_host_or_id(x["target"]) for x in new_map[pid].get("out_of_scope", [])}
        for exc in sorted(new_out - old_out):
            if exc:
                added_exclusions.append({"program_id": pid, "program": new_map[pid]["name"], "excluded": exc})

    return {
        "added_programs": added_programs,
        "added_in_scope_assets": added_assets,
        "added_out_of_scope_exclusions": added_exclusions,
    }


def export_scope_files(program: Dict[str, Any], out_dir: Path) -> Dict[str, str]:
    """
    Exporta o escopo de um programa nos 3 formatos do ecossistema CyberHuntLab:
    - escopo.txt (compatível com `cwehunt -s escopo.txt`)
    - scope_chl.txt (compatível com `chl.py --scope scope_chl.txt`)
    - scope.json (compatível com `chattogitbounty` / `CWE-Cover-2.0` / `hofhunt`)
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    header = [
        f"# Programa: {program.get('name')}",
        f"# Plataforma: {program.get('platform')} | URL: {program.get('url')}",
        "# Gerado por hofhunt · Confira sempre as regras atualizadas antes de testar.",
        "",
    ]

    cwehunt_lines = list(header)
    chl_lines = list(header)

    for exc in program.get("out_of_scope", []):
        host = extract_host_or_id(exc.get("target", ""))
        if host and not host.endswith(".invalid"):
            cwehunt_lines.append(f"-{host}")
            chl_lines.append(f"!{host}")

    for inc in program.get("in_scope", []):
        host = extract_host_or_id(inc.get("target", ""))
        if host:
            cwehunt_lines.append(host)
            chl_lines.append(host)

    p_cwehunt = out_dir / "escopo.txt"
    p_chl = out_dir / "scope_chl.txt"
    p_json = out_dir / "scope.json"

    p_cwehunt.write_text("\n".join(cwehunt_lines) + "\n", encoding="utf-8")
    p_chl.write_text("\n".join(chl_lines) + "\n", encoding="utf-8")
    p_json.write_text(
        json.dumps(
            {
                "program": program.get("name"),
                "platform": program.get("platform"),
                "url": program.get("url"),
                "safe_harbor": program.get("safe_harbor"),
                "in_scope": program.get("in_scope", []),
                "out_of_scope": program.get("out_of_scope", []),
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return {
        "cwehunt_scope": str(p_cwehunt),
        "chl_scope": str(p_chl),
        "json_scope": str(p_json),
    }

"""
cli.py — Interface de Linha de Comando Unificada do hofhunt
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .apk_deeplink import ArchiveSafetyError, audit_android_target
from .js_surface import scan_js_target
from .scope_radar import (
    check_target_scope,
    export_scope_files,
    load_catalog,
    parse_scope_file,
    search_programs,
    sync_public_scopes,
)
from .state_matrix import compare_actor_hars
from .vrp_reporter import (
    GOOGLE_VRP_MATRIX,
    META_BOUNTY_GUIDELINES,
    build_discord_card,
    build_hof_html_report,
    build_hof_markdown_report,
    compute_cvss31,
    estimate_google_vrp,
    estimate_meta_bounty,
)


def _cmd_programs(args: argparse.Namespace) -> int:
    catalog = load_catalog()
    matches = search_programs(
        catalog,
        platform=args.platform,
        query=args.query,
        tag=args.tag,
        min_payout=args.min_payout,
        bounty_only=args.bounty_only,
        android_only=args.android_only,
    )
    if args.limit > 0:
        matches = matches[: args.limit]

    if args.json:
        print(json.dumps(matches, ensure_ascii=False, indent=2))
        return 0

    print(f"\n[hofhunt] {len(matches)} programa(s) encontrado(s) · Ordenado por QA Advantage Score\n")
    for p in matches:
        plat = p["platform"].upper()
        payout = f"${p['max_payout']:,}" if p.get("max_payout") else "VDP/Swag"
        tags = ", ".join(p.get("focus_tags", [])[:6])
        print(f"  [{plat}] {p['id']} — {p['name']}")
        print(f"      QA Score: {p.get('qa_advantage_score')}/100 | Teto: {payout} | Safe Harbor: {p.get('safe_harbor')}")
        print(f"      Foco: {tags}")
        print(f"      Ativos in-scope ({len(p.get('in_scope', []))}): " + ", ".join(x["target"] for x in p.get("in_scope", [])[:5]))
        if p.get("notes"):
            print(f"      Dica HoF: {p['notes']}")
        print()
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    plats = tuple(p.strip() for p in args.platforms.split(",") if p.strip())
    print(f"[hofhunt] Sincronizando escopos públicos ({', '.join(plats)})...")
    summary = sync_public_scopes(platforms=plats, timeout=args.timeout)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def _find_program_or_die(program_id: str) -> dict:
    catalog = load_catalog()
    low = program_id.lower()
    for p in catalog:
        if p["id"].lower() == low or p.get("handle", "").lower() == low:
            return p
    print(f"[x] Programa '{program_id}' não encontrado. Rode `hofhunt programs` para listar.", file=sys.stderr)
    sys.exit(1)


def _cmd_check(args: argparse.Namespace) -> int:
    if args.scope:
        inc, exc = parse_scope_file(Path(args.scope))
        label = args.scope
    elif args.program:
        prog = _find_program_or_die(args.program)
        inc = [x["target"] for x in prog.get("in_scope", [])]
        exc = [x["target"] for x in prog.get("out_of_scope", [])]
        label = prog["id"]
    else:
        print("[x] Informe `--scope <arquivo>` ou `--program <id>` (Escopo Primeiro).", file=sys.stderr)
        return 1

    res = check_target_scope(args.target, inc, exc)
    res["scope_source"] = label
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        status_tag = "[OK · AUTORIZADO]" if res["allowed"] else "[BLOQUEADO · FORA DE ESCOPO]"
        print(f"{status_tag} {res['target']} (fonte: {label})")
        print(f"  Motivo: {res['reason']}")
    return 0 if res["allowed"] else 2


def _cmd_export_scope(args: argparse.Namespace) -> int:
    prog = _find_program_or_die(args.program)
    paths = export_scope_files(prog, Path(args.out))
    print(f"[ok] Escopo de '{prog['name']}' exportado para ecossistema CyberHuntLab:")
    for k, v in paths.items():
        print(f"  - {k}: {v}")
    return 0


def _cmd_apk_audit(args: argparse.Namespace) -> int:
    try:
        res = audit_android_target(Path(args.path))
    except ArchiveSafetyError as exc:
        print(f"[SEGURANÇA · ARQUIVO BLOQUEADO] {exc}", file=sys.stderr)
        return 3
    except (FileNotFoundError, ValueError) as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 1

    if args.scope:
        inc, exc = parse_scope_file(Path(args.scope))
        sc = check_target_scope(res["package"], inc, exc)
        if not sc["allowed"] and res["package"] != "unknown.package":
            print(f"[BLOQUEADO] Package `{res['package']}` fora do escopo informado: {sc['reason']}", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    print(f"\n[hofhunt apk-audit] Pacote: {res['package']} · Modo: {res['mode']}")
    print(f"  Deep Links mapeados: {len(res['deeplinks'])} | Candidatos: {len(res['findings'])}\n")
    for dl in res["deeplinks"]:
        print(f"  [DEEPLINK] {dl['uri']} -> {dl['component']} (browsable={dl['browsable']}, autoVerify={dl['auto_verify']})")
    if res["deeplinks"]:
        print()
    for f in res["findings"]:
        print(f"  [{f['severity'].upper()} · {f['state']}] {f['title']} ({f['cwe']})")
        print(f"      Por quê: {f['why']}")
        print(f"      Validação segura: {f['safe_validation']}\n")
    return 0


def _cmd_state_diff(args: argparse.Namespace) -> int:
    inc, exc = (None, None)
    if args.scope:
        inc, exc = parse_scope_file(Path(args.scope))
    canaries = [c.strip() for c in (args.canary or "").split(",") if c.strip()]
    res = compare_actor_hars(
        owner_har=Path(args.owner),
        other_har=Path(args.other),
        blocked_har=Path(args.blocked) if args.blocked else None,
        owner_canaries=canaries,
        allowed_scope_in=inc,
        allowed_scope_out=exc,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    print(
        f"\n[hofhunt state-diff] Operações Conta A: {res['owner_operations']} | "
        f"Comparadas: {res['compared_operations']} | Ignoradas fora do escopo: {res['skipped_out_of_scope']}"
    )
    print(f"  Candidatos de lógica/privacidade encontrados: {len(res['findings'])}\n")
    for f in res["findings"]:
        print(f"  [{f['severity'].upper()} · {f['state']}] {f['title']} ({f['cwe']})")
        print(f"      Por quê: {f['why']}")
        print(f"      HoF ROI: {f['vrp_relevance']}")
        print(f"      Validação segura: {f['safe_validation']}\n")
    return 0


def _cmd_js_surface(args: argparse.Namespace) -> int:
    res = scan_js_target(Path(args.path))
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    print(
        f"\n[hofhunt js-surface] Arquivos lidos: {res['scanned_files']} | "
        f"✓ {res['discarded_false_positives']} falso(s) positivo(s) descartado(s) (origin estrita)"
    )
    if res["graphql_operations"]:
        print(f"  GraphQL doc_id/ops descobertos ({len(res['graphql_operations'])}): {', '.join(res['graphql_operations'][:10])}")
    if res["google_rpcids"]:
        print(f"  Google batchexecute rpcids ({len(res['google_rpcids'])}): {', '.join(res['google_rpcids'][:10])}")
    print()
    for f in res["findings"]:
        print(f"  [{f['severity'].upper()} · {f['state']}] {f['title']} ({f['cwe']})")
        print(f"      Trecho: {f['snippet']}")
        print(f"      Por quê: {f['why']}\n")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    g_est = estimate_google_vrp(args.google_category, args.google_tier) if args.google_category else None
    m_est = estimate_meta_bounty(args.meta_category, args.interaction, args.league) if args.meta_category else None
    steps = [s.strip() for s in args.steps.split("|") if s.strip()] or [
        "Autenticar Conta de Teste A (proprietária) e criar recurso privado com marcador único.",
        "Autenticar Conta de Teste B (secundária isolada) e reproduzir a requisição dentro do escopo autorizado.",
        "Comparar status HTTP e campos retornados comprovando quebra da barreira de autorização.",
    ]
    md = build_hof_markdown_report(
        title=args.title,
        target_platform=args.platform,
        asset=args.asset,
        cwe=args.cwe,
        cvss_vector=args.cvss,
        summary=args.summary,
        steps=steps,
        expected_vs_actual={"expected": args.expected, "actual": args.actual},
        impact=args.impact,
        remediation=args.remediation,
        google_est=g_est,
        meta_est=m_est,
    )
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md, encoding="utf-8")
        print(f"[ok] Relatório Markdown salvo em: {out_p}")
        if args.html_out:
            cvss_info = compute_cvss31(args.cvss)
            html_doc = build_hof_html_report(
                args.title,
                [{"severity": cvss_info["severity"].lower(), "state": "reproduzivel", "title": args.title, "why": args.summary, "cwe": args.cwe}],
                cvss_info,
            )
            Path(args.html_out).write_text(html_doc, encoding="utf-8")
            print(f"[ok] Relatório HTML salvo em: {args.html_out}")
        if args.discord_out:
            dcard = build_discord_card(
                title=args.title,
                target_platform=args.platform,
                asset=args.asset,
                cwe=args.cwe,
                cvss_vector=args.cvss,
                summary=args.summary,
                google_est=g_est,
                meta_est=m_est,
            )
            Path(args.discord_out).write_text(dcard, encoding="utf-8")
            print(f"[ok] Card Markdown p/ Discord salvo localmente em: {args.discord_out}")
    else:
        print(md)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hofhunt",
        description="hofhunt — Suíte Hall of Fame para Google VRP, Meta Bug Bounty, HackerOne e Bugcrowd (CyberHuntLab)",
    )
    p.add_argument("--version", action="version", version=f"hofhunt {__version__}")
    sub = p.add_subparsers(dest="command")

    # programs
    sp_prog = sub.add_parser("programs", help="Pesquisa e ranqueia programas (Google VRP, Meta, HackerOne, Bugcrowd)")
    sp_prog.add_argument("-p", "--platform", choices=["google_vrp", "meta_bounty", "hackerone", "bugcrowd"])
    sp_prog.add_argument("-q", "--query", help="Texto livre (ex.: graphql, android, shopify, gemini)")
    sp_prog.add_argument("-t", "--tag", help="Filtro por tag/superfície (ex.: bola, deeplink, graphql, ai-agents)")
    sp_prog.add_argument("--min-payout", type=int, default=0)
    sp_prog.add_argument("--bounty-only", action="store_true")
    sp_prog.add_argument("--android-only", action="store_true")
    sp_prog.add_argument("--limit", type=int, default=20)
    sp_prog.add_argument("--json", action="store_true")
    sp_prog.set_defaults(func=_cmd_programs)

    # sync
    sp_sync = sub.add_parser("sync", help="Sincroniza dumps públicos atualizados de HackerOne e Bugcrowd + calcula diff")
    sp_sync.add_argument("--platforms", default="bugcrowd,hackerone")
    sp_sync.add_argument("--timeout", type=int, default=25)
    sp_sync.set_defaults(func=_cmd_sync)

    # check
    sp_chk = sub.add_parser("check", help="Trava de escopo determinística (exclusões vencem wildcards)")
    sp_chk.add_argument("target", help="URL, domínio, IP ou package Android a validar")
    sp_chk.add_argument("-s", "--scope", help="Arquivo escopo.txt ou scope.json")
    sp_chk.add_argument("-p", "--program", help="ID ou handle do programa no catálogo")
    sp_chk.add_argument("--json", action="store_true")
    sp_chk.set_defaults(func=_cmd_check)

    # export-scope
    sp_exp = sub.add_parser("export-scope", help="Exporta escopo para cwehunt (escopo.txt), chl e chattogitbounty")
    sp_exp.add_argument("program", help="ID ou handle do programa (ex.: meta-bug-bounty, google-vrp, shopify)")
    sp_exp.add_argument("-o", "--out", default="escopos_exportados", help="Diretório de saída")
    sp_exp.set_defaults(func=_cmd_export_scope)

    # apk-audit
    sp_apk = sub.add_parser("apk-audit", help="Auditoria estática de AndroidManifest.xml, pasta apktool ou .apk")
    sp_apk.add_argument("path", help="Caminho para AndroidManifest.xml, pasta descompilada ou .apk")
    sp_apk.add_argument("-s", "--scope", help="Arquivo de escopo opcional para validar o package name")
    sp_apk.add_argument("--json", action="store_true")
    sp_apk.set_defaults(func=_cmd_apk_audit)

    # state-diff
    sp_diff = sub.add_parser("state-diff", help="Matriz diferencial offline de HAR (REST, Meta GraphQL doc_id e Google RPC)")
    sp_diff.add_argument("--owner", required=True, help="HAR gravado na Conta de Teste A (proprietária)")
    sp_diff.add_argument("--other", required=True, help="HAR gravado na Conta de Teste B (secundária)")
    sp_diff.add_argument("--blocked", help="HAR opcional de conta bloqueada ou sessão anônima")
    sp_diff.add_argument("--canary", help="Valores privados exclusivos da Conta A separados por vírgula")
    sp_diff.add_argument("-s", "--scope", help="Arquivo de escopo para filtrar hosts")
    sp_diff.add_argument("--json", action="store_true")
    sp_diff.set_defaults(func=_cmd_state_diff)

    # js-surface
    sp_js = sub.add_parser("js-surface", help="Mapeia postMessage sem origin, OAuth redirects, GraphQL doc_id e rpcids")
    sp_js.add_argument("path", help="Arquivo .js/.ts/.html ou diretório de bundles")
    sp_js.add_argument("--json", action="store_true")
    sp_js.set_defaults(func=_cmd_js_surface)

    # report
    sp_rep = sub.add_parser("report", help="Gera relatório nível Hall of Fame + calcula CVSS 3.1 e recompensa Google/Meta")
    sp_rep.add_argument("--title", required=True)
    sp_rep.add_argument("--platform", default="Google VRP / Meta Bug Bounty")
    sp_rep.add_argument("--asset", required=True)
    sp_rep.add_argument("--cwe", default="CWE-639")
    sp_rep.add_argument("--cvss", default="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N")
    sp_rep.add_argument("--summary", default="Quebra de isolamento de autorização entre contas de teste isoladas.")
    sp_rep.add_argument("--steps", default="", help="Passos separados por '|'")
    sp_rep.add_argument("--expected", default="A requisição da Conta B deve retornar 403 Forbidden sem expor dados de A.")
    sp_rep.add_argument("--actual", default="A API retorna HTTP 200 contendo campos privados pertencentes à Conta A.")
    sp_rep.add_argument("--impact", default="Acesso não autorizado a dados privados sem interação da vítima (0-click).")
    sp_rep.add_argument("--remediation", default="Validar vínculo de propriedade do objeto no servidor antes de serializar a resposta.")
    sp_rep.add_argument("--google-category", choices=sorted(GOOGLE_VRP_MATRIX.keys()))
    sp_rep.add_argument("--google-tier", choices=["T0", "T1", "T2", "T3a", "T3b"], default="T1")
    sp_rep.add_argument("--meta-category", choices=sorted(META_BOUNTY_GUIDELINES.keys()))
    sp_rep.add_argument("--interaction", choices=["zero_click", "one_click", "multi_click"], default="zero_click")
    sp_rep.add_argument("--league", choices=["none", "bronze", "silver", "gold", "platinum", "diamond"], default="none")
    sp_rep.add_argument("-o", "--out", help="Salvar Markdown em arquivo")
    sp_rep.add_argument("--html-out", help="Salvar também relatório HTML autônomo")
    sp_rep.add_argument("--discord-out", help="Salvar card resumido em Markdown para notas privadas no Discord")
    sp_rep.set_defaults(func=_cmd_report)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return int(args.func(args))

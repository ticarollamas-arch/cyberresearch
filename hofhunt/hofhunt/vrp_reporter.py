"""
vrp_reporter.py — Calculadora CVSS v3.1 + Estimador Google VRP / Meta HackerPlus + Gerador de Relatórios
Gera relatórios estruturados (Markdown, JSON e HTML inline autônomo na paleta GitHub Primer).
"""
from __future__ import annotations

import html
import json
import math
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# Matriz oficial de referência Google VRP (USD) por Categoria x Domain Tier
GOOGLE_VRP_MATRIX: Dict[str, Dict[str, float]] = {
    "S0_RCE": {"T0": 101010, "T1": 101010, "T2": 75000, "T3a": 10000, "T3b": 5000},
    "S2a_LOGIC_CRITICAL": {"T0": 50000, "T1": 50000, "T2": 31337, "T3a": 5000, "T3b": 500},
    "S2b_LOGIC_HIGH": {"T0": 31337, "T1": 31337, "T2": 13337, "T3a": 2500, "T3b": 500},
    "S2c_LOGIC_MODERATE": {"T0": 7500, "T1": 5000, "T2": 3133.7, "T3a": 500, "T3b": 200},
    "C0_CLIENT_EXEC_XSS": {"T0": 20000, "T1": 15000, "T2": 10000, "T3a": 500, "T3b": 200},
    "C1a_STATE_CRITICAL": {"T0": 15000, "T1": 13337, "T2": 7500, "T3a": 500, "T3b": 200},
    "C1b_STATE_HIGH": {"T0": 5000, "T1": 5000, "T2": 3133.7, "T3a": 200, "T3b": 100},
    "AI_ROGUE_ACTION": {"T0": 20000, "T1": 15000, "T2": 10000, "T3a": 2500, "T3b": 500},
    "AI_DATA_EXFIL": {"T0": 15000, "T1": 10000, "T2": 7500, "T3a": 1500, "T3b": 500},
    "MOBILE_TIER1_CRITICAL": {"T0": 300000, "T1": 100000, "T2": 30000, "T3a": 5000, "T3b": 1000},
}

# Diretrizes públicas Meta Bug Bounty (máximos de referência por categoria em USD)
META_BOUNTY_GUIDELINES: Dict[str, int] = {
    "mobile_rce_or_whatsapp_tee": 300000,
    "deeplink_intent_ato": 130000,
    "account_takeover": 130000,
    "meta_ai_private_content": 130000,
    "business_or_page_takeover": 50000,
    "ssrf_internal_read": 40000,
    "2fa_bypass": 20000,
    "contact_deanonymization": 10000,
    "page_admin_disclosure": 5000,
    "qualified_baseline": 500,
}

HACKERPLUS_BONUS: Dict[str, float] = {
    "none": 0.0,
    "bronze": 0.05,
    "silver": 0.10,
    "gold": 0.15,
    "platinum": 0.20,
    "diamond": 0.30,
}


def _roundup_cvss(val: float) -> float:
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def compute_cvss31(vector: str) -> Dict[str, Any]:
    """Calcula pontuação e severidade oficial CVSS v3.1 a partir do vetor textual."""
    weights = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
        "AC": {"L": 0.77, "H": 0.44},
        "UI": {"N": 0.85, "R": 0.62},
        "C": {"N": 0.0, "L": 0.22, "H": 0.56},
        "I": {"N": 0.0, "L": 0.22, "H": 0.56},
        "A": {"N": 0.0, "L": 0.22, "H": 0.56},
    }
    pr_unchanged = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_changed = {"N": 0.85, "L": 0.68, "H": 0.50}

    clean = vector.strip()
    if clean.startswith("CVSS:3.1/") or clean.startswith("CVSS:3.0/"):
        clean = clean.split("/", 1)[1]
    parts = dict(item.split(":", 1) for item in clean.split("/") if ":" in item)

    scope = parts.get("S", "U")
    av = weights["AV"][parts.get("AV", "N")]
    ac = weights["AC"][parts.get("AC", "L")]
    pr = (pr_changed if scope == "C" else pr_unchanged)[parts.get("PR", "L")]
    ui = weights["UI"][parts.get("UI", "N")]
    c = weights["C"][parts.get("C", "H")]
    i = weights["I"][parts.get("I", "L")]
    a = weights["A"][parts.get("A", "N")]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        score = 0.0
    elif scope == "U":
        score = _roundup_cvss(min(impact + exploitability, 10.0))
    else:
        score = _roundup_cvss(min(1.08 * (impact + exploitability), 10.0))

    severity = (
        "NONE" if score == 0.0
        else "LOW" if score < 4.0
        else "MEDIUM" if score < 7.0
        else "HIGH" if score < 9.0
        else "CRITICAL"
    )
    vrt_priority = (
        "P1" if score >= 9.0
        else "P2" if score >= 7.0
        else "P3" if score >= 4.0
        else "P4" if score > 0
        else "P5"
    )
    return {
        "vector": f"CVSS:3.1/AV:{parts.get('AV','N')}/AC:{parts.get('AC','L')}/PR:{parts.get('PR','L')}/UI:{parts.get('UI','N')}/S:{scope}/C:{parts.get('C','H')}/I:{parts.get('I','L')}/A:{parts.get('A','N')}",
        "score": score,
        "severity": severity,
        "bugcrowd_vrt": vrt_priority,
    }


def estimate_google_vrp(category: str, tier: str = "T1", high_quality_report: bool = True) -> Dict[str, Any]:
    cat_map = GOOGLE_VRP_MATRIX.get(category) or GOOGLE_VRP_MATRIX["S2b_LOGIC_HIGH"]
    base = float(cat_map.get(tier, cat_map["T2"]))
    # Relatórios excepcionais com root-cause + patch/teste isolado podem receber multiplicador de qualidade
    quality_note = "Relatório com PoC mínimo isolado + causa-raiz evita reduções de triagem." if high_quality_report else "Adicione PoC isolado para evitar redução."
    return {
        "program": "Google VRP (bughunters.google.com)",
        "category": category,
        "domain_tier": tier,
        "estimated_usd": base,
        "note": quality_note,
    }


def estimate_meta_bounty(
    category: str,
    interaction: str = "zero_click",
    league: str = "none",
) -> Dict[str, Any]:
    max_cap = float(META_BOUNTY_GUIDELINES.get(category, 5000))
    interaction_factor = {
        "zero_click": 1.0,
        "one_click": 0.55,
        "multi_click": 0.25,
    }.get(interaction, 0.55)
    base_est = max(500.0, round(max_cap * interaction_factor, 2))
    bonus_pct = HACKERPLUS_BONUS.get(league.lower(), 0.0)
    total_est = round(base_est * (1.0 + bonus_pct), 2)
    return {
        "program": "Meta Bug Bounty (bugbounty.meta.com)",
        "category": category,
        "interaction": interaction,
        "hackerplus_league": league,
        "base_estimated_usd": base_est,
        "with_bonus_usd": total_est,
        "max_category_cap_usd": max_cap,
    }


def build_hof_markdown_report(
    title: str,
    target_platform: str,
    asset: str,
    cwe: str,
    cvss_vector: str,
    summary: str,
    steps: List[str],
    expected_vs_actual: Dict[str, str],
    impact: str,
    remediation: str,
    google_est: Optional[Dict[str, Any]] = None,
    meta_est: Optional[Dict[str, Any]] = None,
) -> str:
    """Gera relatório em Markdown pronto para colar no Google Bug Hunters, Meta, HackerOne ou Bugcrowd."""
    cvss = compute_cvss31(cvss_vector)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    steps_md = "\n".join(f"{i}. {s}" for i, s in enumerate(steps, start=1))

    est_block = ""
    if google_est:
        est_block += (
            f"- **Estimativa Google VRP:** `${google_est['estimated_usd']:,.2f} USD` "
            f"(`{google_est['category']}` · Tier `{google_est['domain_tier']}`)\n"
        )
    if meta_est:
        est_block += (
            f"- **Estimativa Meta Bug Bounty:** `${meta_est['with_bonus_usd']:,.2f} USD` "
            f"(Base `${meta_est['base_estimated_usd']:,.2f}` · Teto da categoria `${meta_est['max_category_cap_usd']:,.0f}` · League `{meta_est['hackerplus_league']}`)\n"
        )

    return f"""# [{cvss['severity']} · {cvss['bugcrowd_vrt']}] {title}

- **Plataforma Alvo:** {target_platform}
- **Ativo em Escopo:** `{asset}`
- **Classificação:** `{cwe}` · **CVSS v3.1:** `{cvss['score']} ({cvss['severity']})` — `{cvss['vector']}`
- **Data da Triagem Local:** {now}
- **Isolamento Ético:** Testado exclusivamente entre contas próprias de pesquisa (zero interação com usuários reais).
{est_block}
---

## 1. Resumo Executivo (Root Cause & Impacto Direto)

{summary}

## 2. Pré-condições & Ambiente de Teste

- Conta de Teste A (Proprietária / Vítima isolada): controlada pela pesquisadora
- Conta de Teste B (Atacante / Papel secundário isolado): controlada pela pesquisadora
- Escopo conferido antes do teste via `hofhunt check` (`AUTORIZADO`)

## 3. Passos Determinísticos de Reprodução (Evidence Before Alarm)

{steps_md}

## 4. Comportamento Esperado vs. Observado (QA Verification)

| Critério | Detalhe |
|---|---|
| **Esperado** | {expected_vs_actual.get('expected', 'A API/componente deve recusar acesso cruzado com HTTP 403/404 e não retornar dados da Conta A.')} |
| **Observado** | {expected_vs_actual.get('actual', 'A operação retorna HTTP 200 com dados/mutação sobre o recurso pertencente à Conta A.')} |

## 5. Impacto Máximo Alcançável (Maximum Achievable Impact)

{impact}

## 6. Recomendação de Correção (Remediation)

{remediation}

---
*Gerado localmente por `hofhunt` · CyberHuntLab (Ana Caroline Lamas)*
"""


def build_discord_card(
    title: str,
    target_platform: str,
    asset: str,
    cwe: str,
    cvss_vector: str,
    summary: str,
    google_est: Optional[Dict[str, Any]] = None,
    meta_est: Optional[Dict[str, Any]] = None,
) -> str:
    """Gera card compacto em Markdown para anotações privadas de estudo/equipe no Discord (100% local, sem webhook)."""
    cvss = compute_cvss31(cvss_vector)
    est_line = ""
    if google_est:
        est_line += f"\n> **Estimativa Google VRP:** `${google_est['estimated_usd']:,.2f}` (`{google_est['category']}` · `{google_est['domain_tier']}`)"
    if meta_est:
        est_line += f"\n> **Estimativa Meta Bounty:** `${meta_est['with_bonus_usd']:,.2f}` (Liga `{meta_est['hackerplus_league']}`)"
    return (
        f"### 🛡️ [HofHuntBounty · {cvss['severity']} · {cvss['bugcrowd_vrt']}] {title}\n"
        f"> **Plataforma:** {target_platform} | **Ativo:** `{asset}`\n"
        f"> **CWE:** `{cwe}` | **CVSS v3.1:** `{cvss['score']}` (`{cvss['vector']}`)"
        f"{est_line}\n"
        f"**Resumo Técnico:** {summary}\n"
        f"*Gerado localmente via `hofhunt` · CyberHuntLab (sem envio externo)*\n"
    )



def build_hof_html_report(markdown_title: str, findings: List[Dict[str, Any]], cvss_info: Dict[str, Any]) -> str:
    """Gera relatório HTML 100% autônomo na paleta oficial GitHub Primer Dark."""
    rows = []
    for f in findings:
        sev = str(f.get("severity", "info")).upper()
        badge_color = {
            "CRITICAL": "#f85149",
            "HIGH": "#f78166",
            "MEDIUM": "#d29922",
            "LOW": "#58a6ff",
        }.get(sev, "#8b949e")
        rows.append(
            f"""<tr>
              <td><span class="badge" style="border-color:{badge_color};color:{badge_color}">{html.escape(sev)}</span></td>
              <td><code>{html.escape(str(f.get('state', 'hipotese')))}</code></td>
              <td><strong>{html.escape(str(f.get('title', '')))}</strong><br><small>{html.escape(str(f.get('why', '')))}</small></td>
              <td><code>{html.escape(str(f.get('cwe', 'N/A')))}</code></td>
            </tr>"""
        )
    rows_html = "\n".join(rows) or '<tr><td colspan="4">Nenhum candidato registrado.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<title>{html.escape(markdown_title)} — hofhunt</title>
<style>
  :root {{
    --bg: #0d1117; --card: #161b22; --border: #30363d;
    --fg: #f0f6fc; --muted: #8b949e; --blue: #58a6ff; --green: #3fb950; --purple: #a371f7;
  }}
  body {{ background: var(--bg); color: var(--fg); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; margin: 0; padding: 32px; }}
  .wrap {{ max-width: 1040px; margin: 0 auto; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 20px 24px; margin-bottom: 20px; }}
  h1 {{ margin: 0 0 8px; font-size: 24px; }}
  .sub {{ color: var(--muted); font-size: 14px; }}
  .badge {{ display: inline-block; padding: 2px 10px; border-radius: 999px; border: 1px solid var(--border); font-size: 12px; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; }}
  th, td {{ text-align: left; padding: 12px; border-bottom: 1px solid var(--border); vertical-align: top; font-size: 14px; }}
  th {{ color: var(--muted); font-weight: 600; }}
  small {{ color: var(--muted); }}
  code {{ background: #010409; padding: 2px 6px; border-radius: 6px; border: 1px solid #21262d; color: var(--blue); font-size: 12px; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>{html.escape(markdown_title)}</h1>
      <div class="sub">CVSS v3.1: <code>{cvss_info['score']} ({cvss_info['severity']})</code> · Bugcrowd VRT: <code>{cvss_info['bugcrowd_vrt']}</code> · CyberHuntLab</div>
    </div>
    <div class="card">
      <table>
        <thead><tr><th>Severidade</th><th>Estado</th><th>Achado / Raciocínio</th><th>CWE</th></tr></thead>
        <tbody>{rows_html}</tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""

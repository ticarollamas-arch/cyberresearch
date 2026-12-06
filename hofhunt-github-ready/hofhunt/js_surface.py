"""
js_surface.py — Mapeador Estático de Superfície Client-Side (postMessage, OAuth, GraphQL doc_id, Google RPC & IA)
Com descarte explícito de falsos positivos quando há verificação estrita de `event.origin`.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List

MSG_LISTENER_RE = re.compile(
    r"addEventListener\s*\(\s*[\"']message[\"']\s*,\s*([^)]{1,120})",
    re.IGNORECASE,
)
STRICT_ORIGIN_RE = re.compile(
    r"\.\s*origin\s*(?:===|!==|==|!=)\s*[\"']https://[a-z0-9.-]+[\"']|allowedOrigins\.(?:includes|has)\s*\(",
    re.IGNORECASE,
)
WEAK_ORIGIN_RE = re.compile(
    r"\.\s*origin\.(?:indexOf|includes|endsWith|match)\s*\(",
    re.IGNORECASE,
)
WILDCARD_POSTMSG_RE = re.compile(
    r"\.postMessage\s*\([^,\n]+,\s*[\"']\*[\"']\s*\)",
    re.IGNORECASE,
)
OAUTH_SINK_RE = re.compile(
    r"(?:redirect_uri|return_to|continue_url|RelayState)\s*[:=]\s*[^;\n]{3,120}",
    re.IGNORECASE,
)
GRAPHQL_DOCID_RE = re.compile(
    r"(?:doc_id|queryID|operationName)\s*[:=]\s*[\"']([A-Za-z0-9_]{4,64})[\"']",
)
GOOGLE_RPC_RE = re.compile(
    r"rpcids\s*[=:]\s*[\"']?([A-Za-z0-9]{4,12})[\"']?",
)
AI_TOOL_SINK_RE = re.compile(
    r"(?:dangerouslySetInnerHTML|marked\.parse|renderMarkdown|tool_calls|mcpServerUrl)\b",
)


def scan_js_text(content: str, file_label: str) -> Dict[str, Any]:
    lines = content.splitlines()
    findings: List[Dict[str, Any]] = []
    discarded_fp = 0
    graphql_ops: List[str] = []
    google_rpcs: List[str] = []

    for idx, line in enumerate(lines, start=1):
        # Extrai catálogo passivo de GraphQL e RPCs
        for m in GRAPHQL_DOCID_RE.finditer(line):
            val = m.group(1)
            if val not in graphql_ops:
                graphql_ops.append(val)
        for m in GOOGLE_RPC_RE.finditer(line):
            val = m.group(1)
            if val not in google_rpcs:
                google_rpcs.append(val)

        # 1) Listener postMessage com janela de contexto de 12 linhas
        if MSG_LISTENER_RE.search(line):
            window = "\n".join(lines[max(0, idx - 1): min(len(lines), idx + 12)])
            if STRICT_ORIGIN_RE.search(window):
                discarded_fp += 1
            elif WEAK_ORIGIN_RE.search(window):
                findings.append({
                    "id": "JS-POSTMESSAGE-WEAK-ORIGIN",
                    "state": "candidato_alta_prioridade",
                    "severity": "high",
                    "cwe": "CWE-346",
                    "location": f"{file_label}:{idx}",
                    "snippet": line.strip()[:160],
                    "title": f"Validação frágil de `event.origin` (indexOf/includes/regex) em {file_label}:{idx}",
                    "why": "Checagens parciais como `origin.indexOf('trusted.com')` costumam aceitar `https://trusted.com.evil.example` ou `https://eviltrusted.com`.",
                    "vrp_relevance": "Classe clássica de XSS/Account Takeover client-side no Google VRP (C0: até $20.000) e Meta.",
                })
            else:
                findings.append({
                    "id": "JS-POSTMESSAGE-NO-ORIGIN",
                    "state": "candidato_alta_prioridade",
                    "severity": "high",
                    "cwe": "CWE-346",
                    "location": f"{file_label}:{idx}",
                    "snippet": line.strip()[:160],
                    "title": f"Listener `postMessage` sem validação visível de `event.origin` em {file_label}:{idx}",
                    "why": "Nenhuma igualdade estrita de `origin` foi encontrada nas 12 linhas seguintes ao `addEventListener('message')`.",
                    "vrp_relevance": "Se o handler passar `event.data` para `eval`, `innerHTML`, `location.href` ou retornar tokens, gera impacto direto.",
                })

        # 2) postMessage com targetOrigin="*"
        if WILDCARD_POSTMSG_RE.search(line):
            findings.append({
                "id": "JS-POSTMESSAGE-WILDCARD-TARGET",
                "state": "hipotese",
                "severity": "medium",
                "cwe": "CWE-200",
                "location": f"{file_label}:{idx}",
                "snippet": line.strip()[:160],
                "title": f"`postMessage(..., '*')` pode vazar estado/tokens para janelas externas em {file_label}:{idx}",
                "why": "Enviar mensagens com `targetOrigin='*'` entrega o payload a qualquer iframe/janela pai independente da origem.",
                "vrp_relevance": "Crítico quando o payload contém `access_token`, `code`, `csrf` ou PII do usuário logado.",
            })

        # 3) Fluxos OAuth / Redirect
        if OAUTH_SINK_RE.search(line) and ("location" in line or "searchParams" in line or "window" in line):
            findings.append({
                "id": "JS-OAUTH-REDIRECT-SINK",
                "state": "suspeita",
                "severity": "medium",
                "cwe": "CWE-601",
                "location": f"{file_label}:{idx}",
                "snippet": line.strip()[:160],
                "title": f"Manipulação client-side de `redirect_uri`/`continue_url` em {file_label}:{idx}",
                "why": "Parâmetro de redirecionamento lido/montado no cliente; revise se permite roubo de `code`/token via Open Redirect + OAuth.",
                "vrp_relevance": "Cadeia Open Redirect -> OAuth ATO chega a $31.337+ no Google e $130.000 na Meta.",
            })

        # 4) Sinks de IA / Markdown / Tool-Calling (Google AI VRP & Meta AI)
        if AI_TOOL_SINK_RE.search(line):
            findings.append({
                "id": "JS-AI-OR-DOM-SINK",
                "state": "suspeita",
                "severity": "low",
                "cwe": "CWE-79",
                "location": f"{file_label}:{idx}",
                "snippet": line.strip()[:160],
                "title": f"Sink de renderização/ferramenta IA detectado em {file_label}:{idx}",
                "why": "Verifique se saídas de LLM/Markdown permitem injeção de imagem externa `![](https://...)` exfiltrando contexto privado.",
                "vrp_relevance": "No Google AI VRP e Meta AI, exfiltração zero-click via renderização Markdown/ferramentas paga de $10.000 a $50.000+.",
            })

    return {
        "findings": findings,
        "discarded_false_positives": discarded_fp,
        "graphql_operations": graphql_ops,
        "google_rpcids": google_rpcs,
    }


def scan_js_target(target_path: Path) -> Dict[str, Any]:
    if not target_path.exists():
        raise FileNotFoundError(f"Caminho JS/HTML não encontrado: {target_path}")

    files_to_scan: List[Path] = []
    if target_path.is_file():
        files_to_scan.append(target_path)
    else:
        for root_dir, _, fnames in os.walk(target_path):
            for f in fnames:
                if f.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html")):
                    files_to_scan.append(Path(root_dir) / f)

    agg_findings: List[Dict[str, Any]] = []
    total_fp = 0
    all_gql: List[str] = []
    all_rpc: List[str] = []

    for fp in sorted(files_to_scan):
        try:
            if fp.stat().st_size > 12 * 1024 * 1024:
                continue
            txt = fp.read_text(encoding="utf-8", errors="replace")
            label = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            res = scan_js_text(txt, label)
            agg_findings.extend(res["findings"])
            total_fp += res["discarded_false_positives"]
            for g in res["graphql_operations"]:
                if g not in all_gql:
                    all_gql.append(g)
            for r in res["google_rpcids"]:
                if r not in all_rpc:
                    all_rpc.append(r)
        except OSError:
            continue

    return {
        "scanned_files": len(files_to_scan),
        "discarded_false_positives": total_fp,
        "graphql_operations": all_gql,
        "google_rpcids": all_rpc,
        "findings": agg_findings,
    }

"""
state_matrix.py — Matriz Diferencial Offline de Estado, Privacidade, GraphQL (doc_id) e Google RPC (batchexecute)
100% Offline (zero requisições de rede) · Opera apenas sobre arquivos .har gravados com suas próprias contas de teste.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
NUM_ID_RE = re.compile(r"^\d{2,}$")
ERROR_MARKERS = (
    "permission_denied",
    "unauthorized",
    "forbidden",
    "not authorized",
    "access denied",
    "unauthenticated",
    "viewer cannot",
    "insufficient permissions",
)


def _normalize_rest_path(path: str) -> Tuple[str, List[str]]:
    parts = [p for p in path.split("/") if p]
    norm_parts: List[str] = []
    extracted_ids: List[str] = []
    for p in parts:
        if NUM_ID_RE.match(p) or UUID_RE.match(p):
            norm_parts.append("{id}")
            extracted_ids.append(p)
        else:
            norm_parts.append(p)
    return "/" + "/".join(norm_parts), extracted_ids


def _parse_form_or_json(post_text: str, mime: str) -> Dict[str, Any]:
    if not post_text:
        return {}
    stripped = post_text.strip()
    if "json" in mime.lower() or stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            return parsed if isinstance(parsed, dict) else {"_list": parsed}
        except ValueError:
            pass
    # Form URL-encoded (padrão Meta /api/graphql/ e Google batchexecute f.req)
    qs = urllib.parse.parse_qs(post_text, keep_blank_values=True)
    return {k: v[0] if len(v) == 1 else v for k, v in qs.items()}


def fingerprint_har_entry(entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extrai assinatura lógica (GraphQL doc_id/op, Google batchexecute rpcids ou REST normalizado)."""
    req = entry.get("request") or {}
    resp = entry.get("response") or {}
    method = (req.get("method") or "GET").upper()
    url = req.get("url") or ""
    if not url or method == "OPTIONS":
        return None

    parsed_url = urllib.parse.urlparse(url)
    host = (parsed_url.hostname or "").lower()
    path = parsed_url.path or "/"
    # Ignora assets estáticos comuns
    if path.endswith((".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".woff2", ".ico")):
        return None

    query_params = urllib.parse.parse_qs(parsed_url.query)
    post_data = req.get("postData") or {}
    post_text = post_data.get("text") or ""
    mime = post_data.get("mimeType") or ""
    body_map = _parse_form_or_json(post_text, mime)

    protocol = "rest"
    op_key = ""
    object_ids: List[str] = []
    is_mutation = method in ("POST", "PUT", "PATCH", "DELETE")

    # 1) Detecção Meta / Relay / Apollo GraphQL
    if "graphql" in path.lower() or "doc_id" in body_map or "operationName" in body_map:
        protocol = "graphql"
        friendly = (
            body_map.get("fb_api_req_friendly_name")
            or body_map.get("operationName")
            or query_params.get("operationName", [None])[0]
        )
        doc_id = body_map.get("doc_id") or body_map.get("query_id") or ""
        label = f"{friendly}:{doc_id}" if (friendly and doc_id) else (friendly or doc_id or "anonymous_graphql")
        op_key = f"GRAPHQL|{host}|{label}"
        raw_vars = body_map.get("variables")
        if isinstance(raw_vars, str):
            try:
                raw_vars = json.loads(raw_vars)
            except ValueError:
                raw_vars = {}
        if isinstance(raw_vars, dict):
            for k, v in raw_vars.items():
                if isinstance(v, (str, int)) and ("id" in k.lower() or "user" in k.lower() or "account" in k.lower()):
                    object_ids.append(str(v))
        query_str = str(body_map.get("query") or "")
        is_mutation = (
            "mutation" in str(friendly or "").lower()
            or query_str.lstrip().startswith("mutation")
            or "update" in str(friendly or "").lower()
            or "delete" in str(friendly or "").lower()
            or "create" in str(friendly or "").lower()
        )

    # 2) Detecção Google batchexecute / RPC
    elif "batchexecute" in path.lower() or "rpcids" in query_params:
        protocol = "google_rpc"
        rpcids = ",".join(sorted(query_params.get("rpcids", ["unknown_rpc"])))
        op_key = f"GOOGLE_RPC|{host}|{rpcids}"
        freq = str(body_map.get("f.req") or "")
        object_ids.extend(re.findall(r"\b[A-Za-z0-9_-]{16,44}\b", freq)[:5])
        is_mutation = True

    # 3) REST padrão
    else:
        norm_path, extracted = _normalize_rest_path(path)
        object_ids.extend(extracted)
        op_key = f"REST|{host}|{method}|{norm_path}"

    resp_content = (resp.get("content") or {}).get("text") or ""
    status = int(resp.get("status") or 0)
    json_keys = _extract_json_keys(resp_content)
    has_error_envelope = _detect_error_envelope(status, resp_content)

    return {
        "op_key": op_key,
        "protocol": protocol,
        "host": host,
        "method": method,
        "url": url,
        "status": status,
        "is_mutation": is_mutation,
        "object_ids": object_ids,
        "response_text": resp_content,
        "response_len": len(resp_content),
        "json_keys": json_keys,
        "has_error": has_error_envelope,
    }


def _extract_json_keys(raw_text: str) -> Set[str]:
    text = (raw_text or "").strip()
    # Google batchexecute costuma começar com )]}'\n
    if text.startswith(")]}'"):
        lines = text.splitlines()
        text = "\n".join(lines[1:]).strip()
    if not text.startswith(("{", "[")):
        return set()
    try:
        obj = json.loads(text)
    except ValueError:
        return set()

    keys: Set[str] = set()

    def _walk(node: Any, prefix: str = "", depth: int = 0) -> None:
        if depth > 5:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                full = f"{prefix}.{k}" if prefix else str(k)
                if k not in ("extensions", "server_metadata", "trace_id"):
                    keys.add(full)
                if v not in (None, "", [], {}):
                    _walk(v, full, depth + 1)
        elif isinstance(node, list) and node:
            _walk(node[0], f"{prefix}[]", depth + 1)

    _walk(obj)
    return keys


def _detect_error_envelope(status: int, body: str) -> bool:
    if status >= 400 or status == 0:
        return True
    low = (body or "")[:4000].lower()
    if '"errors":[' in low.replace(" ", "") and '"data":null' in low.replace(" ", ""):
        return True
    return any(marker in low for marker in ERROR_MARKERS)


def load_har_operations(har_path: Path) -> Dict[str, Dict[str, Any]]:
    data = json.loads(har_path.read_text(encoding="utf-8", errors="replace"))
    entries = ((data.get("log") or {}).get("entries")) or []
    ops: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        fp = fingerprint_har_entry(entry)
        if fp is not None:
            # Mantém a resposta mais rica/bem-sucedida por operação
            prev = ops.get(fp["op_key"])
            if prev is None or (not fp["has_error"] and prev["has_error"]):
                ops[fp["op_key"]] = fp
    return ops


def compare_actor_hars(
    owner_har: Path,
    other_har: Path,
    blocked_har: Optional[Path] = None,
    owner_canaries: Optional[List[str]] = None,
    allowed_scope_in: Optional[List[str]] = None,
    allowed_scope_out: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Compara capturas .har de múltiplas contas de teste próprias (Owner vs Other vs Blocked/Anon)
    e retorna candidatos explicados de BOLA, falha de privacidade e mutação indevida.
    """
    from .scope_radar import check_target_scope

    owner_ops = load_har_operations(owner_har)
    other_ops = load_har_operations(other_har)
    blocked_ops = load_har_operations(blocked_har) if blocked_har else {}
    canaries = [c.strip() for c in (owner_canaries or []) if c and len(c.strip()) >= 4]

    findings: List[Dict[str, Any]] = []
    skipped_out_of_scope = 0
    compared_count = 0

    actors_to_compare: List[Tuple[str, Dict[str, Dict[str, Any]]]] = [("conta_secundaria", other_ops)]
    if blocked_ops:
        actors_to_compare.append(("conta_bloqueada_ou_anon", blocked_ops))

    for op_key, owner_item in owner_ops.items():
        if allowed_scope_in is not None:
            sc = check_target_scope(owner_item["host"], allowed_scope_in, allowed_scope_out or [])
            if not sc["allowed"]:
                skipped_out_of_scope += 1
                continue

        if owner_item["has_error"]:
            continue

        for actor_label, actor_map in actors_to_compare:
            # 1) Vazamento direto de Canário Privado do Owner em QUALQUER operação do outro ator
            if canaries:
                for other_op_key, actor_item in actor_map.items():
                    if actor_item["has_error"]:
                        continue
                    leaked = [c for c in canaries if c in actor_item["response_text"]]
                    if leaked and op_key == other_op_key:
                        findings.append({
                            "id": "STATE-CANARY-PRIVACY-LEAK",
                            "state": "candidato_alta_prioridade",
                            "severity": "critical" if "bloqueada" in actor_label else "high",
                            "cwe": "CWE-200",
                            "protocol": actor_item["protocol"],
                            "operation": other_op_key,
                            "url": actor_item["url"],
                            "actor": actor_label,
                            "title": f"Dado privado (canário) da Conta A exposto para {actor_label} em {other_op_key}",
                            "why": (
                                f"Os marcadores exclusivos da Conta A ({', '.join(leaked)}) apareceram na resposta HTTP {actor_item['status']} "
                                f"recebida por `{actor_label}`."
                            ),
                            "vrp_relevance": "Google VRP S2a/S2b ($13.337–$50.000) · Meta Contact-Point Deanonymization / Private Data Access ($10.000–$130.000).",
                            "safe_validation": "Repita com duas contas recém-criadas isoladas para confirmar que o dado não era público por configuração.",
                        })

            if op_key not in actor_map:
                continue

            actor_item = actor_map[op_key]
            compared_count += 1
            if actor_item["has_error"]:
                continue

            # 2) Mutação aceita por outro ator (BFLA / BOLA em escrita)
            if owner_item["is_mutation"]:
                shared_ids = set(owner_item["object_ids"]) & set(actor_item["object_ids"])
                findings.append({
                    "id": "STATE-CROSS-ACTOR-MUTATION",
                    "state": "candidato_alta_prioridade" if shared_ids else "hipotese",
                    "severity": "high",
                    "cwe": "CWE-639",
                    "protocol": owner_item["protocol"],
                    "operation": op_key,
                    "url": actor_item["url"],
                    "actor": actor_label,
                    "title": f"Mutação {owner_item['protocol'].upper()} respondeu {actor_item['status']} sem erro para {actor_label}",
                    "why": (
                        f"A operação de escrita `{op_key}` foi aceita sem envelope de erro para `{actor_label}`"
                        + (f" tocando o mesmo ID `{', '.join(sorted(shared_ids))}`." if shared_ids else ".")
                    ),
                    "vrp_relevance": "Mutação cruzada de estado (Accounts Center, roles de página/projeto ou RPC batchexecute) é classe crítica no Google e na Meta.",
                    "safe_validation": "Recarregue a Conta A e verifique se o estado do objeto de A realmente mudou (muitas APIs retornam 200 no-op).",
                })
                continue

            # 3) Paridade estrutural de leitura em recurso com ID ou GraphQL
            owner_keys = owner_item["json_keys"]
            actor_keys = actor_item["json_keys"]
            if owner_keys and actor_keys:
                overlap = len(owner_keys & actor_keys) / max(1, len(owner_keys))
                if overlap >= 0.80 and (owner_item["object_ids"] or owner_item["protocol"] in ("graphql", "google_rpc")):
                    findings.append({
                        "id": "STATE-BOLA-STRUCTURAL-MATCH",
                        "state": "hipotese",
                        "severity": "medium",
                        "cwe": "CWE-639",
                        "protocol": owner_item["protocol"],
                        "operation": op_key,
                        "url": actor_item["url"],
                        "actor": actor_label,
                        "title": f"Paridade de esquema ({int(overlap * 100)}%) em `{op_key}` para {actor_label}",
                        "why": (
                            f"`{actor_label}` recebeu status {actor_item['status']} com {len(owner_keys & actor_keys)}/{len(owner_keys)} "
                            "campos JSON não-vazios idênticos à Conta A."
                        ),
                        "vrp_relevance": "Indica possível BOLA/IDOR ou falha de filtro de visibilidade (ex.: perfil privado/bloqueado).",
                        "safe_validation": "Compare os valores retornados lado a lado ou rode novamente passando `--canary <valor-privado-da-conta-A>`.",
                    })

    # Deduplica findings idênticos
    deduped = []
    seen_keys = set()
    for f in findings:
        k = (f["id"], f["operation"], f["actor"])
        if k not in seen_keys:
            seen_keys.add(k)
            deduped.append(f)

    return {
        "owner_operations": len(owner_ops),
        "compared_operations": compared_count,
        "skipped_out_of_scope": skipped_out_of_scope,
        "findings": deduped,
    }

"""
apk_deeplink.py — Auditor Estático Android, Deep-Link & Intent Redirection
Foco: Google Mobile VRP (até $300k) & Meta Mobile Deep Link / Intent Redirection (até $130k).
Inclui defesas contra ZipSlip, ZipBomb e XML com DTD/entidades externas.
"""
from __future__ import annotations

import os
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

MAX_ZIP_ENTRIES = 8000
MAX_SINGLE_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_TOTAL_READ_BYTES = 48 * 1024 * 1024   # 48 MiB
MAX_COMPRESSION_RATIO = 120.0


class ArchiveSafetyError(ValueError):
    """Disparado quando um .apk/.zip viola barreiras contra ZipSlip ou ZipBomb."""


def _attr(elem: ET.Element, name: str) -> Optional[str]:
    return elem.attrib.get(f"{ANDROID_NS}{name}") or elem.attrib.get(f"android:{name}") or elem.attrib.get(name)


def safe_parse_xml(xml_text: str) -> ET.Element:
    """Rejeita DTD/ENTITY (prevenção contra XXE / Billion Laughs) antes de fazer o parse."""
    upper_head = xml_text[:4096].upper()
    if "<!DOCTYPE" in upper_head or "<!ENTITY" in upper_head:
        raise ValueError("XML rejeitado por conter declaração DOCTYPE/ENTITY não permitida.")
    return ET.fromstring(xml_text)


def _validate_zip_safety(zf: zipfile.ZipFile) -> None:
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise ArchiveSafetyError(f"Arquivo excede o limite seguro de entradas ({len(infos)} > {MAX_ZIP_ENTRIES}).")

    total_uncompressed = 0
    for info in infos:
        norm_name = os.path.normpath(info.filename)
        if norm_name.startswith("..") or norm_name.startswith("/") or "\\" in info.filename and ".." in info.filename:
            raise ArchiveSafetyError(f"Tentativa de ZipSlip detectada na entrada: {info.filename!r}")
        total_uncompressed += info.file_size
        if info.compress_size > 0:
            ratio = info.file_size / max(1, info.compress_size)
            if ratio > MAX_COMPRESSION_RATIO and info.file_size > 1024 * 1024:
                raise ArchiveSafetyError(
                    f"Possível ZipBomb detectada em {info.filename!r} (razão {ratio:.1f}x)."
                )
    if total_uncompressed > 512 * 1024 * 1024:
        raise ArchiveSafetyError("Tamanho descompactado total excede barreira de segurança (512 MiB).")


def _extract_axml_strings(data: bytes) -> List[str]:
    """Extrator leve de strings visíveis caso o AndroidManifest.xml ainda esteja em formato binário AXML."""
    # Captura sequências ASCII e UTF-16LE legíveis úteis para triagem inicial antes do apktool
    ascii_hits = [m.decode("ascii", "ignore") for m in re.findall(rb"[A-Za-z0-9_.:/\-]{4,120}", data)]
    utf16_hits = []
    for m in re.findall(rb"(?:[A-Za-z0-9_.:/\-]\x00){4,120}", data):
        try:
            utf16_hits.append(m.decode("utf-16le"))
        except UnicodeDecodeError:
            pass
    seen = set()
    ordered = []
    for s in utf16_hits + ascii_hits:
        if s not in seen:
            seen.add(s)
            ordered.append(s)
    return ordered


def audit_manifest_xml(xml_text: str, source_label: str = "AndroidManifest.xml") -> Dict[str, Any]:
    """Analisa um AndroidManifest.xml decodificado e devolve pacote + candidatos explicados."""
    root = safe_parse_xml(xml_text)
    package_name = root.attrib.get("package") or _attr(root, "package") or "unknown.package"
    findings: List[Dict[str, Any]] = []
    deeplinks: List[Dict[str, str]] = []

    app = root.find("application")
    if app is None:
        return {"package": package_name, "deeplinks": [], "findings": []}

    if _attr(app, "debuggable") == "true":
        findings.append({
            "id": "ANDROID-DEBUGGABLE",
            "state": "achado_configuracao",
            "severity": "high",
            "cwe": "CWE-489",
            "title": "Aplicação compilada com android:debuggable=\"true\"",
            "component": "application",
            "source": source_label,
            "why": "Permite anexar debugger (jdwp) e executar comandos como o UID do app em aparelhos não-root.",
            "vrp_relevance": "Verifique se a build é realmente a versão de produção da Play Store (builds de dev não pontuam).",
            "safe_validation": f"Confirme via `aapt dump badging app.apk` se o APK analisado é a release oficial de `{package_name}`.",
        })

    if _attr(app, "usesCleartextTraffic") == "true":
        findings.append({
            "id": "ANDROID-CLEARTEXT",
            "state": "hipotese",
            "severity": "low",
            "cwe": "CWE-319",
            "title": "Tráfego HTTP em texto claro habilitado (usesCleartextTraffic=true)",
            "component": "application",
            "source": source_label,
            "why": "O manifesto não bloqueia conexões HTTP por padrão; exige comprovar que dados sensíveis/tokens trafegam sem TLS.",
            "vrp_relevance": "Isoladamente costuma ser informativo; ganha alto impacto se combinado com WebView/DeepLink carregando HTTP.",
            "safe_validation": "Verifique `network_security_config.xml` e se algum endpoint de autenticação aceita downgrade.",
        })

    component_tags = ("activity", "activity-alias", "service", "receiver", "provider")
    for tag in component_tags:
        for comp in app.findall(tag):
            comp_name = _attr(comp, "name") or f"<{tag}>"
            exported_attr = _attr(comp, "exported")
            permission = _attr(comp, "permission") or _attr(comp, "readPermission") or _attr(comp, "writePermission")
            intent_filters = comp.findall("intent-filter")

            # No Android < 12, presença de intent-filter implicava exported=true por padrão
            is_exported = exported_attr == "true" or (exported_attr is None and len(intent_filters) > 0)
            if not is_exported:
                continue

            if tag == "provider":
                grant_uri = _attr(comp, "grantUriPermissions") == "true"
                authorities = _attr(comp, "authorities") or ""
                path_prefixes = [
                    _attr(gp, "pathPrefix") or _attr(gp, "path") or ""
                    for gp in comp.findall("grant-uri-permission")
                ]
                if not permission or grant_uri:
                    sev = "high" if (grant_uri and ("/" in path_prefixes or not path_prefixes)) else "medium"
                    findings.append({
                        "id": "ANDROID-PROVIDER-EXPOSED",
                        "state": "candidato_alta_prioridade" if sev == "high" else "hipotese",
                        "severity": sev,
                        "cwe": "CWE-732",
                        "title": f"ContentProvider acessível/delegável: {comp_name}",
                        "component": comp_name,
                        "source": source_label,
                        "why": (
                            f"Exportado={is_exported}, permission={permission or 'nenhuma'}, "
                            f"grantUriPermissions={grant_uri}, authorities={authorities}."
                        ),
                        "vrp_relevance": "Google Mobile VRP & Meta Bug Bounty pagam alto quando uma Intent redirecionada concede `FLAG_GRANT_READ_URI_PERMISSION` para arquivos internos do app.",
                        "safe_validation": "Revise `query()`/`openFile()` do Provider em conta própria de teste sem acessar dados de terceiros.",
                    })

            elif not permission and tag in ("service", "receiver"):
                findings.append({
                    "id": f"ANDROID-EXPORTED-{tag.upper()}",
                    "state": "hipotese",
                    "severity": "medium",
                    "cwe": "CWE-926",
                    "title": f"{tag.capitalize()} exportado sem permissão explícita: {comp_name}",
                    "component": comp_name,
                    "source": source_label,
                    "why": f"Qualquer app instalado no aparelho pode enviar Intent para `{comp_name}` sem permissão customizada.",
                    "vrp_relevance": "No Google Mobile VRP e Meta, verifique se aceita extras que disparam ações autenticadas ou alteram estado.",
                    "safe_validation": f"Inspecione `onStartCommand`/`onReceive` de `{comp_name}` para checar validação de `getCallingPackage()` ou assinatura.",
                })

            # Analisa Deep Links e App Links
            for ifilter in intent_filters:
                auto_verify = _attr(ifilter, "autoVerify") == "true"
                categories = [_attr(c, "name") or "" for c in ifilter.findall("category")]
                is_browsable = "android.intent.category.BROWSABLE" in categories

                for data_el in ifilter.findall("data"):
                    scheme = (_attr(data_el, "scheme") or "").lower()
                    host = _attr(data_el, "host") or "*"
                    path_prefix = _attr(data_el, "pathPrefix") or _attr(data_el, "path") or "/"
                    if not scheme:
                        continue

                    uri_pattern = f"{scheme}://{host}{path_prefix}"
                    deeplinks.append({
                        "component": comp_name,
                        "uri": uri_pattern,
                        "browsable": str(is_browsable).lower(),
                        "auto_verify": str(auto_verify).lower(),
                    })

                    if scheme in ("http", "https") and is_browsable and not auto_verify:
                        findings.append({
                            "id": "ANDROID-APPLINK-NO-AUTOVERIFY",
                            "state": "hipotese",
                            "severity": "medium",
                            "cwe": "CWE-939",
                            "title": f"Web Deep Link sem android:autoVerify=\"true\" ({uri_pattern})",
                            "component": comp_name,
                            "source": source_label,
                            "why": f"O filtro `{uri_pattern}` aceita links da web (`BROWSABLE`) sem verificação criptográfica `assetlinks.json`.",
                            "vrp_relevance": "Crítico se este link receber `code=` ou `access_token=` de OAuth/SSO (Account Takeover).",
                            "safe_validation": f"Verifique se `https://{host}/.well-known/assetlinks.json` existe e se `{comp_name}` recebe tokens sensíveis na URI.",
                        })

                    if scheme not in ("http", "https", "") and is_browsable:
                        findings.append({
                            "id": "ANDROID-CUSTOM-SCHEME-DEEPLINK",
                            "state": "candidato_alta_prioridade",
                            "severity": "high",
                            "cwe": "CWE-939",
                            "title": f"Custom Scheme Browsable exposto a páginas Web ({uri_pattern})",
                            "component": comp_name,
                            "source": source_label,
                            "why": (
                                f"Qualquer página web pode acionar `{uri_pattern}` via `intent://` ou link direto (`BROWSABLE`). "
                                "Se a Activity abrir uma WebView com URL vinda de query param ou repassar um Intent extra, há risco de ATO/Intent Redirection."
                            ),
                            "vrp_relevance": "Categoria oficial da Meta ('Mobile deep link and intent redirection': até $130.000) e Google Mobile VRP.",
                            "safe_validation": f"No código de `{comp_name}`, procure `getIntent().getData().getQueryParameter(...)`, `loadUrl(...)` e `startActivity(...)`.",
                        })

    return {
        "package": package_name,
        "deeplinks": deeplinks,
        "findings": findings,
    }


CODE_SINKS: List[Tuple[str, str, str, str, re.Pattern[str], str]] = [
    (
        "ANDROID-INTENT-REDIRECT",
        "candidato_alta_prioridade",
        "high",
        "CWE-940",
        re.compile(r"startActivity(?:ForResult)?\s*\([^;\n]*(?:getParcelableExtra|parseUri|getExtras)", re.IGNORECASE),
        "Possível Intent Redirection: Activity repassa Intent aninhada (`getParcelableExtra`/`parseUri`) para `startActivity`, podendo acessar componentes internos ou ContentProviders.",
    ),
    (
        "ANDROID-WEBVIEW-JS-BRIDGE",
        "candidato_alta_prioridade",
        "high",
        "CWE-749",
        re.compile(r"addJavascriptInterface\s*\(", re.IGNORECASE),
        " Ponte nativa exposta em WebView (`addJavascriptInterface`). Se combinada com URL controlável por Deep Link ou redirect aberto, permite roubo de sessão/execução nativa.",
    ),
    (
        "ANDROID-WEBVIEW-UNIVERSAL-FILE",
        "achado_configuracao",
        "high",
        "CWE-200",
        re.compile(r"setAllow(?:UniversalAccessFromFileURLs|FileAccessFromFileURLs)\s*\(\s*true\s*\)", re.IGNORECASE),
        "WebView permite que URLs `file://` leiam outros arquivos locais ou origens cruzadas.",
    ),
    (
        "ANDROID-DEEPLINK-URL-PARAM",
        "suspeita",
        "medium",
        "CWE-601",
        re.compile(r"getQueryParameter\s*\(\s*[\"'](?:url|redirect|redirect_uri|next|dest|continue|target|webview_url)[\"']\s*\)", re.IGNORECASE),
        "Leitura de parâmetro de redirecionamento/URL em Deep Link; verifique se há validação estrita de host e esquema antes de `loadUrl` com headers de autenticação.",
    ),
]


def scan_code_sinks_text(content: str, file_label: str) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        for rule_id, state, sev, cwe, pattern, explanation in CODE_SINKS:
            if pattern.search(line):
                hits.append({
                    "id": rule_id,
                    "state": state,
                    "severity": sev,
                    "cwe": cwe,
                    "title": f"{rule_id} em {file_label}:{idx}",
                    "component": f"{file_label}:{idx}",
                    "source": file_label,
                    "snippet": line.strip()[:180],
                    "why": explanation,
                    "vrp_relevance": "Cheque se o fluxo é alcançável a partir de uma Activity `BROWSABLE` ou exportada.",
                    "safe_validation": "Trace o fluxo de dados (source -> sanitizer -> sink) usando apenas conta de teste própria.",
                })
    return hits


def audit_android_target(path: Path) -> Dict[str, Any]:
    """Audita um `AndroidManifest.xml`, diretório descompilado (`apktool`) ou arquivo `.apk`/`.zip`."""
    if not path.exists():
        raise FileNotFoundError(f"Alvo Android não encontrado: {path}")

    if path.is_file() and path.suffix.lower() == ".xml":
        res = audit_manifest_xml(path.read_text(encoding="utf-8", errors="replace"), str(path))
        res["mode"] = "manifest_xml"
        return res

    if path.is_dir():
        manifest_file = path / "AndroidManifest.xml"
        result: Dict[str, Any] = {"package": "unknown.package", "mode": "directory", "deeplinks": [], "findings": []}
        if manifest_file.is_file():
            mres = audit_manifest_xml(manifest_file.read_text(encoding="utf-8", errors="replace"), str(manifest_file))
            result["package"] = mres["package"]
            result["deeplinks"] = mres["deeplinks"]
            result["findings"].extend(mres["findings"])

        bytes_read = 0
        for root_dir, _, files in os.walk(path):
            for fname in files:
                if not fname.endswith((".java", ".kt", ".smali", ".js", ".ts")):
                    continue
                fpath = Path(root_dir) / fname
                try:
                    sz = fpath.stat().st_size
                    if sz > MAX_SINGLE_FILE_BYTES or (bytes_read + sz) > MAX_TOTAL_READ_BYTES:
                        continue
                    bytes_read += sz
                    txt = fpath.read_text(encoding="utf-8", errors="replace")
                    rel = str(fpath.relative_to(path))
                    result["findings"].extend(scan_code_sinks_text(txt, rel))
                except OSError:
                    continue
        return result

    if path.is_file() and path.suffix.lower() in (".apk", ".zip"):
        with zipfile.ZipFile(path, "r") as zf:
            _validate_zip_safety(zf)
            findings: List[Dict[str, Any]] = []
            deeplinks: List[Dict[str, str]] = []
            pkg = "unknown.package"
            mode = "apk_archive"

            if "AndroidManifest.xml" in zf.namelist():
                info = zf.getinfo("AndroidManifest.xml")
                if info.file_size <= MAX_SINGLE_FILE_BYTES:
                    raw = zf.read("AndroidManifest.xml")
                    if raw.lstrip().startswith(b"<"):
                        mres = audit_manifest_xml(raw.decode("utf-8", errors="replace"), f"{path.name}!AndroidManifest.xml")
                        pkg = mres["package"]
                        deeplinks = mres["deeplinks"]
                        findings.extend(mres["findings"])
                    else:
                        mode = "apk_axml_binary"
                        strings = _extract_axml_strings(raw)
                        schemes = [s for s in strings if s.endswith("://") or s in ("fb", "instagram", "whatsapp", "http", "https")]
                        findings.append({
                            "id": "ANDROID-AXML-TRIAGE",
                            "state": "suspeita",
                            "severity": "info",
                            "cwe": "CWE-200",
                            "title": "Manifesto binário AXML inspecionado sem extração em disco",
                            "component": "AndroidManifest.xml",
                            "source": path.name,
                            "why": f"Extraídas {len(strings)} strings do pool binário (esquemas candidatos: {', '.join(schemes[:8]) or 'nenhum óbvio'}). Para auditoria estrutural completa de intent-filters, descompile com `apktool d` e rode novamente.",
                            "vrp_relevance": "Triagem segura contra ZipSlip/ZipBomb concluída.",
                            "safe_validation": "Rode `apktool d app.apk -o app_src` em ambiente isolado e execute `hofhunt apk-audit app_src`.",
                        })

            return {"package": pkg, "mode": mode, "deeplinks": deeplinks, "findings": findings}

    raise ValueError(f"Formato não suportado para apk-audit: {path}")

<p align="center">
  <img src="assets/banner.png" alt="HofHuntBounty — Manual de Uso Operacional" width="100%">
</p>

# 📘 Manual de Uso Operacional — HofHuntBounty (`hofhunt`)

**Versão:** 1.0.0 · **Autora:** Ana Caroline Lamas (**CyberHuntLab** — `cyberhuntlab.com.br`)  
**Público-alvo:** Pesquisadores de Bug Bounty, Analistas de QA de Segurança, Engenheiros de AppSec e Red Teamers atuando em escopos autorizados.

---

## Sumário

1. [Visão Geral e Filosofia Operacional](#1-visão-geral-e-filosofia-operacional)
2. [Instalação em Qualquer Ambiente (Kali, Linux, Windows, macOS e Termux)](#2-instalação-em-qualquer-ambiente)
3. [Referência Completa de Todos os Comandos e Flags](#3-referência-completa-de-todos-os-comandos-e-flags)
4. [Como Ler os Estados de Evidência (Anti-Falso-Positivo)](#4-como-ler-os-estados-de-evidência)
5. [Playbook 1 — Caçando no Meta Bug Bounty (GraphQL, Accounts Center e Deep Links)](#5-playbook-1--caçando-no-meta-bug-bounty)
6. [Playbook 2 — Caçando no Google VRP (RPC batchexecute, Mobile VRP e AI VRP)](#6-playbook-2--caçando-no-google-vrp)
7. [Playbook 3 — HackerOne & Bugcrowd + Integração com `cwehunt` e `chl`](#7-playbook-3--hackerone--bugcrowd--integração-cyberhuntlab)
8. [Como Gravar Arquivos `.har` com Segurança (DevTools e Burp Suite)](#8-como-gravar-arquivos-har-com-segurança)
9. [Códigos de Saída (Exit Codes) para Automação e CI/CD](#9-códigos-de-saída-exit-codes)
10. [ Solução de Problemas Comuns (FAQ)](#10-solução-de-problemas-comuns-faq)

---

## 1. Visão Geral e Filosofia Operacional

O **HofHuntBounty (`hofhunt`)** foi construído para resolver quatro dores reais de quem busca o topo dos rankings do **Google Bug Hunters** e da **Meta**:

1. **Evitar perda de tempo e bloqueio por erro de escopo:** programas grandes misturam wildcards amplos (`*.google.com`, `*.facebook.com`) com subdomínios explicitamente fora do escopo (`support.google.com`, `cdn.fbsbx.com`). O `hofhunt` garante matematicamente que **qualquer regra de exclusão vença qualquer wildcard**.
2. **Enxergar além da URL em APIs modernas:** na Meta (`/api/graphql/` com `doc_id`) e no Google (`/_/batchexecute?rpcids=`), centenas de funções diferentes usam a mesma URL. O `hofhunt` extrai a assinatura lógica real da operação e compara o comportamento entre contas de teste **totalmente offline**.
3. **Aproveitar a vantagem de QA em Android e Client-Side:** mapeia instantaneamente Deep Links vulneráveis, `ContentProviders` delegáveis e handlers `postMessage` com validação frágil de origem.
4. **Entregar relatórios no padrão que times de triagem aprovam rápido:** com causa-raiz, esperado vs. observado, isolamento entre contas próprias, vetor **CVSS v3.1** exato e estimativa de impacto.

---

## 2. Instalação em Qualquer Ambiente

O `hofhunt` usa **apenas módulos nativos da biblioteca padrão do Python 3.9+** (`json`, `urllib`, `xml`, `zipfile`, `ipaddress`, `argparse`, `math`, `re`).

### Kali Linux / Debian / Ubuntu / macOS
```bash
git clone https://github.com/ticarollamas-arch/hofhunt.git
cd hofhunt
python3 hofhunt.py --help
```

### Windows (PowerShell ou CMD)
```powershell
git clone https://github.com/ticarollamas-arch/hofhunt.git
cd hofhunt
python .\hofhunt.py --help
```

### Android (Termux / Kali NetHunter — baixo consumo de RAM)
```bash
pkg update && pkg install python git -y
git clone https://github.com/ticarollamas-arch/hofhunt.git
cd hofhunt
python3 hofhunt.py programs --limit 5
```

### Instalação opcional como comando global `hofhunt`
Sempre prefira um ambiente virtual (`venv`), especialmente no Kali Linux (PEP 668):
```bash
python3 -m venv ~/.venvs/hofhunt
source ~/.venvs/hofhunt/bin/activate
pip install -e .
hofhunt --version
```

---

## 3. Referência Completa de Todos os Comandos e Flags

### 3.1 `programs` — Pesquisar e ranquear programas
```bash
python3 hofhunt.py programs [opções]
```
| Opção | Descrição | Exemplo |
|---|---|---|
| `-p`, `--platform` | Filtra plataforma (`google_vrp`, `meta_bounty`, `hackerone`, `bugcrowd`) | `-p meta_bounty` |
| `-q`, `--query` | Busca livre em nome, notas, tags ou domínios | `-q "accounts center"` |
| `-t`, `--tag` | Filtra por superfície técnica (`graphql`, `bola`, `deeplink`, `ai-agents`, `oauth`) | `-t deeplink` |
| `--min-payout` | Recompensa máxima mínima em USD | `--min-payout 25000` |
| `--bounty-only` | Oculta programas apenas de VDP/pontos e mostra só os que pagam em dinheiro | `--bounty-only` |
| `--android-only` | Mostra apenas programas com pacotes Android em escopo | `--android-only` |
| `--limit` | Quantidade máxima de resultados exibidos (padrão: `20`) | `--limit 10` |
| `--json` | Saída estruturada em JSON para scripts/jq | `--json` |

---

### 3.2 `sync` — Sincronizar dumps horários da HackerOne e Bugcrowd
Baixa os arquivos públicos atualizados de `bounty-targets-data`, salva em `.hofhunt/cache/` e compara automaticamente com a sincronização anterior para mostrar **novos ativos adicionados** e **novas exclusões**:
```bash
python3 hofhunt.py sync
python3 hofhunt.py sync --platforms bugcrowd --timeout 30
```

---

### 3.3 `check` — Trava determinística de escopo
Verifica um host, URL completa, IP/CIDR ou pacote Android contra um programa do catálogo (`-p`) ou contra um arquivo de escopo local (`-s`):
```bash
python3 hofhunt.py check https://graph.facebook.com/v19.0/me -p meta-bug-bounty
python3 hofhunt.py check https://api.exemplo.com/v1/users -s examples/escopo.exemplo.txt
python3 hofhunt.py check com.exemplo.mobile -s examples/escopo.exemplo.txt --json
```

**Formatos aceitos no arquivo de escopo TXT (`escopo.txt`):**
```text
*.exemplo.com          # Qualquer subdomínio de exemplo.com
api.exemplo.com        # Host exato
10.20.0.0/16           # Bloco CIDR IPv4/IPv6
com.exemplo.mobile     # Package ID Android
-support.exemplo.com   # Exclusão no formato cwehunt (SEMPRE vence wildcards)
!admin.exemplo.com     # Exclusão no formato chl (SEMPRE vence wildcards)
```

---

### 3.4 `export-scope` — Exportar escopo para todo o ecossistema CyberHuntLab
```bash
python3 hofhunt.py export-scope h1-shopify -o escopos/shopify/
```
Gera automaticamente 3 arquivos na pasta indicada:
1. `escopo.txt` — pronto para `python3 -m cwehunt -u https://alvo -s escopos/shopify/escopo.txt`
2. `scope_chl.txt` — pronto para `python3 chl.py headers https://alvo --scope escopos/shopify/scope_chl.txt`
3. `scope.json` — pronto para `/scope-import` no `chattogitbounty` ou `CWE-Cover-2.0`

---

### 3.5 `apk-audit` — Auditoria estática de Android, Deep Links e WebViews
Aceita 3 tipos de entrada:
1. Um arquivo `AndroidManifest.xml` já decodificado;
2. Uma pasta inteira gerada pelo `apktool d aplicativo.apk -o pasta_app` (analisa tanto o manifesto quanto arquivos `.java`, `.kt`, `.smali` e `.js` em busca de sinks);
3. Um arquivo `.apk` ou `.zip` bruto (inspecionado em memória com proteção contra **ZipSlip** e **ZipBomb**).

```bash
# Auditar manifesto validando se o pacote pertence ao escopo:
python3 hofhunt.py apk-audit examples/AndroidManifest.exemplo.xml -s examples/escopo.exemplo.txt

# Auditar pasta completa descompilada pelo apktool:
apktool d app_autorizado.apk -o app_decodificado
python3 hofhunt.py apk-audit app_decodificado -s escopo.txt
```

---

### 3.6 `state-diff` — Matriz diferencial offline de estado e privacidade (`.har`)
Compara o tráfego gravado entre **2 ou 3 contas de teste suas**:
```bash
python3 hofhunt.py state-diff \
  --owner conta_a_dona.har \
  --other conta_b_visitante.har \
  --blocked conta_c_bloqueada.har \
  --canary "email_secreto_a@teste.com,+5531988887777,id_privado_991" \
  -s escopo.txt
```
| Parâmetro | Papel |
|---|---|
| `--owner` | HAR gravado enquanto você usava a **Conta A** (dona legítima dos objetos/dados privados) |
| `--other` | HAR gravado enquanto você tentava ler/alterar os mesmos fluxos autenticada na **Conta B** |
| `--blocked` | *(Opcional)* HAR gravado por uma **Conta C bloqueada pela Conta A** ou em aba anônima sem login |
| `--canary` | Lista separada por vírgula com textos/IDs/contatos que **só existem na Conta A** (prova irrefutável de vazamento se aparecerem na resposta de B ou C) |
| `-s`, `--scope` | Filtra automaticamente qualquer requisição de terceiros/analytics fora do escopo |

---

### 3.7 `js-surface` — Mapeador estático de `postMessage`, OAuth, GraphQL e IA
```bash
# Em um único bundle JS ou pasta inteira de scripts baixados:
python3 hofhunt.py js-surface examples/bundle.exemplo.js
python3 hofhunt.py js-surface ./bundles_baixados/ --json
```

---

### 3.8 `report` — Gerador de Relatório Triage-Ready + CVSS 3.1 + Discord Card
```bash
python3 hofhunt.py report \
  --title "Intent Redirection em Activity Browsable permite acesso a ContentProvider interno" \
  --platform "Google Mobile VRP" \
  --asset "com.exemplo.mobile (.OAuthDeepLinkActivity)" \
  --cwe "CWE-940" \
  --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N" \
  --google-category S2a_LOGIC_CRITICAL \
  --google-tier T1 \
  --steps "Criar conta de teste isolada no app|Acionar link exemploauth://oauth-callback com Intent aninhada apontando apenas para arquivo de teste da própria conta|Confirmar leitura nos logs locais do adb" \
  --expected "A Activity exportada deve rejeitar Intents aninhadas externas ou limpar flags de URI." \
  --actual "A Activity repassa a Intent recebida com FLAG_GRANT_READ_URI_PERMISSION ativa." \
  -o relatorio_google_vrp.md \
  --html-out relatorio_google_vrp.html \
  --discord-out nota_privada_discord.md
```

---

## 4. Como Ler os Estados de Evidência

Seguindo o princípio **Evidência Antes de Alarme**, o `hofhunt` nunca chama uma suspeita estática de "vulnerabilidade confirmada":

| Estado | Significado prático | O que você deve fazer |
|---|---|---|
| `suspeita` | Ponto de entrada interessante (ex.: leitura de `redirect_uri` ou sink Markdown), mas falta ver a validação no servidor/código. | Inspecionar manualmente se existe allowlist antes de investir tempo. |
| `hipotese` | Padrão potencialmente vulnerável (ex.: App Link sem `autoVerify` ou paridade estrutural de JSON). | Testar entre suas duas contas de teste para verificar se dados privados realmente vazam. |
| `achado_configuracao` | Configuração insegura objetiva no artefato (ex.: `android:debuggable="true"` ou `allowUniversalAccessFromFileURLs`). | Confirmar que o artefato é a versão oficial de produção e demonstrar o impacto real. |
| `candidato_alta_prioridade` | Forte indicador técnico (ex.: canário privado da Conta A encontrado na resposta da Conta B, ou Custom Scheme Browsable + Provider delegável). | Reproduzir de forma limpa do zero, gravar evidência mínima e gerar o relatório com `hofhunt report`. |

---

## 5. Playbook 1 — Caçando no Meta Bug Bounty

1. **Crie 3 contas de teste isoladas** (Conta A, Conta B e Conta C). Configure um dado claramente privado na Conta A (ex.: telefone/e-mail secundário exclusivo ou rascunho privado) e faça a **Conta A bloquear a Conta C**.
2. **Exporte e valide o escopo:**
   ```bash
   python3 hofhunt.py export-scope meta-bug-bounty -o escopos/meta/
   ```
3. **Foque em transições de estado:** *Accounts Center*, permissões de Página/Business Suite, transferência de administrador, rascunhos colaborativos e fluxos do *Meta AI*.
4. **Capture os `.har`** realizando a ação na Conta A e repetindo as chamadas GraphQL (`doc_id`) com a sessão da Conta B e da Conta C bloqueada.
5. **Rode o `state-diff`** passando os dados exclusivos da Conta A em `--canary`. Se o canário vazar para B ou C, você tem uma evidência limpa e reproduzível de quebra de privacidade/BOLA.

---

## 6. Playbook 2 — Caçando no Google VRP

1. **Priorize Falhas de Lógica (`S2a`/`S2b`), Mobile Tier 1 e AI VRP:**
   ```bash
   python3 hofhunt.py programs --platform google_vrp
   ```
2. **Em aplicações Web/Workspace:** crie duas contas Google de teste (ou dois usuários em uma organização Workspace própria de teste), baixe os bundles JS principais e rode `hofhunt js-surface` para mapear listeners `postMessage` e códigos `rpcids` do `batchexecute`.
3. **Em apps Android Google LLC:** descompile o APK oficial com `apktool d`, rode `hofhunt apk-audit` e verifique como cada Activity `BROWSABLE` trata parâmetros `url`/`continue` e tokens OAuth.
4. **No Google AI VRP:** verifique se conectores/extensões executam ações de escrita (*Rogue Actions*) ou renderizam imagens externas com dados de outro contexto — sempre apenas entre documentos das suas próprias contas de teste.

---

## 7. Playbook 3 — HackerOne & Bugcrowd + Integração CyberHuntLab

Fluxo completo unindo suas próprias ferramentas em menos de 3 minutos:

```bash
# 1. Sincroniza escopos públicos e escolhe o programa:
python3 hofhunt.py sync
python3 hofhunt.py export-scope h1-shopify -o escopos/shopify/

# 2. Roda seu scanner passivo/templates cwehunt usando o escopo gerado pelo hofhunt:
python3 -m cwehunt -u https://minhaloja-teste.myshopify.com -s escopos/shopify/escopo.txt

# 3. Analisa chamadas GraphQL/REST entre Conta Admin e Conta Staff Collaborator:
python3 hofhunt.py state-diff \
  --owner admin_loja.har \
  --other staff_restrito.har \
  --canary "token_financeiro_teste_123" \
  -s escopos/shopify/escopo.txt
```

---

## 8. Como Gravar Arquivos `.har` com Segurança

1. Abra uma janela limpa/perfil separado do navegador para a **Conta de Teste A**.
2. Pressione `F12` → aba **Network (Rede)** → marque **Preserve log (Preservar registro)**.
3. Execute apenas o fluxo específico que deseja auditar (3 a 15 requisições limpas valem muito mais que 2.000 requisições misturadas).
4. Clique com o botão direito na lista de requisições → **Save all as HAR with content** → salve como `conta_a.har`.
5. **Importante:** arquivos `.har` contêm seus cookies/tokens de sessão das contas de teste. **Nunca suba arquivos `.har` brutos em repositórios públicos do GitHub** (adicione `*.har` reais fora de `examples/` ao `.gitignore` ou mantenha-os em pasta local privada).

---

## 9. Códigos de Saída (Exit Codes)

Úteis para encadear o `hofhunt` em scripts Bash ou GitHub Actions:

| Código | Significado |
|---|---|
| `0` | Sucesso / Alvo **AUTORIZADO** dentro do escopo |
| `1` | Erro de argumentos ou arquivo não encontrado |
| `2` | **BLOQUEADO POR ESCOPO** (alvo fora do escopo ou atingiu regra de exclusão) |
| `3` | **BLOQUEADO POR BARREIRA DE SEGURANÇA** (tentativa de ZipSlip ou ZipBomb detectada em `.apk`/`.zip`) |

Exemplo de trava em shell script:
```bash
python3 hofhunt.py check "$ALVO" -s escopo.txt && python3 -m cwehunt -u "$ALVO" -s escopo.txt
```

---

## 10. Solução de Problemas Comuns (FAQ)

- **O `apk-audit` informou `ANDROID-AXML-TRIAGE` ao ler um `.apk` direto. Por quê?**  
  Porque APKs compilados guardam o `AndroidManifest.xml` em formato binário (`AXML`). O `hofhunt` faz uma triagem segura de strings em memória sem extrair nada no disco; para inspecionar a árvore XML completa de `intent-filter`, descompile primeiro com `apktool d app.apk -o pasta_app` e passe `pasta_app` ao `hofhunt apk-audit`.
- **O `state-diff` mostrou `0` operações comparadas. O que conferir?**  
  Verifique se os dois arquivos `.har` foram gravados contra o **mesmo ambiente/host** (ex.: ambos em `api.alvo.com`) e se o arquivo `-s escopo.txt` passado autoriza aquele host.
- **Posso usar o card `--discord-out` automaticamente?**  
  Por segurança, o `hofhunt` **não envia nada para webhooks externos** para evitar vazamento acidental de achados não corrigidos (*zero-days*). Ele grava o card formatado localmente para você revisar antes de colar no seu servidor privado de estudos.

---

<p align="center">
  <b>CyberHuntLab · Segurança com escopo, evidência e responsabilidade.</b>
</p>

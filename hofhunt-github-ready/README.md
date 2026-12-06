<p align="center">
  <img src="docs/banner.svg" alt="hofhunt — Suíte Bug Bounty Hall of Fame na Paleta Oficial do GitHub" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.9%2B-1f6feb?style=flat-square&logo=python&logoColor=f0f6fc&labelColor=161b22" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/Depend%C3%AAncias-Zero_(stdlib)-238636?style=flat-square&labelColor=161b22" alt="Zero Dependências">
  <img src="https://img.shields.io/badge/Escopo-Google_VRP_%C2%B7_Meta_%C2%B7_H1_%C2%B7_Bugcrowd-8957e5?style=flat-square&labelColor=161b22" alt="Plataformas">
  <img src="https://img.shields.io/badge/Paleta-GitHub_Primer_Dark-30363d?style=flat-square&logo=github&logoColor=f0f6fc&labelColor=0d1117" alt="GitHub Primer">
  <img src="https://img.shields.io/badge/Licen%C3%A7a-MIT-e3b341?style=flat-square&labelColor=161b22" alt="MIT">
</p>

# `hofhunt` — Suíte de Pesquisa & Auditoria rumo ao Hall da Fama (Google VRP, Meta, HackerOne & Bugcrowd)

Ferramenta de linha de comando e bancada local em **Python puro (zero dependências externas)** desenhada para **pesquisa de bug bounty autorizado** com foco nas classes de vulnerabilidade que realmente colocam pesquisadores no topo do **Google Bug Hunters (`bughunters.google.com`)**, **Meta Bug Bounty (`bugbounty.meta.com` / HackerPlus)**, **HackerOne** e **Bugcrowd**.

Criada por **Ana Caroline Lamas** (**CyberHuntLab**), integrando-se nativamente ao ecossistema [`cwehunt`](https://github.com/ticarollamas-arch/cwehunt), [`cyberhuntlab-arsenal`](https://github.com/ticarollamas-arch/cyberhuntlab-arsenal--2-) e [`chattogitbounty`](https://github.com/ticarollamas-arch/chattogitbounty).

---

## 🧭 Arquitetura & Princípios CyberHuntLab

| Princípio | Como funciona no `hofhunt` |
|---|---|
| **Escopo e autorização primeiro** | Exclusões (`-sub.alvo.com` / `out_of_scope`) **sempre vencem qualquer wildcard** (`*.alvo.com`), com política *default-deny*. |
| **Evidência antes de alarme** | Cada candidato é rotulado claramente como `suspeita`, `hipotese`, `achado_configuracao` ou `candidato_alta_prioridade`, com descarte explícito de falsos positivos. |
| **100% Local por padrão** | Arquivos `.har`, `AndroidManifest.xml`, `.apk` e bundles `.js` são analisados na sua própria máquina, **sem enviar um único pacote de ataque para a rede**. |
| **Zero `pip install` obrigatório** | Escrito inteiramente com a biblioteca padrão do Python 3.9+ — roda em Kali, Debian, macOS, Windows e Termux/NetHunter. |

```mermaid
flowchart LR
  S[1. Radar H1 · Bugcrowd · Google · Meta] --> G{2. Trava de Escopo<br/>Exclusão > Wildcard}
  G -->|Autorizado| A[3a. APK & Deep-Link Audit]
  G -->|Autorizado| M[3b. HAR GraphQL/RPC State-Diff]
  G -->|Autorizado| J[3c. JS postMessage & OAuth Map]
  A & M & J --> E[4. Validação Manual em Contas Próprias]
  E --> R[5. Relatório Hall of Fame + CVSS 3.1]
```

---

## 🛠️ Módulos Incluídos

| Subcomando | Problema que resolve | Onde pontua alto (Hall of Fame) |
|---|---|---|
| `hofhunt programs` | Pesquisa, filtra e ordena programas da **HackerOne**, **Bugcrowd**, **Google VRP** e **Meta** pelo **QA Advantage Score** | Escolher alvos com APIs GraphQL/RPC, apps Android e Safe Harbor completo |
| `hofhunt sync` | Sincroniza dumps públicos horários (`bounty-targets-data`) da HackerOne e Bugcrowd e calcula **diff de novos ativos** | *First-blood* em subdomínios/wildcards recém-adicionados e alerta de novas exclusões |
| `hofhunt check` | Trava determinística de escopo antes de qualquer teste (host, wildcard, CIDR e package Android) | Zero risco de tocar subdomínios fora do escopo |
| `hofhunt export-scope` | Exporta qualquer programa direto para `escopo.txt` (`cwehunt`), `scope_chl.txt` (`chl`) e `scope.json` (`ctgb`) | Conecta todas as ferramentas do CyberHuntLab sem erro manual |
| `hofhunt apk-audit` | Audita `AndroidManifest.xml`, pastas `apktool` ou `.apk` (com barreiras anti-ZipSlip e anti-ZipBomb) | **Google Mobile VRP** (até `$300k`) & **Meta Mobile Deep Link / Intent Redirection** (até `$130k`) |
| `hofhunt state-diff` | Matriz diferencial **100% offline** entre `.har` de múltiplas contas de teste para REST, **Meta GraphQL (`doc_id`)** e **Google RPC (`batchexecute`)** | **Google VRP S2a/S2b** (`$13.337–$50.000`) & **Meta ATO / Privacidade / Accounts Center** (`$10k–$130k`) |
| `hofhunt js-surface` | Mapeia `postMessage` sem `event.origin` estrito (descartando falsos positivos seguros), OAuth redirects, `doc_id` e `rpcids` | **Google Web/AI VRP** (`C0` / `Rogue Actions`) & **Meta OAuth** |
| `hofhunt report` | Calcula **CVSS v3.1**, prioridade **Bugcrowd VRT (`P1–P5`)**, estimativa **Google VRP** e **Meta HackerPlus (`+30%`)**, gerando `.md` e `.html` | Triagem rápida sem ida-e-volta (*Evidence Before Alarm*) |

---

## 🚀 Instalação & Uso Rápido

```bash
git clone https://github.com/ticarollamas-arch/hofhunt.git
cd hofhunt

# Rodar direto sem instalar nada:
python3 hofhunt.py --version

# (Opcional) Expor comando global `hofhunt` em uma venv:
pip install -e .
```

### 1. Pesquisar programas (Google VRP, Meta, HackerOne & Bugcrowd)

```bash
# Top programas ordenados por vantagem para QA/AppSec
python3 hofhunt.py programs

# Filtrar apenas alvos com GraphQL ou Deep-Link Android
python3 hofhunt.py programs --tag graphql
python3 hofhunt.py programs --android-only

# Sincronizar escopos públicos atualizados da HackerOne e Bugcrowd (online)
python3 hofhunt.py sync
```

### 2. Conferir escopo e exportar para o `cwehunt`

```bash
# Exclusão vence wildcard automaticamente:
python3 hofhunt.py check https://accountscenter.instagram.com -p meta-bug-bounty
python3 hofhunt.py check https://support.google.com -p google-vrp-web-cloud

# Exportar escopo pronto para rodar no cwehunt / chl / chattogitbounty:
python3 hofhunt.py export-scope meta-bug-bounty -o escopos/meta/
```

### 3. Auditar Android Manifest / Deep Links (`apk-audit`)

```bash
python3 hofhunt.py apk-audit examples/AndroidManifest.exemplo.xml -s examples/escopo.exemplo.txt
```

### 4. Matriz Diferencial Offline de Estado & GraphQL (`state-diff`)

Grave o tráfego `.har` navegando apenas nas **suas próprias contas de teste** (Conta A proprietária vs. Conta B secundária/bloqueada) e compare localmente sem enviar requisições:

```bash
python3 hofhunt.py state-diff \
  --owner examples/conta_a.exemplo.har \
  --other examples/conta_b.exemplo.har \
  --canary "conta_a_privada@exemplo.com,+5531900001111" \
  -s examples/escopo.exemplo.txt
```

### 5. Mapear Superfície JavaScript (`js-surface`)

```bash
python3 hofhunt.py js-surface examples/bundle.exemplo.js
```

### 6. Gerar Relatório Nível Hall of Fame (`report`)

```bash
python3 hofhunt.py report \
  --title "BOLA em query GraphQL expõe contato privado entre contas de teste isoladas" \
  --platform "Meta Bug Bounty" \
  --asset "api.exemplo.com/api/graphql (doc_id=9911223344)" \
  --cwe "CWE-639" \
  --cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" \
  --meta-category contact_deanonymization \
  --interaction zero_click \
  --league diamond \
  -o relatorio_hof.md \
  --html-out relatorio_hof.html
```

---

## 🖥️ Bancada Visual Offline (`docs/bancada-hof.html`)

Abra `docs/bancada-hof.html` diretamente no navegador (zero rede, estilizada na **paleta oficial GitHub Primer Dark** `#0d1117` · `#161b22` · `#30363d` · `#58a6ff` · `#3fb950` · `#a371f7`) para pesquisar escopos, validar `AndroidManifest.xml` / JS localmente e simular recompensas do Google VRP e Meta HackerPlus.

---

## 🧪 Suíte de Testes Automatizados

```bash
python3 -m unittest discover -s tests -v
```

Testa travas de escopo, precedência de exclusão sobre wildcard, parsers de dumps da HackerOne e Bugcrowd, cálculo de diff de ativos, barreiras contra ZipSlip/ZipBomb/XXE em APK/XML, matriz diferencial GraphQL/Google RPC, anti-falso-positivo de `postMessage` e matemática oficial do CVSS v3.1.

---

## 📤 Publicar no GitHub (`ticarollamas-arch`)

```bash
export GITHUB_TOKEN=ghp_seutoken_com_escopo_repo
python3 publish.py --repo hofhunt --public
```

O `publish.py` nunca grava o token no código nem no `.git/config` e já configura descrição técnica e **GitHub Topics** automaticamente. Também acompanha `scripts/fix_meu_github.py` para atualizar descrições e topics dos repositórios existentes.

---

## ⚖️ Uso Ético & Responsável

Esta suíte destina-se **exclusivamente** a programas oficiais de Bug Bounty / VDP com Safe Harbor ou sistemas com autorização expressa. Nunca realize testes usando contas ou dados de usuários reais: crie sempre contas de teste isoladas pertencentes a você e valide manualmente cada hipótese antes de submeter um relatório.

---

<p align="center">
  Parte do <b>CyberHuntLab</b> · <b>Ana Caroline Lamas</b> · Licença MIT
</p>

<p align="center">
  <img src="assets/banner.png" alt="HofHuntBounty — Pesquisa & Auditoria · Bug Bounty · Ferramentas · GitHub · CyberHuntLab" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.9%2B-8B5CF6?style=for-the-badge&logo=python&logoColor=white&labelColor=0F172A" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/depend%C3%AAncias-nenhuma_(stdlib)-22D3EE?style=for-the-badge&labelColor=0F172A" alt="Zero Dependências">
  <img src="https://img.shields.io/badge/foco-Google_VRP_%C2%B7_Meta_%C2%B7_H1_%C2%B7_Bugcrowd-EF4444?style=for-the-badge&labelColor=0F172A" alt="Foco">
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-8B5CF6?style=for-the-badge&labelColor=0F172A" alt="MIT">
</p>

<p align="center">
  <b>CyberHuntLab — HofHuntBounty 1.0</b> · Criado por <b>Ana Caroline Lamas</b><br>
  Website: <a href="https://cyberhuntlab.com.br">cyberhuntlab.com.br</a> · GitHub: <a href="https://github.com/ticarollamas-arch">@ticarollamas-arch</a> · Manual Completo: <a href="MANUAL_DE_USO.md"><b>📘 MANUAL_DE_USO.md</b></a>
</p>

---

## 📖 Descrição da Ferramenta

O **HofHuntBounty (`hofhunt`)** é uma suíte de linha de comando (CLI) e bancada visual local para **pesquisa e auditoria de bug bounty autorizado**, escrita **100% com a biblioteca padrão do Python (zero `pip install` obrigatório e zero dependência de APIs pagas/terceiros)**.

Enquanto scanners comuns geram ruído procurando apenas arquivos esquecidos, o **HofHuntBounty** foi projetado especificamente para encontrar as **falhas de lógica, estado, privacidade e redirecionamento mobile** que pagam as maiores recompensas e levam pesquisadores ao topo do **Hall da Fama do Google (`bughunters.google.com`)**, **Meta Bug Bounty (`bugbounty.meta.com` / Liga HackerPlus)**, **HackerOne** e **Bugcrowd**:

1. **Radar & Sincronização de Escopos (`programs` / `sync`)** — Pesquisa, filtra e ordena programas da HackerOne, Bugcrowd, Google VRP e Meta usando um **QA Advantage Score** (que prioriza APIs GraphQL/RPC, clientes Android e *Safe Harbor* completo). Sincroniza dumps horários públicos e aponta **novos subdomínios adicionados (*first-blood*)** e **novas exclusões**.
2. **Trava Determinística de Escopo & Ponte CyberHuntLab (`check` / `export-scope`)** — Aplica a regra inegociável **Exclusão Vence Qualquer Wildcard** (ex.: `*.google.com` nunca autoriza `-support.google.com`). Exporta com um comando o escopo pronto para o [`cwehunt`](https://github.com/ticarollamas-arch/cwehunt) (`escopo.txt`), [`cyberhuntlab-arsenal`](https://github.com/ticarollamas-arch/cyberhuntlab-arsenal--2-) (`scope_chl.txt`) e [`chattogitbounty`](https://github.com/ticarollamas-arch/chattogitbounty) (`scope.json`).
3. **Auditor Estático Android, Deep-Link & Intent Redirection (`apk-audit`)** — Analisa `AndroidManifest.xml`, pastas descompiladas (`apktool`) ou pacotes `.apk`/`.zip` localmente (com defesas nativas contra **ZipSlip**, **ZipBomb** e **XXE**). Detecta esquemas customizados `BROWSABLE` (`app://`, `fb://`), App Links sem `android:autoVerify="true"`, `ContentProvider` com `grantUriPermissions="true"`, `addJavascriptInterface` e repasse inseguro de `Intent` — cobrindo as categorias de até **$300.000 no Google Mobile VRP** e **$130.000 na Meta**.
4. **Matriz Diferencial Offline de Estado, GraphQL `doc_id` e Google RPC (`state-diff`)** — Scanners tradicionais falham no Google e na Meta porque quase todo tráfego passa por uma única rota (`/api/graphql/` com `doc_id` na Meta, ou `/_/.../batchexecute?rpcids=` no Google). O `state-diff` lê arquivos `.har` gravados nas **suas próprias contas de teste** (Conta A vs. Conta B vs. Conta Bloqueada/Anônima) **100% offline — sem enviar nenhuma requisição para a internet** — e aponta vazamento de dados privados (canários), paridade indevida de campos (BOLA/IDOR) e mutações cruzadas aceitas.
5. **Mapeador Client-Side `postMessage`, OAuth & Agentes de IA (`js-surface`)** — Varre bundles `.js`/`.ts`/`.html` locais procurando handlers `addEventListener("message")` sem validação estrita de `event.origin` (**descartando automaticamente falsos positivos seguros**), `postMessage(..., "*")`, parâmetros `redirect_uri` de OAuth, catálogos de `doc_id`/`rpcids` e sinks de renderização de IA (*Google AI VRP* e *Meta AI*).
6. **Gerador de Relatórios Hall da Fama + Calculadora CVSS 3.1 (`report`)** — Calcula matematicamente o score **CVSS v3.1**, classifica a prioridade **Bugcrowd VRT (`P1–P5`)**, estima a faixa oficial de recompensa do **Google VRP (`T0–T3b`)** e **Meta Bug Bounty (`HackerPlus +30%`)**, e entrega relatórios prontos em **Markdown**, **HTML autônomo** e **card resumido para notas privadas no Discord (`--discord-out`)**.

---

## 🧭 Princípios de Arquitetura (Padrão CyberHuntLab)

```mermaid
flowchart LR
  R[1. Radar H1 · Bugcrowd · Google · Meta] --> S{2. Trava de Escopo<br/>Exclusão > Wildcard}
  S -->|Autorizado| A[3a. Auditoria APK & Deep-Link]
  S -->|Autorizado| D[3b. Matriz Offline HAR GraphQL/RPC]
  S -->|Autorizado| J[3c. Superfície JS postMessage & IA]
  A & D & J --> V[4. Confirmação Manual em Contas Próprias]
  V --> P[5. Relatório Triage-Ready + CVSS 3.1]
```

- **Escopo primeiro (`Scope First`):** nenhuma análise prossegue fora do escopo autorizado; exclusões sempre têm prioridade máxima.
- **Evidência antes de alarme (`Evidence Before Alarm`):** cada item recebe um estado explícito (`suspeita`, `hipotese`, `achado_configuracao` ou `candidato_alta_prioridade`) acompanhado do motivo técnico e de como confirmar manualmente sem causar impacto.
- **Dados sob controle local:** seus arquivos `.har`, `.apk` e relatórios nunca saem do seu computador.

---

## ⚙️ Instalação

**Requisitos:** apenas **Python 3.9 ou superior** (Linux, Kali, Debian/Ubuntu, macOS, Windows ou Termux no Android). Não precisa instalar pacotes externos.

```bash
git clone https://github.com/ticarollamas-arch/hofhunt.git
cd hofhunt

# Rodar imediatamente sem instalar nada:
python3 hofhunt.py --version

# (Opcional) Instalar comando global `hofhunt` dentro de uma venv:
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
hofhunt --version
```

---

## 🚀 Como Utilizar a Ferramenta (Passo a Passo Prático)

> Para explicações detalhadas de todas as opções, playbooks completos para Google/Meta e solução de dúvidas, consulte o **[📘 Manual de Uso Completo (`MANUAL_DE_USO.md`)](MANUAL_DE_USO.md)**.

### Passo 1 — Pesquisar programas de Bug Bounty de alto retorno (`programs` e `sync`)

```bash
# Listar os melhores programas ordenados pelo QA Advantage Score:
python3 hofhunt.py programs

# Filtrar apenas Google VRP ou Meta Bug Bounty:
python3 hofhunt.py programs --platform google_vrp
python3 hofhunt.py programs --platform meta_bounty

# Filtrar programas na HackerOne/Bugcrowd que tenham GraphQL ou apps Android:
python3 hofhunt.py programs --tag graphql
python3 hofhunt.py programs --android-only

# (Opcional, com internet) Sincronizar escopos horários públicos da HackerOne e Bugcrowd:
python3 hofhunt.py sync
```

### Passo 2 — Validar o escopo e exportar para suas outras ferramentas (`check` e `export-scope`)

Antes de tocar qualquer subdomínio, confira se ele está autorizado:

```bash
# Exemplo autorizado (retorna código 0):
python3 hofhunt.py check https://accountscenter.instagram.com -p meta-bug-bounty
# Saída: [OK · AUTORIZADO] accountscenter.instagram.com

# Exemplo bloqueado por exclusão explícita (retorna código 2):
python3 hofhunt.py check https://support.google.com -p google-vrp-web-cloud
# Saída: [BLOQUEADO · FORA DE ESCOPO] support.google.com (exclusão vence wildcard)

# Exportar o escopo pronto para usar no cwehunt, chl e chattogitbounty:
python3 hofhunt.py export-scope meta-bug-bounty -o escopos/meta/
```

### Passo 3 — Auditar aplicativos Android e Deep Links (`apk-audit`)

Passe um `AndroidManifest.xml`, uma pasta descompilada pelo `apktool` ou um arquivo `.apk`:

```bash
python3 hofhunt.py apk-audit examples/AndroidManifest.exemplo.xml -s examples/escopo.exemplo.txt
```

O comando lista todos os Deep Links (`scheme://host/path`), aponta se falta `android:autoVerify="true"`, destaca esquemas customizados expostos ao navegador (`BROWSABLE`) e identifica `ContentProviders` que delegam permissão de URI.

### Passo 4 — Encontrar BOLA e vazamentos em GraphQL / Google RPC sem tocar na rede (`state-diff`)

1. Crie **duas contas de teste suas** (Conta A = dona do dado privado; Conta B = outra conta sua sem permissão).
2. Navegue na funcionalidade alvo com a Conta A e salve o tráfego como `conta_a.har` (DevTools → aba *Network* → *Save all as HAR with content*).
3. Repita a tentativa ou navegação com a Conta B e salve como `conta_b.har`.
4. Rode a comparação diferencial offline passando marcadores privados da Conta A em `--canary`:

```bash
python3 hofhunt.py state-diff \
  --owner examples/conta_a.exemplo.har \
  --other examples/conta_b.exemplo.har \
  --canary "conta_a_privada@exemplo.com,+5531900001111" \
  -s examples/escopo.exemplo.txt
```

### Passo 5 — Mapear superfície JavaScript, `postMessage`, OAuth e IA (`js-surface`)

```bash
python3 hofhunt.py js-surface examples/bundle.exemplo.js
```

Saída resumida:
- Descarta automaticamente listeners seguros (`✓ 1 falso(s) positivo(s) descartado(s)`).
- Extrai todos os `doc_id` / `operationName` de GraphQL e `rpcids` de `batchexecute` encontrados no bundle.
- Aponta linha exata onde `event.origin` não é validado ou usa `.indexOf()` bypassável.

### Passo 6 — Gerar Relatório Nível Hall da Fama (`report`)

Depois de confirmar manualmente o achado nas suas duas contas de teste, gere o relatório completo com cálculo oficial do **CVSS v3.1** e estimativa de recompensa:

```bash
python3 hofhunt.py report \
  --title "BOLA em query GraphQL expõe ponto de contato privado entre contas isoladas" \
  --platform "Meta Bug Bounty" \
  --asset "api.exemplo.com/api/graphql (doc_id=9911223344)" \
  --cwe "CWE-639" \
  --cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" \
  --meta-category contact_deanonymization \
  --interaction zero_click \
  --league diamond \
  -o relatorio_hof.md \
  --html-out relatorio_hof.html \
  --discord-out resumo_discord.md
```

---

## 🖥️ Bancada Visual Interativa (`docs/bancada-hof.html`)

Prefere interface gráfica? Abra o arquivo `docs/bancada-hof.html` diretamente no navegador (funciona **100% offline**, sem servidor e sem internet) para:
- Pesquisar programas e gerar `escopo.txt` com um clique;
- Colar `AndroidManifest.xml` ou trechos `.js` para triagem instantânea no navegador;
- Simular recompensas do **Google VRP** (`T0–T3b`) e **Meta HackerPlus (`+30%`)**;
- Montar e copiar relatórios Markdown prontos para submissão.

---

## 🧪 Executar os Testes Automatizados

```bash
python3 -m unittest discover -s tests -v
```

---

## 📤 Publicar no seu GitHub (`@ticarollamas-arch`)

A partir da sua máquina ou VPS, exporte seu token e publique em um único comando (o token nunca é salvo no código nem no `.git/config`):

```bash
export GITHUB_TOKEN=ghp_seutoken_com_escopo_repo
python3 publish.py --repo hofhunt --public
```

Para atualizar também as descrições `"ZipToGit"` e adicionar *GitHub Topics* nos seus repositórios já existentes:

```bash
python3 scripts/fix_meu_github.py           # Simulação segura (dry-run)
python3 scripts/fix_meu_github.py --apply   # Aplica via API oficial do GitHub
```

---

## ⚖️ Uso Ético e Responsável

Use o **HofHuntBounty** exclusivamente em programas oficiais de Bug Bounty / VDP com autorização vigente e dentro das regras do escopo. Nunca realize testes contra contas de terceiros — utilize sempre contas de teste próprias e confirme manualmente cada evidência antes de reportar.

---

<p align="center">
  Parte do <b>CyberHuntLab</b> · <b>Ana Caroline Lamas</b> · Licença MIT
</p>

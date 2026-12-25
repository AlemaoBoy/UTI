# Requisitos — Navegador Tor-first (codinome `oni`)

> Versão 0.1 — 2026-12-24  
> Base técnica de partida (decisão do debate): **Rust + Arti (Tor) + Gecko (engine/WebExtensions)**.  
> A exigência de leveza máxima reabre a escolha de engine — ver **D-01** em §6.

## 1. Visão e princípios

Navegador desktop focado em privacidade e anonimato via Tor, com análise de sites embutida.

- **Tor-first / fail-closed:** sem bootstrap do Tor não há navegação; o único ponto de saída é o núcleo Tor.
- **Privacidade por padrão:** sem telemetria; anti-tracking e proteção de fingerprint ativos.
- **Compatibilidade:** WebExtensions do Firefox (Gecko).
- **Análise embutida:** adblock nativo, captura de vídeo, auditoria de console/rede/DOM e scanner de dados sensíveis.
- **Análise automática em `.onion`, manual em sites normais.**
- **Dados locais cifrados em repouso; achados críticos em destaque.**
- **Leveza como orçamento mensurável**, não como suposição.

## 2. Requisitos funcionais

### RF-01 — Núcleo Tor e `.onion`

**Escopo**
- `oni-netd` em Rust com Arti embutido; único processo com egress à internet.
- `.onion` v3 validado (56 caracteres base32 + `.onion`); v2 rejeitado.
- DNS sempre remoto via Tor; `.onion` nunca passa pelo resolver do sistema.
- Isolamento de circuitos por aba/site/`.onion` (credenciais SOCKS → token de isolamento do Arti).
- Bridges/pluggable transports configuráveis; estado do Tor no perfil do `oni-netd`.
- Fail-closed: se o bootstrap do Tor falhar, o navegador não inicia.

**Aceite**
- Tor caído → nenhuma janela de navegação abre.
- `.onion` v3 abre com DNS remoto e circuito isolado; processos fora do netd não têm socket externo.
- Suíte de leak tests (DNS, WebRTC, QUIC, DoH, preconnect) verde em CI.

> **Nota v2 (laboratório):** na v2 o Arti sobe **sob demanda** — só quando o usuário
> confirma "Carregar motor Tor?" ao abrir um `.onion` — com clearnet direto e um proxy
> local do `oni-netd` decidindo a rota. O boot Tor-first fail-closed desta RF volta como
> requisito na v3 (Gecko). Fluxo e riscos em `docs/roadmap-v2.md` §1; decisão **D-09**.

### RF-02 — Leveza e desempenho

**Escopo**
- Metas iniciais (a calibrar no spike — §4): 1 janela + 1 aba `.onion` ociosa ≤ ~350 MB RSS; 5 abas ≤ ~600 MB; CPU ocioso < 1%; startup ≤ ~2,5 s.
- Limite de processos do Gecko configurável; abas inativas suspensas/descarregadas; autoplay e mídia bloqueados por padrão; adblock antes da rede; downloads em streaming direto ao disco.
- Capturas de auditoria com caps fixos (RF-06).
- Benchmark de startup/RAM/CPU em CI com fixtures repetíveis.

**Aceite**
- Baseline medido no spike está documentado.
- Nenhuma regressão de performance acima do limite acordado entra sem aprovação.
- Auditoria ativa não eleva o RSS medido da aba acima do cap definido.

### RF-03 — Adblock nativo

**Escopo**
- Bloqueio de rede por listas (EasyList/uBO: domínio, path, terceiros), cosmético e scriptlets.
- Sem extensão externa obrigatória; engine em Rust (ou hook nativo do Gecko) com custo baixo na main thread.
- Listas atualizadas via Tor; cache local; allowlist por site; contador de bloqueios.
- Bloqueio de rede o mais cedo possível (antes de baixar bytes de anúncio).

**Aceite**
- Página de fixture com anúncios/trackers conhecidos fica limpa; allowlist desativa por site.
- Atualização de lista funciona pelo Tor; overhead de CPU dentro do orçamento.

### RF-04 — Download de vídeo

**Escopo**
- Sniffer de mídia a partir do tráfego já descriptografado do Gecko: mp4/webm diretos, HLS (`.m3u8` + segmentos) e DASH (`.mpd` + segmentos).
- Fila, progresso, retomada, remux; gravação em streaming direto ao disco.
- **Sem DRM/EME** (Netflix, Prime etc. não são suportados).

**Aceite**
- Baixa um mp4 direto e um HLS completo de fixture; site com DRM mostra "não suportado".
- Nenhum arquivo grande é carregado inteiro na RAM.

### RF-05 — Scanner de dados sensíveis

**Escopo**
- Analisa HTML, JS, JSON, headers e respostas já recebidas pelo navegador (sem exploração ativa/força bruta).
- Regras para: API keys, Bearer/JWT, cookies de sessão/token, e-mails, PII, endpoints internos, chaves privadas, segredos de configuração.
- Saída por site: achados + evidência (trecho, URL, timestamp, hash), salvos no vault cifrado.
- Classificação `Normal` × `CRITICO` conforme §3.

**Aceite**
- Fixtures com segredos conhecidos são todas detectadas; dados comuns não viram críticos sem regra.
- Relatório é salvo cifrado e vinculado à sessão de auditoria.

### RF-06 — Auditoria ativa (console, rede e DOM)

**Escopo**
- Captura console, requisições de rede (método, URL, status, headers, corpo truncado) e snapshot de DOM/elementos (com seletores).
- **Automático em todo `.onion` visitado** (sujeito a caps e allowlist); **manual em sites normais** via botão na toolbar ao lado da barra de pesquisa/endereço.
- Botão "Auditar este site": dispara captura, gera relatório e oferece "sempre neste site".
- Caps: buffer de rede ≤ 5 MB/aba; corpos ≤ 1 MB; sem mídia em buffer; pausa em background.
- Visualizador de relatório no app; dados no vault.

**Aceite**
- Abrir um `.onion` gera sessão de auditoria automática; abrir um site normal não gera nada até o botão ser clicado.
- Snapshot de DOM contém título, estrutura e seletores; evento de rede tem URL/status/tamanho.
- Exceder cap trunca com marcador visível, nunca cresce sem limite.

### RF-07 — Proteção contra rastreamento

**Escopo**
- Listas de trackers; particionamento de estado/cookies; bloqueio de cookies de terceiros; trim de referrer.
- Proteção de fingerprint: canvas, áudio, WebGL, fontes, tela, timezone/locale; modos Standard / Safer / Safest (base Tor Browser).
- First-party isolation e letterboxing onde aplicável; HTTPS-Only/HTTPS-First.
- Atualização de listas via Tor.

**Aceite**
- Testes de fingerprint/vazamento aprovados; cookies não vazam entre sites; modo Safest bloqueia script conforme definido.

### RF-08 — Proteções convencionais

**Escopo**
- Sandbox e site isolation do Gecko; prompts de permissão (câmera, microfone, localização, clipboard); updates assinados; proteção de download; safe-browsing por lista local; senhas/autofill opcional.

**Aceite**
- Permissões exigem ação explícita; updates com assinatura inválida são recusados; download executável perigoso avisa/bloqueia conforme política.

### RF-09 — Criptografia e proteção de distribuição

**Escopo**
- Vault cifrado em repouso: perfil, histórico, capturas e relatórios — Argon2id + AEAD (ex.: XChaCha20-Poly1305); chave opcionalmente selada no keystore do SO/TPM.
- Builds e updates assinados (Ed25519/minisign) e verificados na instalação/atualização.
- Proteção de cópia best effort: licença proprietária, ativação com vínculo à instalação (opcional), LTO/strip, ofuscação leve, checagem de integridade.
- Limite explícito: binário local não é incopiável; a chave que permite executá-lo está na máquina; ativação não resiste a quem controla o SO.

**Aceite**
- Vault ilegível em repouso sem a senha/chave; update inválido rejeitado; build não contém segredos embutidos.

### RF-10 — Código fechado e licenciamento

**Escopo**
- Código próprio proprietário (repositório privado, sem publicação de fonte).
- Gecko (MPL-2.0): se distribuir binário modificado, disponibilizar a fonte dos arquivos MPL alterados e avisos de licença; não usar a marca "Firefox".
- Arti e demais dependências: manter avisos MIT/Apache-2.0 e licenças exigidas no instalador/sobre.

**Aceite**
- Cada release inclui arquivo de licenças/avisos; nenhum arquivo MPL modificado distribuído sem a obrigação correspondente atendida.

### RF-11 — Gestão de dados e retenção

**Escopo**
- Perfis; retenção configurável por tipo (histórico, capturas, relatórios); wipe; backup/export criptografado.
- Achados `CRITICO` não são apagados por retenção automática — apenas por ação manual com confirmação.
- Exportação de relatórios (JSON e HTML) mantendo o rótulo e destaque de severidade.

**Aceite**
- Wipe remove dados do perfil e do vault; backup restaura em outra instalação com a senha correta; export inclui rótulo/severidade.

### RF-12 — Classificação e destaque de achados (`Normal` × `CRITICO`)

Detalhado em §3. Aplica-se aos três caminhos: auditoria automática `.onion` (RF-06), botão manual (RF-06) e scanner de dados sensíveis (RF-05) — inclusive em sites normais escaneados manualmente.

### RF-13 — Integração nativa de IA

**Escopo**
- Camada unificada de provedores em Rust (Adapter Pattern): `trait AiProvider` com
  *streaming* (SSE) e *tool calling*, permitindo alternar entre modelos sem duplicar
  código. Provedores iniciais:
  - **DeepSeek** (endpoint compatível com OpenAI `/v1/chat/completions`, configurável
    para endpoint local): tarefas pesadas, automações longas e experimentos livres.
  - **OpenAI GPT** e **Anthropic Claude** (APIs oficiais): tarefas de raciocínio fino
    ou análise visual, selecionados no painel lateral (cota preservada).
- Painel lateral de IA no navegador com seletor de provedor/modelo, histórico local da
  conversa (cifrado no vault) e indicador de provedor ativo.
- **Contexto da página:** extração de DOM e texto real (texto limpo, seleção), logs de
  rede/console capturados na aba, e **screenshot da viewport** em base64 para modelos
  multimodais.
- Botão **"Enviar contexto atual para a IA"**: empacota texto limpo da página + logs
  capturados + screenshot no prompt ativo.
- **Tool calling / ações:** ferramentas nativas expostas ao modelo (navegar, abrir aba,
  ler página, rolar, preencher, clicar, capturar tela). Ações sensíveis/destrutivas
  exigem confirmação explícita do usuário.
- **Injeção de ações no nível do motor:** além de JS na página, simular mouse/teclado no
  nível da janela/sistema (Win32) para sites que detectam eventos sintéticos
  (`isTrusted: false`).
- **Segredos e privacidade:** chaves de API nunca no binário, nunca em logs, nunca em
  texto claro no disco (vault cifrado / keystore do SO). Nenhuma chamada a provedor de
  IA sem ação explícita do usuário; aviso antes de enviar contexto de `.onion` a
  provedor externo (o contexto sai pela rota de rede configurada — clearnet direto ou
  Tor conforme o modo ativo).

**Aceite**
- Alternar provedor/modelo no painel sem duplicar código; streaming aparece token a
  token; tool calling executa ferramenta permitida com confirmação quando sensível.
- Texto limpo da página + logs + screenshot são anexados ao prompt pelo botão.
- Nenhuma chave aparece em texto claro no disco, no binário ou nos logs.
- Ações nativas de mouse/teclado geram eventos confiáveis no alvo.

## 2.1 Requisitos não funcionais (RNF)

- **RNF-01 Desempenho:** orçamento §4; benchmarks em CI; sem regressão silenciosa.
- **RNF-02 Segurança:** egress único, fail-closed, cripto em repouso, updates assinados, fuzzing contínuo; Verus/Kani incremental nas funções puras críticas (validação `.onion`, política de rotas, parser SOCKS/config).
- **RNF-03 Privacidade:** zero telemetria; sem chamadas externas além do Tor; logs locais mínimos.
- **RNF-04 Compatibilidade:** WebExtensions do Firefox; SOs alvo definidos em D-02.
- **RNF-05 Qualidade/manutenção:** testes unitários/integração, leak tests, fuzzers; arquitetura multi-processo conforme `docs/arquitetura.md`.
- **RNF-06 Licenciamento:** RF-10.

## 3. Classificação de achados — `Normal` × `CRITICO`

### 3.1 Níveis

| Nível | Rótulo exibido | Gatilhos (resumo) | Tratamento |
|---|---|---|---|
| `Normal` | `Site X-----.onion Normal` | informação pública, achados informativos, headers, cookies não privilegiados, endpoints sem acesso sensível | salvo em `findings/normal/`; seção comum |
| `CRITICO` | `Site X-----.onion CRITICO` | token de autenticação/sessão, acesso a painel admin, dados de outros usuários, segredos que dão acesso, bypass de autorização | salvo em `findings/critico/`; destaque vermelho, topo da lista, notificação |

### 3.2 Gatilhos de `CRITICO`

Achado é `CRITICO` quando o conteúdo recebido indicar, isoladamente ou por correlação:
- **Token de autenticação/sessão:** JWT, bearer, cookie de sessão, API key com privilégio, token de reset/impersonação.
- **Acesso a painel administrativo/rota privilegiada:** credenciais, chaves ou URL de painel admin com indício de acesso; resposta de API administrativa.
- **Dados de outros usuários:** PII, mensagens, pedidos, faturas, contas ou registros de terceiros retornados ao navegador.
- **Segredos de configuração:** chave privada, `.env`/backup exposto, credencial de banco/serviço.
- **Bypass de autorização:** IDOR/controle de acesso ausente evidenciado nos dados retornados.
- **Correlação:** combinação de achados `Normal` que, juntos, dão acesso (ex.: URL de admin + token).

Cada gatilho tem `rule_id` e categoria; a classificação automática pode ser revisada manualmente (registrada).

### 3.3 Rótulo e armazenamento

- Rótulo exibido: `Site X-----.onion Normal` ou `Site X-----.onion CRITICO` — `Site X` é o título/slug do site e `X-----.onion` representa o domínio `.onion` real. Os sufixos são exatamente ` Normal` e ` CRITICO`.
- Layout no vault:

```text
vault/
  findings/
    normal/
      Site X-----.onion Normal/
        report.json
        evidence/
    critico/
      Site X-----.onion CRITICO/
        report.json
        evidence/
```

- Nome de pasta/arquivo sanitizado (sem `<>:"/\|?*` e caracteres de controle; limite de tamanho); colisão recebe sufixo hash curto.
- Índice (SQLite cifrado ou JSON cifrado) com os campos:  
  `id`, `label`, `level` (`NORMAL` | `CRITICO`), `host`, `url`, `title`, `source` (`auto_onion` | `manual_clearnet`), `category`, `rule_id`, `captured_at`, `evidence_hash`, `status`.

### 3.4 Destaque e comportamento

- Achados `CRITICO` aparecem **sempre antes** dos `Normal` em qualquer lista, relatório, exportação e busca padrão.
- Badge vermelho `CRITICO`; `Normal` com badge neutro `Normal`.
- Aba/seção fixa "Críticos" com contador no topo do vault.
- Notificação imediata ao detectar `CRITICO` (automático em `.onion`); no scan manual, tela de resultado com destaque.
- Exclusão de `CRITICO`: somente manual, com confirmação; retenção automática nunca apaga.
- Reclassificação manual: pede confirmação, grava `de → para`, motivo e timestamp.
- Exportação: JSON mantém `level`; HTML usa banner/caixa vermelha para `CRITICO`; nome do arquivo mantém o rótulo (`... CRITICO.html`).

### 3.5 Aceite (RF-12)

- Achado que casa regra crítica é salvo em `findings/critico/` com rótulo sufixo ` CRITICO`, badge vermelho e listado antes dos normais.
- Achado comum é salvo em `findings/normal/` com sufixo ` Normal`.
- Export HTML/JSON preserva nível e destaque.
- Reclassificação e exclusão de crítico são registradas (audit trail).

## 4. Orçamento de desempenho (metas iniciais)

| Métrica | Meta inicial (calibrar no spike) |
|---|---|
| 1 janela + 1 aba `.onion` ociosa | ≤ ~350 MB RSS |
| 5 abas | ≤ ~600 MB RSS |
| CPU ocioso | < 1% |
| Startup | ≤ ~2,5 s |
| Captura de rede | ≤ 5 MB/aba; corpo ≤ 1 MB |
| Download de vídeo | streaming direto ao disco |

Regra: medir o baseline do Gecko/Tor Browser antes de fechar número final.

### 4.1 Medição — protótipo v1 (Rust + WebView2, 1 aba, 8–9 s após abrir)

| Componente | Working set | Memória privada |
|---|---|---|
| `oni-v1.exe` (casca Rust, debug) | ~23 MB | ~4 MB |
| 6 × `msedgewebview2.exe` (chrome UI + aba + rede + GPU + utilitários) | ~353 MB | ~181 MB |
| **Total (9 processos)** | **~395 MB** | **~187 MB** |

Release (1 aba `example.com`, 8 s): 9 processos, ~402 MB WS, ~201 MB privados
(`oni-v1.exe` ~20 MB WS / ~3,5 MB privados; binário ~1 MB). A diferença para o
debug é ruído de medição/cache; o custo está no WebView2.

Leitura: o Rust não torna a v1 mais leve que Chrome/Edge/Brave porque o motor é o
mesmo Chromium via WebView2 (~300–450 MB para 1 aba leve); o custo extra é o
webview de chrome (2º renderer). Metas de redução: suspender/descarregar abas
inativas, UI nativa sem webview, adblock na rede antes do download, limites de
processos/abas, release em vez de debug. Medir com a soma de working set e
memória privada da árvore de processos (`Win32_Process` por `ParentProcessId`).

## 5. Roadmap de entrega (MVP)

> Sequenciamento detalhado por prioridade (v2+): `docs/roadmap-v2.md`.

1. **Spike de base:** Firefox ESR/Tor Browser + Arti; medir baseline; abrir `.onion`; carregar `.xpi`; provar captura via DevTools.
2. **Núcleo privado:** Tor-only fail-closed; anti-tracking/hardening base; botão de auditoria manual (console/rede/DOM); scanner v1 + vault cifrado; RF-12.
3. **Extras:** adblock nativo com listas; auditoria automática `.onion` com caps; sniffer/downloader mp4 e HLS.
4. **Produto:** fingerprint completo, DASH, updates assinados, ativação/ofuscação, fuzzing/verificação incremental, packaging. Rattle somente como P&D de componente isolado, fora do produto.

## 6. Decisões em aberto

| ID | Decisão | Opções | Recomendação atual |
|---|---|---|---|
| D-01 | Engine × leveza | Gecko com orçamento × reavaliar (Servo/engine própria) | Gecko na v1; medir no spike |
| D-02 | SOs alvo | Linux / Windows / macOS | definir um primeiro |
| D-03 | Definição de "dados sensíveis" | só conteúdo público × incluir cookies/sessões | definir lista final de padrões |
| D-04 | Vídeo | mp4/webm × HLS × DASH; sem DRM | mp4/HLS na v1, DASH depois |
| D-05 | Distribuição | só uso próprio × produto para terceiros | define licença, ativação, suporte |
| D-06 | UI | chrome Gecko × UI própria | produto: chrome Gecko; protótipo v1: chrome próprio em HTML/CSS/JS sobre `wry` (WebView2) |
| D-07 | Nome/domínio do produto | — | decidir antes do site |
| D-08 | Retenção/backup | padrões e prazos | definir por tipo de dado |
| D-09 | Motor Tor na v2 | subir no boot × sob demanda com prompt em `.onion` | Arti sob demanda + proxy local do `oni-netd` na v2; Tor-first fail-closed no boot na v3 (`docs/roadmap-v2.md` §1) |
| D-10 | Adblock | uBO embutido (Gecko) × engine própria × híbrido | v2: engine própria na rede via proxy; v3: decidir uBO assinado × nativa cosmética |
| D-11 | Integração de IA | painel lateral nativo com adapter multi-provedor × extensão | v2: adapter Rust (`AiProvider`) + painel lateral; DeepSeek/GPT/Claude; chaves no cofre; contexto DOM+logs+screenshot; tool calling e input nativo (RF-13) |

## 7. Documentos relacionados

- `docs/roadmap-v2.md` — prioridades, etapas, ideias salvas e roadmap v2+.
- `docs/versoes.md` — esquema de versionamento (v2.1 … v2.9, v3, v3.1 …) e o que entra em cada versão.
- `docs/arquitetura.md` — arquitetura de referência.
- `docs/site.md` — plano do site público do projeto.

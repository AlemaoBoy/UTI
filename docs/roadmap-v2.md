# Roadmap v2+ — prioridades, etapas e ideias salvas

> Status: 2026-12-25. Branch `v2`. A v1 está congelada na tag `v1.0.0` e em
> `backups/v1.0.0/` — **`v1/` e `backups/v1.0.0/` não são editados**.
> Base de partida: v1 (Rust + tao + wry/WebView2). Alvo de produto: Gecko + Arti (v3).
> Relacionado: `docs/requisitos.md`, `docs/arquitetura.md`.

## 1. Ideia salva — motor Tor embutido sob demanda (v2)

Um Arti embutido/reduzido, carregado só quando o usuário quer abrir um `.onion`.

**Fluxo**

1. O usuário digita ou clica num `.onion` v3 (já validado por `oni-policy`) com o motor Tor desligado.
2. O chrome mostra o aviso **"Endereço .onion — carregar motor Tor?"** com
   `[Carregar]` `[Cancelar]` e um checkbox "não perguntar novamente nesta sessão".
3. Ao confirmar, o `oni-netd` sobe o Arti sob demanda e o progresso do bootstrap aparece
   na UI ("Conectando ao Tor… 25%").
4. Terminado o bootstrap, a navegação segue pelo túnel e a página carrega.
   Se cancelar, nada sai da máquina para aquele endereço.
5. O motor fica disponível para os próximos `.onion` até ser descarregado
   (botão de desligar).

**Por que funciona sem recriar abas:** o WebView2 só aceita proxy na criação do
ambiente (confirmado no fonte do wry 0.58: `ProxyConfig::Socks5` vira
`--proxy-server=socks5://host:porta` nas opções do ambiente). Então o navegador fica
**sempre** apontando para um proxy local do `oni-netd` (`socks5://127.0.0.1:<porta>`),
e o proxy decide a rota:

| Destino | Motor Tor desligado | Motor Tor ligado |
|---|---|---|
| `.onion` | recusa com aviso (sem DNS) | encaminha para o Arti |
| clearnet | conexão direta (como na v1) | direta, ou via Arti se o modo "tudo pelo Tor" estiver ativo |

- `.onion` nunca vai para o resolver do sistema: o proxy recebe o hostname no pedido
  SOCKS5 e decide antes de qualquer resolução.
- Flags anti-vazamento via `additional_browser_args` do wry (`--disable-quic`, sem
  prefetch/background networking quando aplicável; WebRTC restrito), validadas com
  leak tests.
- O mesmo `oni-netd`/proxy serve depois para o Gecko (v3).

**Estimativa:** 1–3 dias para a primeira versão funcional (inclui prompt, lazy start e
status de bootstrap).

**Riscos e pontos de atenção**

- Bootstrap demora 5–20 s na primeira vez; depois usa cache.
- Bridges/pluggable transports no Arti ainda são mais limitados que no Tor C.
- "Clearnet direto + `.onion` via Tor" não esconde o IP de sites clearnet nem resolve
  fingerprint — isso é o modo Tor completo da v3.
- WebView2 é runtime fechado: anti-fingerprint e garantia de zero vazamento só no
  Gecko hardened.
- Build do Arti (`arti-client` 0.49) no Windows GNU pode esbarrar em `ring`/`aws-lc-rs`;
  fallback temporário é o `tor.exe` oficial com o mesmo contrato do `oni-netd`.
- Consumo: aloca só quando o motor liga (dezenas de MB, a medir).

**Critério de aceite:** `.onion` v3 real abre via Tor; clearnet continua abrindo;
com Tor desligado o `.onion` é recusado sem consulta DNS; `check.torproject.org` sem
vazamento de DNS/WebRTC/QUIC.

## 2. Ranking das etapas pedidas

As 8 linhas enviadas viram **6 etapas** (dois pares são o mesmo tema:
"Segurança base"/"Sistemas de segurança base" = fundação + módulos;
"Configurações"/"Menu de configurações" = modelo persistente + tela).

Ordem de **prioridade e importância** (o que depende do quê e o que protege o resto):

| # | Etapa | O que cobre | Por que nesta posição | Esforço |
|---|---|---|---|---|
| 1 | **Segurança base** (fundação) | modelo de ameaça; proxy local fail-closed; IPC validado com caps; CSP do chrome; permissões de webview (câmera/mic/localização/clipboard negados por padrão); segredos fora do binário; config store versionado | Tudo depende disso; Tor, adblock, settings e about: sem base herdam vazamentos. O config store nasce aqui | M |
| 2 | **Sistema `about:` / `oni://`** | roteador de URLs internas + páginas: versão, licenças, estado do Tor, diagnóstico de vazamento, histórico, downloads, relatórios | É a plataforma de páginas internas: habilita início, config, status e diagnóstico. Pequeno e multiplicador | P–M |
| 3 | **Aba/janela inicial** | nova aba/hub: busca, atalhos, chip de proteção/Tor, recentes; sem recursos remotos que gerem requisições | Primeira impressão e hub diário; pequeno; depende do about: | P |
| 4 | **Funcionalidades padrão de navegador** | histórico UI, downloads, favoritos, achar na página, zoom, menu de contexto, páginas de erro, restaurar sessão, permissões de site, imprimir | Transforma o protótipo em navegador usável; entregar em fatias (essenciais primeiro) | G |
| 5 | **Adblock (uBO ou próprio)** | engine própria na camada de rede via proxy (listas, allowlist, contador, update via Tor); cosmético/scriptlets e uBO assinado exigem Gecko | Valor alto de privacidade/performance, mas no WebView2 só a camada de rede é completa; depende do proxy/engine | M (rede) + M/G (cosmético) |
| 6 | **Configurações + menu de configurações** | schema versionado + tela com opções reais (Tor, privacidade, listas, retenção, aparência) | O store nasce no #1; a UI só compensa quando existem opções de verdade para configurar | M |

**Mapa das 8 linhas originais → ranking:**

| Linha enviada | Onde caiu |
|---|---|
| Segurança base | #1 (fundação) |
| Sistemas de segurança base | #1 (fundação) + módulos de segurança nas fases B/C (Tor, vault, scanner, auditoria) |
| Sistema tipo o "about:" do Firefox | #2 |
| Aba/janela inicial | #3 |
| Funcionalidades padrão de navegador | #4 |
| Integrar o uBlock ou desenvolver nossa própria versão | #5 |
| Configurações | #6 (modelo persistente) |
| Menu de configurações | #6 (tela) |

**Recomendação no adblock:** na v2 (WebView2) não dá para carregar o uBlock Origin
(WebView2 não tem runtime WebExtensions); fazer a engine própria em Rust dentro do
proxy (`oni-netd`), bloqueando antes de baixar bytes. Na v3 (Gecko), decidir entre
embutir o `uBlock0_1.78.2.firefox.signed.xpi` assinado (GPL-3.0: manter aviso de
licença; não modificar a fonte — modificações obrigam publicar a fonte alterada)
ou estender a engine própria com cosmético/scriptlets nativos do Gecko.

## 3. Etapas que faltam (não estavam na lista)

| Onde entra | Etapa | Por quê | Esforço |
|---|---|---|---|
| **#2 do roadmap unificado** (entre a fundação e o about:) | **Motor Tor sob demanda** (`oni-netd` + Arti embutido + proxy local + prompt "Carregar motor Tor?") | A ideia salva na §1; maior valor atual e compartilha o proxy da fundação | P–M |
| Fase B | **Anti-tracking base** (cookies de terceiros, referrer trim, HTTPS-Only, WebRTC/QUIC/DNS, listas de trackers) | Privacidade prometida no produto; parte no proxy/WebView2, parte só no Gecko | M |
| Fase C | **Vault cifrado + retenção/wipe** (Argon2id + XChaCha20-Poly1305; chaves no keystore do SO) | Pré-requisito de auditoria, scanner, achados e histórico sensível | M |
| Fase C | **Scanner de dados sensíveis + classificação `Normal`/`CRITICO`** | Diferencial do produto (RF-05/RF-12) | M |
| Fase C | **Auditoria ativa console/rede/DOM** (auto em `.onion`, botão manual em clearnet, caps, visualizador/export) | Diferencial do produto (RF-06) | M–G |
| Fase B | **Integração nativa de IA** (RF-13) | Painel lateral + `trait AiProvider` (streaming SSE + tool calling) para DeepSeek, GPT e Claude; contexto DOM/texto/logs/screenshot; botão "Enviar contexto atual para a IA"; ferramentas nativas com confirmação; input nativo (Win32) para eventos confiáveis; chaves só no vault/keystore. Dois incrementos: v2.7 (núcleo: adapter + painel + texto/logs) e v2.8 (screenshot + tool calling + input nativo) | G |
| Fase B/C | **Download de vídeo** (mp4/webm, HLS; DASH depois; sem DRM) | RF-04; o sniffer depende de captura de tráfego — mais fácil no Gecko; no WebView2 exige spike via CDP | G |
| Antes da v3 | **Decisão de engine + toolchain Gecko (MSVC/clang/Node)** | Bloqueio de ambiente: este PC não tem VS Build Tools; sem isso não compila Gecko/Tor Browser | M |
| Fase D | **Updates assinados, instalador, licenças (MPL do Gecko, MIT/Apache do Arti), ativação/ofuscação leve** | RF-09/RF-10; distribuição fechada | M–G |
| Transversal | **QA/CI: leak tests, fuzzers (`.onion`, SOCKS, regras), benchmarks RSS/startup, smoke E2E** | Garante que segurança e leveza não regridem | M contínuo |
| Transversal | **Acessibilidade, i18n pt-BR, páginas de erro/offline, telemetria zero** | Qualidade básica de produto | P–M |

Fora das etapas técnicas, continuam em aberto decisões de produto: D-01 a D-05,
D-07 e D-08 em `docs/requisitos.md` §6.

## 4. Roadmap unificado (ordem sugerida)

### Fase A — v2.1–v2.4: fundação, Tor sob demanda e páginas internas

1. **v2.1** Segurança base: proxy local fail-closed + IPC/CSP/permissões + config store.
2. **v2.2** `oni-netd` + Arti sob demanda + prompt "Carregar motor Tor?" + status/bootstrap
   + flags anti-vazamento no WebView2.
3. **v2.3** `about:`/`oni://`: versão, licenças, estado do Tor, diagnóstico de vazamento
   + aba/janela inicial.
4. **v2.4** Funcionalidades padrão essenciais: histórico UI, downloads, achar na página,
   zoom, páginas de erro, permissões de site.

Aceite: `.onion` v3 real carrega via Tor; clearnet normal; sem Tor, `.onion` é recusado
sem DNS; leak test básico verde; smoke E2E atualizado.

> Numeração de versões e tags: `docs/versoes.md`. Ao concluir cada etapa, commitar na
> branch `v2` e criar a tag anotada `vX.Y` correspondente.

### Fase B — v2.5–v2.8: privacidade, utilidade e IA

6. **v2.5** Adblock próprio na camada de rede (proxy): listas EasyList/uBO, allowlist,
   contador, atualização via Tor.
7. **v2.6** Menu de configurações com as opções que já existem + anti-tracking base e
   proteções convencionais (permissões, cookies de terceiros, referrer, HTTPS-Only,
   WebRTC/QUIC/DNS).
8. **v2.7** Integração nativa de IA — núcleo: crate `oni-ai` com `trait AiProvider`
   (streaming SSE + tool calling), adaptadores DeepSeek (endpoint compatível OpenAI,
   configurável para local), OpenAI GPT e Anthropic Claude; painel lateral com seletor
   de provedor/modelo; chaves cifradas no vault/keystore; contexto de texto limpo da
   página + logs de rede/console + botão "Enviar contexto atual para a IA".
9. **v2.8** Integração nativa de IA — contexto e ações: screenshot da viewport em
   base64 (multimodal), tool calling com ferramentas nativas (navegar, abrir aba, ler,
   rolar, preencher, clicar, capturar) com confirmação para ações sensíveis; injeção
   nativa de mouse/teclado (Win32) para eventos confiáveis; download de vídeo
   (mp4/webm + HLS) como spike via CDP ou adiado para o Gecko.

### Fase C — v2.9–v3.1: diferenciais de segurança

10. **v2.9** Vault cifrado + retenção/wipe.
11. **v3.0** Scanner de dados sensíveis + classificação `Normal`/`CRITICO`.
12. **v3.1** Auditoria ativa (auto `.onion` + botão manual) + visualizador/export
    HTML/JSON.

Motor de regras, vault e classificação como crates Rust independentes de engine, para
reaproveitar no Gecko.

### Fase D — v3.2+: Gecko + Arti (produto)

13. **v3.2** Resolver toolchain (MSVC/clang/Node) + spike Gecko/Tor Browser (abrir
    `.onion`, carregar `.xpi`, captura via DevTools, baseline de RAM/startup).
14. **v3.3** Gecko + Arti fail-closed no boot, proxy/DNS remoto, WebExtensions.
15. **v3.4** uBO assinado embutido (sem modificar; manter avisos GPL-3.0) ou engine
    nativa cosmética + scriptlets.
16. **v3.5** Anti-fingerprint, isolamento por origem, circuitos por aba/site, modos
    Standard/Safer/Safest, letterboxing.
17. **v3.6** Updates assinados, instalador, licenças, ativação/ofuscação leve, site
    público.

## 5. Decisões pendentes (novas)

| ID | Decisão | Opções | Recomendação atual |
|---|---|---|---|
| D-09 | Motor Tor na v2 | subir no boot × sob demanda com prompt em `.onion` | v2: Arti sob demanda + proxy local do `oni-netd`; v3: Tor-first fail-closed no boot |
| D-10 | Adblock | uBO embutido (Gecko) × engine própria × híbrido | v2: engine própria na rede via proxy; v3: decidir uBO assinado × nativa cosmética |
| D-11 | Integração de IA | painel lateral nativo com adapter multi-provedor × extensão | v2: adapter Rust `AiProvider` (SSE + tool calling) + painel lateral; DeepSeek/GPT/Claude; chaves no cofre; contexto DOM+logs+screenshot; input nativo |

## 6. Legenda de esforço

P ≈ 1–2 dias · M ≈ 3–10 dias · G ≈ 2–4 semanas · GG > 1 mês.
Estimativas grossas para uma pessoa, sem contar imprevistos de toolchain/engine.

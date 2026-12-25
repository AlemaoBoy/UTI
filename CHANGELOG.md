# Changelog — oni

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).
Cada versão entregue na branch `v2` recebe commit e tag anotada `vX.Y`
(ver `docs/versoes.md`). A v1 está congelada na tag `v1.0.0`.

## [v2.3] — 2026-12-25 — Páginas internas `about:`/`oni://` e aba inicial

### Adicionado
- Protocolo `oni` nos webviews de aba via workaround do wry
  (`http://oni.<page>` → `oni://<page>`): páginas do `oni-about` renderizadas
  localmente com CSP estrita e `Cache-Control: no-store`, sem rede e sem exigir
  Tor mesmo com "tudo pelo Tor" ligado.
- Página inicial padrão `oni://start` (sem rede) com formulário de busca
  (DuckDuckGo) e navegação para as demais páginas internas (`version`,
  `licenses`, `tor`, `leak`, `history`, `downloads`, `notfound`).
- Omnibox aceita `oni://...` e aliases `about:` (`version`, `licenses`, `tor`,
  `leak`, `history`, `downloads`, `start`/`newtab`/`home`/`blank`); a aba guarda
  e exibe a URL canônica `oni://...`.
- IPC interno das páginas (`{"type":"internal","action":...}`): `navigate`,
  `search`, `torStart`, `torStop`, `setRouteAll` (persiste em `oni-config` e
  atualiza o roteamento do `oni-netd`), `historyClear` (limpa o histórico em
  disco e o instantâneo das páginas). Só é aceito da aba ativa quando ela é
  interna; páginas externas não conseguem disparar ações internas.
- Instantâneo (`AboutState`) atualizado a cada mudança de estado do Tor, de
  configuração ou de histórico; páginas internas abertas refletem o novo estado.
- Histórico não registra páginas internas; visitas clearnet continuam sendo
  gravadas e aparecem em `oni://history` (mais recentes primeiro, até 200).
- Indicador de segurança do omnibox trata `oni://` como origem segura.
- `--smoke` estendido: aba inicial `oni://start` carrega com título próprio;
  navegação `oni://version` pelo omnibox; IPC interno real navega para
  `oni://tor` e `oni://history`; conteúdo e título de cada página conferidos.

### Alterado
- `oni-about` exporta `CSP` para reutilização pelo host.
- `v2/Cargo.toml` 2.3.0; nova dependência local `oni-about`.

## [v2.2] — 2026-12-25 — Motor Tor sob demanda

### Adicionado
- Diálogo nativo do motor Tor (`v2/ui/dialog.html`): prompt
  "Endereço .onion — carregar motor Tor?" com `[Carregar]` / `[Cancelar]` e
  checkbox "não perguntar nesta sessão", tela de progresso
  ("Conectando ao Tor… N%") e tela de erro com `[Tentar novamente]`.
- Chip de status do Tor no chrome (`Tor: desligado` / `N%` / `pronto` / `erro`):
  clique inicia, cancela ou desliga o motor; toast de status diferencia avisos
  e erros.
- Navegação `.onion` com motor desligado é cancelada antes de qualquer DNS/socket
  e abre o prompt; `[Carregar]` inicia o Arti sob demanda e, ao ficar pronto, a
  navegação pendente é retomada. `[Cancelar]` no prompt ou no progresso para o
  motor e não navega. "não perguntar nesta sessão" passa a iniciar o Tor
  automaticamente para `.onion` seguintes.
- `route_clearnet_via_tor` (tudo pelo Tor) fail-closed: clearnet exige motor
  pronto; sem Tor, a navegação também é cancelada e enfileirada até o prompt.
- IPC do diálogo validado por origem (`about:blank`/`data:text/html`) e teto de
  2 KiB; payloads de script escapam `<`, `>`, `&`, U+2028 e U+2029.
- `--smoke` estendido: `.onion` sem Tor abre o prompt sem navegar; cancelar
  fecha o diálogo; carregar mostra progresso e cancelar derruba o motor.

## [v2.1] — 2026-12-25 — Segurança base

### Adicionado
- `crates/oni-config`: configurações versionadas (`SCHEMA_VERSION = 1`) com
  escrita atômica, `.bak` de recuperação e migração; seções `tor` e `privacy`.
- `crates/oni-about`: contrato e renderização das páginas internas
  (`oni://start`, `version`, `licenses`, `tor`, `leak`, `history`, `downloads`,
  `notfound`) com CSP estrita e API de dados (`Data`, `HistoryRow`, `DownloadRow`).
- `crates/oni-netd`: proxy SOCKS5 local (somente loopback, CONNECT-only, sem
  autenticação), tabela de rotas fail-closed, recusa de `.onion` sem motor Tor
  (sem DNS), encaminhamento direto de clearnet, roteamento de `.onion`/tudo pelo
  Tor via motor Arti embutido (0.49) iniciado sob demanda com progresso.
- `v2/`: aplicativo WebView2 da v2.1 — abas, omnibox, layout, histórico
  (`HistoryStore`), proxy local obrigatório no boot (sem `oni-netd` não inicia),
  validação de origem e limite de bytes na IPC do chrome e do conteúdo,
  permissões de webview negadas por padrão, CSP estrita no chrome, flags
  anti-vazamento (`--disable-quic`, política WebRTC sem UDP fora do proxy,
  `--dns-prefetch-disable`, sem background networking, sem pings).
- `v2/build.ps1`: build Windows (GNU) com import library do `sqlite3.dll` para
  o Arti e cópia da DLL ao lado do executável.
- `v2 --smoke`: verificação ponta a ponta (IPC do chrome, carga de página via
  proxy local, nova aba/fechar aba, bloqueio de `javascript:` com status).

### Segurança
- `javascript:`, `data:`, `file:` e demais esquemas perigosos seguem bloqueados
  pela `oni-policy`; `.onion` sem Tor é recusado antes de qualquer DNS.
- Endereços `.onion` malformados (não-ASCII, controle, espaço vazio) são
  rejeitados no `oni-netd`, com defesa em profundidade no `connect_direct`.
- Credenciais/segredos não entram em log nem em texto claro nesta etapa.

## [v1.0.0] — 2026-12-24 — Protótipo v1 (congelado)

- Casca Rust + WebView2: janela, abas, omnibox, navegação clearnet direta.
- Snapshot congelado em `backups/v1.0.0/` e tag `v1.0.0` na branch `main`.

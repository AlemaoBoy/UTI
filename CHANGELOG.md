# Changelog — oni

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).
Cada versão entregue na branch `v2` recebe commit e tag anotada `vX.Y`
(ver `docs/versoes.md`). A v1 está congelada na tag `v1.0.0`.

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

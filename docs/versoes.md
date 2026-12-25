# Versões do oni — esquema e histórico

> Regra: cada etapa concluída vira uma versão `vX.Y` na branch `v2`, com commit e tag
> anotada. Ao chegar em `vX.9`, o próximo marco sobe para `v(X+1)` (sem `.0`).
> Ex.: `v2.9` → `v3` → `v3.1` → … → `v3.9` → `v4`.
> A v1 está congelada na tag `v1.0.0` (branch `main`, backup em `backups/v1.0.0/`).

## Mapa de versões

| Versão | Etapa | Conteúdo principal | Status |
|---|---|---|---|
| `v2.1` | Segurança base | `oni-config` versionado, CSP estrita no chrome, IPC validado por origem + caps, permissões de webview negadas por padrão, flags anti-vazamento, base do proxy local fail-closed | concluído |
| `v2.2` | Motor Tor sob demanda | `oni-netd`: proxy SOCKS5 local (CONNECT-only, loopback), roteamento `.onion`/clearnet, Arti 0.49 embutido sob demanda, estado/progresso do bootstrap, prompt "Carregar motor Tor?" + diálogo nativo, chip do Tor, cancelamento e retomada da navegação pendente | concluído |
| `v2.3` | `about:`/`oni://` + aba inicial | `oni-about`: páginas internas (início, versão, licenças, Tor, diagnóstico de vazamento, histórico, downloads, notfound) servidas pelo protocolo `oni` local, aba inicial `oni://start`, ações internas (navegar, buscar, Tor, tudo pelo Tor, limpar histórico) | concluído |
| `v2.4` | Essenciais de navegador | histórico UI com filtro, downloads, achar na página, zoom, páginas de erro, permissões de site | concluído |
| `v2.5` | Adblock de rede | engine própria no proxy: listas EasyList/uBO, allowlist, contador, update via Tor | concluído |
| `v2.6` | Configurações + anti-tracking base | menu de configurações com opções reais; cookies de terceiros, referrer, HTTPS-Only, WebRTC/QUIC/DNS | concluído |
| `v2.7` | IA nativa — núcleo | crate `oni-ai`: `trait AiProvider` (SSE streaming + tool calling), adaptadores DeepSeek/OpenAI/Claude, painel lateral, chaves no cofre, contexto texto/DOM + logs, botão "Enviar contexto atual para a IA" | concluído |
| `v2.8` | IA nativa — contexto e ações | screenshot da viewport (multimodal), tool calling com ferramentas nativas + confirmação, input nativo mouse/teclado (Win32); download de vídeo (spike) | concluído |
| `v2.9` | Vault cifrado | Argon2id + XChaCha20-Poly1305, backup criptografado portátil, retenção por tipo (histórico, capturas, relatórios; CRITICO preservado), exportação JSON/HTML com rótulo/severidade, wipe confirmado | concluído |
| `v3` | Scanner + classificação | scanner de dados sensíveis; `Normal` × `CRITICO`; `vault/findings/{normal,critico}/`; destaque e ordem | planejado |
| `v3.1` | Auditoria ativa | console/rede/DOM com caps; automática em `.onion`, manual em clearnet; visualizador/export | planejado |
| `v3.2` | Toolchain Gecko | MSVC/clang/Node + spike Gecko/Tor Browser; baseline de RAM/startup | planejado |
| `v3.3` | Gecko + Arti fail-closed | produto Tor-first: proxy/DNS remoto, WebExtensions | planejado |
| `v3.4` | uBO / engine cosmética | uBO assinado embutido (sem modificar, avisos GPL-3.0) ou engine nativa + scriptlets | planejado |
| `v3.5` | Anti-fingerprint | isolamento por origem, circuitos por aba/site, Standard/Safer/Safest, letterboxing | planejado |
| `v3.6` | Distribuição | updates assinados, instalador, licenças, ativação/ofuscação leve, site | planejado |

## Regras de entrega

- Código novo fica em `crates/` (independentes de engine) e `v2/` (app WebView2).
- `v1/` e `backups/v1.0.0/` nunca são editados.
- Cada versão: testes verdes, build debug e release, smoke E2E quando aplicável,
  `CHANGELOG.md` atualizado, commit e tag anotada `vX.Y`.
- `docs/roadmap-v2.md` é a fonte do sequenciamento; este arquivo é o histórico.

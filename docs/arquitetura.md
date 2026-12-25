# Arquitetura de referência — Navegador Tor-first (codinome `oni`)

> Versão 0.1 — 2026-12-24  
> Relacionado: `docs/requisitos.md`, `docs/roadmap-v2.md`, `docs/site.md`.

## 1. Resumo

Produto multi-processo: o **Gecko** (C++/JS) fornece engine, JavaScript e WebExtensions do Firefox; o **Rust** é dono do núcleo Tor (Arti), política de rede, supervisor, auditoria, adblock, downloads, vault, atualizações e, depois, UI própria. **Nenhum processo além do `oni-netd` tem egress à internet.**

```text
┌───────────────────────────┐
│ oni-supervisor (Rust)     │  boot, sandbox, kill switch
└─────────────┬─────────────┘
              │ sobe e supervisiona
┌─────────────▼─────────────┐  IPC  ┌───────────────────────────┐
│ UI shell (Rust, fase 2)   │◄─────►│ Gecko browser/chrome      │ C++/JS
└───────────────────────────┘       └─────────────┬─────────────┘
                                                  │ isolamento por site
                                    ┌─────────────▼─────────────┐
                                    │ Gecko content processes   │ DOM/JS/render
                                    └─────────────┬─────────────┘
                                                  │ SOCKS5 local + DNS remoto
                                    ┌─────────────▼─────────────┐
                                    │ oni-netd (Rust + Arti)    │──► Tor ──► clearnet/.onion
                                    └───────────────────────────┘
```

## 2. Processos

| Processo | Stack | Papel | Egress |
|---|---|---|---|
| `oni-supervisor` | Rust | Boot ordenado, sandbox, crash recovery, kill switch | Não |
| `oni-netd` | Rust + Arti | Único cliente Tor: circuitos, `.onion` v3, DNS remoto, bridges | **Sim — só via Tor** |
| `oni-policy` | Rust (lib/serviço) | Valida `.onion` v3, classifica URL, decide rota e isolamento | Não |
| Gecko browser/chrome | C++/JS | Abas, navegação, chrome, runtime de WebExtensions | Só proxy local |
| Gecko content | C++/JS | DOM, JS, renderização; isolado por site | Só proxy local |
| `oni-audit` | Rust | Coletor via bridge DevTools (console/rede/DOM), caps e classificação de achados | Não |
| `oni-adblock` | Rust | Engine de listas (rede/cosmético) | Via Gecko/netd |
| `oni-downloads` | Rust | Sniffer e gerenciador mp4/HLS/DASH | Via Gecko/netd |
| `oni-vault` | Rust (lib) | Cripto e índice de perfil, capturas e relatórios | Não |
| `oni-updater` | Rust | Updates assinados via Tor | Não (fala com netd) |
| `oni-ui` | Rust (fase 2) | Janela, abas, barra, diálogos | Não |

## 3. Fluxo de uma navegação

1. **Boot:** `oni-supervisor` sobe `oni-netd`; o Arti faz bootstrap (consenso, guardas). Se o Tor não subir, o navegador não inicia.
2. **URL:** o shell (ou o Gecko) consulta `oni-policy`: `.onion` v3 válido (56 chars base32 + `.onion`) → rota obrigatória pelo Tor e isolamento; clearnet → também pelo Tor, ou bloqueado conforme política.
3. **Requisição:** o Gecko requisita via SOCKS5 local (`127.0.0.1:<porta>`) com DNS remoto. O `oni-netd` mapeia credenciais/porta SOCKS para um token de isolamento do Arti — cada aba/origem/`.onion` ganha circuito separado.
4. **Saída:** o exit do Tor resolve o nome; `.onion` nunca passa por DNS do sistema. O circuito é negociado pelo Arti com a criptografia Tor ponta a ponta.
5. **Render:** o content process renderiza o conteúdo; não há socket direto nele.
6. **Auditoria:** `oni-audit` consome eventos do bridge DevTools do Gecko (console, rede, DOM) — automático em `.onion`, manual em clearnet via botão na toolbar — aplica regras de dados sensíveis e classifica em `Normal` ou `CRITICO` (ver `docs/requisitos.md` §3), salvando no `oni-vault`.

## 4. Invariantes fail-closed

- **Egress único:** só o PID do `oni-netd` tem rota à internet — sandbox do SO + firewall (seccomp/namespaces no Linux, AppContainer/WFP no Windows, sandbox/Network Extension no macOS).
- **Boot:** o Gecko só inicia depois do bootstrap do Tor; sem Tor, sem navegação.
- **DNS:** sempre remoto via SOCKS; `.onion` nunca toca o resolver do sistema; DoH/DNS nativo desligados nos processos do Gecko.
- **Bypass de proxy:** WebRTC, QUIC/WebTransport, prefetch e preconnect desligados ou forçados pelo túnel; suíte de leak tests em CI.
- **Cripto e chaves:** o Arti mantém keystore e estado do Tor; chaves de client auth de `.onion` ficam no perfil do `oni-netd`; o `oni-vault` cifra o restante.
- **Atualizações:** assinadas (Ed25519/minisign), baixadas via Tor, aplicadas pelo `oni-updater`.

## 5. Integração com o Gecko: rotas

Gecko desktop não é uma lib embutível suave como CEF. Duas rotas:

- **Rota A — recomendada para começar:** partir do Firefox ESR / Tor Browser e acoplar `oni-supervisor` + `oni-netd` (Arti) + `oni-policy` no lugar do daemon Tor, com prefs de proxy, bloqueios e hooks de política. **WebExtensions/AMO funcionam nativamente.** Na fase 1 a UI é o chrome do Gecko; o Rust cresce em volta.
- **Rota B — shell Rust + Gecko embarcado:** manter um fork/embedder próprio do Gecko para desktop (estilo GeckoView). Mais ambicioso; só avançar depois de um spike que prove embedding + extensões no mesmo binário.

## 6. Layout do repositório

```text
Cargo.toml                 # workspace Rust
crates/
  oni-supervisor/          # launcher, boot ordenado, sandbox, kill switch
  oni-netd/                # Arti embutido, SOCKS5 local, isolamento, bridges
  oni-policy/              # validação .onion v3, classificação de URL, rota
  oni-ipc/                 # contrato IPC versionado, mensagens tipadas, caps
  oni-audit/               # captura via DevTools, regras, classificação de achados
  oni-adblock/             # engine de filtros (rede/cosmético)
  oni-downloads/           # sniffer de mídia, fila HLS/DASH, remux
  oni-vault/               # cripto em repouso e índice de capturas/relatórios
  oni-updater/             # updates assinados via Tor
  oni-ui/                  # UI Rust (fase 2)
  oni-verify/              # contratos Verus/Kani dos módulos puros
gecko/                     # Firefox ESR / Tor Browser patchado (fork)
packaging/                 # sandbox e instaladores Linux/Windows/macOS
docs/                      # requisitos, arquitetura, site
```

`oni-policy`, validação `.onion`, parsing SOCKS/config e a classificação de achados nascem como bibliotecas puras (sem I/O) — candidatas naturais a testes, fuzzing e, incrementalmente, Verus/Kani. `oni-ipc` usa mensagens tipadas com limite de tamanho e autenticação local. `oni-netd` concentra todo o I/O de rede e delega ao Arti circuitos, `.onion` e DNS remoto.

## 7. Verificação

- Fuzzing contínuo no validador `.onion`, parser SOCKS/config e regras do scanner.
- Verus/Kani nas funções puras críticas (classificação de rota, validação de endereço, políticas).
- Rattle fica fora do produto, apenas como P&D de um componente isolado (ver `docs/requisitos.md` §5).

## 8. v2 — laboratório Tor sob demanda (WebView2)

Teste funcional do núcleo Tor antes do Gecko (detalhes em `docs/roadmap-v2.md` §1).

```text
WebView2 (chrome + abas) ──proxy SOCKS5 local──► oni-netd (Rust)
                                                   ├─ Tor desligado: clearnet direto; .onion recusado (sem DNS)
                                                   └─ Tor ligado:    .onion via Arti; clearnet direto ou via Tor
```

- **Proxy sempre ligado:** o WebView2 só aceita proxy na criação do ambiente; todas as
  webviews apontam para `socks5://127.0.0.1:<porta>` do `oni-netd` desde o início.
  Trocar de rota é decisão do proxy, não recriação de aba.
- **Arti sob demanda:** o prompt "Carregar motor Tor?" no chrome dispara o bootstrap do
  Arti (embutido ou sidecar); o status (`desligado` / `conectando %` / `ligado` / `erro`)
  vai para a UI. Sem Tor, `.onion` é recusado pelo proxy antes de qualquer resolução.
- **Sem vazamento de `.onion`:** o hostname chega no pedido SOCKS5; o proxy decide pelo
  sufixo `.onion` sem consultar o resolver do sistema.
- **Anti-vazamento no WebView2:** `--disable-quic`, WebRTC restrito, sem prefetch em
  background; leak tests em `check.torproject.org`.
- **Limite conhecido:** WebView2 não é Tor Browser — clearnet direto não esconde IP e
  não há anti-fingerprint. O produto final segue na v3 (Gecko + Arti fail-closed).

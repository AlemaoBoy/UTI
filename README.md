# oni — navegador (protótipo v1)

Navegador em construção: privacidade, Tor/.onion nativo, adblock, auditoria de
páginas e cofre de achados. Este repositório começa pelo **protótipo v1**
(acesso normal à internet, sem Tor), congelado como backup em `v1.0.0`.

Documentos de produto:

- [`docs/requisitos.md`](docs/requisitos.md) — RF-01..RF-12, classificação `Normal` × `CRITICO`, orçamento de desempenho, roadmap, decisões em aberto.
- [`docs/roadmap-v2.md`](docs/roadmap-v2.md) — prioridades das próximas etapas, etapas que faltam e ideias salvas (motor Tor sob demanda).
- [`docs/arquitetura.md`](docs/arquitetura.md) — arquitetura de referência (Gecko + Arti 2.0).
- [`docs/site.md`](docs/site.md) — plano do site público do projeto.

## Estrutura

```
v1/                  protótipo v1: casca Rust + WebView2 (janela, abas, omnibox, navegação)
  src/main.rs        entrada: janela tao, event loop, argumentos (URL, --smoke)
  src/app.rs         estado das abas, layout, IPC do chrome e do conteúdo, histórico
  src/ipc.rs         contrato de mensagens (testes unitários)
  ui/chrome.html     interface do chrome (84 px: faixa de abas + barra de endereço)
  ui/preview.md      contrato detalhado do bridge UI <-> Rust
  build.ps1          compila com o PATH correto (cargo + binutils + self-contained)
crates/oni-policy/   crate puro: normaliza texto do omnibox -> URL/busca, valida .onion v3, bloqueia esquemas
crates/oni-store/    crate puro: histórico local em JSONL (append, busca, limpar)
backups/v1.0.0/      cópia congelada do código da v1
docs/                requisitos, arquitetura, site
```

## O que a v1 faz

- Janela própria com **abas** (child webviews), criar/fechar/trocar, título e favicon letra.
- **Omnibox**: URL direta, `host:porta`, `localhost`, IPv6, e busca no DuckDuckGo HTML para o resto.
- **Política de navegação** (`oni-policy`): só `http:`/`https:` e `about:blank`; `javascript:`,
  `data:`, `file:`, `vbscript:` etc. são bloqueados e o motivo aparece num toast vermelho
  no chrome (6 s).
- **`.onion` na v1**: recusado com o aviso "Tor/.onion indisponível na v1 — apenas internet
  normal" (o host v3 já é reconhecido pelo `oni-policy`; o Tor entra nas próximas versões).
- **Links `target=_blank` / `window.open`** abrem em nova aba (nunca em popup do sistema).
- **Histórico** local em `%LOCALAPPDATA%\oni\v1\history.jsonl` (URL, título, timestamp ms,
  deduplicado em janelas de 5 s).
- **Perfil WebView2** persistente em `%LOCALAPPDATA%\oni\v1\profile`.
- Atalhos: `Ctrl+L` foco no endereço, `Ctrl+T` nova aba, `Ctrl+W` fechar aba,
  `Ctrl+R` recarregar, `Ctrl+Tab` / `Ctrl+Shift+Tab` alternar abas.
- Interface escura própria (84 px), sem dependências externas nem requisições de rede.

## O que a v1 NÃO faz (fica para as próximas versões)

- Tor / `.onion` nativo (o `oni-policy` já valida hosts v3, mas o WebView2 não disca Tor).
- Adblock, download de vídeo, scanner de dados sensíveis, auditoria ativa (console/rede/DOM),
  cofre cifrado `vault/findings/critico/`, anti-tracking, empacotamento fechado.
- A base definitiva é **Gecko (fork do Firefox ESR) + Arti 2.0**; a v1 usa WebView2
  (Chromium do sistema) só como protótipo rápido e backup.

## Como compilar (Windows)

Pré-requisitos neste PC:

1. **WebView2 Runtime** (já instalado no Windows 11).
2. **Rust** `stable-x86_64-pc-windows-gnu` com `cargo` em `%USERPROFILE%\.cargo\bin`.
3. **binutils + DLLs** extraídos de pacotes MSYS2 em
   `%USERPROFILE%\.local\oni-mingw-binutils\mingw64\bin` (`as.exe`, `dlltool.exe`,
   `libintl-8.dll`, `libz-1.dll`, `libzstd.dll`, `libiconv-2.dll`). O alvo GNU do
   rustup não traz `as.exe` no `self-contained`; o `dlltool` precisa dele no PATH.

```powershell
# debug
.\v1\build.ps1
# release otimizado (opt-level=s, lto thin, strip, panic=abort)
.\v1\build.ps1 -Release
```

O script monta o `PATH` (`cargo\bin`, binutils, `self-contained`), roda
`cargo build` e imprime o caminho do executável.

## Como rodar

```powershell
.\v1\target\release\oni-v1.exe                  # abre DuckDuckGo
.\v1\target\release\oni-v1.exe example.com      # abre uma URL direta
.\v1\target\release\oni-v1.exe --smoke          # teste automatizado de ponta a ponta
```

`--smoke` sobe a janela real, manda o chrome navegar via IPC para `example.com`,
confere o carregamento, cria e fecha uma aba via IPC, tenta navegar para
`javascript:alert(1)` e exige o status de bloqueio da policy. Sai com `0` no PASS.

## Testes

```powershell
cargo test --manifest-path crates\oni-policy\Cargo.toml   # 23 testes
cargo test --manifest-path crates\oni-store\Cargo.toml    # 38 testes
cargo test --manifest-path v1\Cargo.toml                  # 5 testes (contrato IPC)
```

Resultado em 24/12/2026: **66 testes passando, 0 falhas**.

## Medição de memória (1 aba `example.com`, 8 s após abrir)

| Build | Processos | Working set total | Memória privada total | Só o `oni-v1.exe` (Rust) |
|---|---|---|---|---|
| Debug | 9 (Rust + conhost + 6 WebView2) | ~395 MB | ~187 MB | ~23 MB WS / ~4 MB privada |
| Release | 9 (Rust + conhost + 6 WebView2) | ~402 MB | ~201 MB | ~20 MB WS / ~3,5 MB privada |

A v1 usa o mesmo motor Chromium do Edge via WebView2, então o consumo é da mesma
ordem do Chrome/Edge/Brave em 1 aba leve (~300–450 MB); o ganho virá de suspender
abas inativas, UI nativa e adblock na rede. O binário release fica em ~1 MB
(`v1/target/release/oni-v1.exe`, `strip` + `lto thin` + `opt-level=s`). Metas no
`docs/requisitos.md` §4 e §4.1.

## Congelamento da v1

- Tag git `v1.0.0` no commit de fechamento.
- Cópia de segurança do código em `backups/v1.0.0/` (sem `target/`).
- Versões seguintes (v2+) trabalham em branch/pasta novos; **`v1/` e `backups/v1.0.0/`
  não devem ser editados**, para manter o backup intacto.
- Planejamento da v2+ na branch `v2` (`docs/roadmap-v2.md`).

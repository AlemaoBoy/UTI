# Changelog — oni

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).
Cada versão entregue na branch `v2` recebe commit e tag anotada `vX.Y`
(ver `docs/versoes.md`). A v1 está congelada na tag `v1.0.0`.

## [v2.9] — 2026-12-25 — Vault cifrado — retenção, exportação, backup e wipe

### Adicionado
- **Retenção configurável por tipo** (`oni-config` `DataSettings` +
  `crates/oni-config/src/lib.rs`): `history_days` (padrão 90, `0` = nunca),
  `captures_days` (30) e `reports_days` (180) com teto `MAX_RETENTION_DAYS`
  (36500), `#[serde(default)]` para configurações antigas e validação em
  `Settings::validate()`. `oni-store`: `HistoryStore::prune_older_than`
  (remove apenas entradas estritamente anteriores ao corte, mantém ordem,
  escrita atômica tmp+rename e atualiza `last`). `v2/src/data.rs`:
  `apply_retention` poda histórico, capturas por mtime e relatórios/achados
  `Normal` via `FindingsStore::apply_retention`; achados `CRITICO` nunca
  são apagados por retenção automática; `0` desliga o tipo.
- **Backup criptografado portátil** (`crates/oni-vault/src/backup.rs`):
  `create_backup`/`open_backup` com envelope `oni-vault-backup` v1,
  Argon2id direto (KEK derivada da senha do usuário, `KdfParams::default()`
  19 MiB/t=2/p=1) + XChaCha20-Poly1305, header vinculado como AAD e senha
  errada/adulteração reportando `WrongPassword`. `v2/src/data.rs`:
  `create_backup_file` coleta config, histórico, cofre (segredos + itens) e
  achados com relatórios/evidências (`oni-profile-backup` v1, tetos de
  arquivos/bytes) em `backups/oni-backup.oni`; `restore_backup_bytes`/
  `restore_backup_file` validam tudo antes de escrever, rejeitam ids de
  achados já existentes e restauram em instalação nova usando o keystore do
  SO local (`Keystore::load_or_create`) com a senha correta.
- **Exportação de relatórios JSON e HTML** (`v2/src/data.rs`):
  `export_report_json`/`export_report_html`/`export_all_reports` gravam
  `<rótulo>.json` e `<rótulo>.html` em `exports/` na ordem do store
  (`CRITICO` primeiro), mantendo `label` e `level` (`NORMAL`/`CRITICO`),
  `critical`, nome de arquivo com o rótulo (ex.: `... CRITICO.html`) e, no
  HTML, banner e caixa vermelhos para `CRITICO`; a reclassificação/remoção
  segue registrada na trilha de auditoria do `FindingsStore`.
- **Wipe manual confirmado** (`v2/src/data.rs`): `wipe_profile` exige
  `confirm == true` (`ConfirmationRequired` sem confirmação), apaga com
  `wipe_file` config/histórico/permissões e zera árvores `vault/`,
  `profile/`, `captures/` e `exports/` (contando itens travados pelo
  WebView2 em `locked`), preservando `backups/`.
- **UI e IPC de dados locais** (`v2/src/ipc.rs`, `crates/oni-about`,
  `v2/src/app.rs`): novas ações internas `setRetention`
  (`historyDays`/`capturesDays`/`reportsDays` 0..=36500), `exportReports`,
  `createBackup`/`restoreBackup` (senha 8..=128 caracteres sem controle) e
  `wipeData` (só com `confirm:true`), todas validadas dentro do cap de IPC.
  A página de configurações ganhou o card "Dados locais" (formulário de
  retenção, botão de exportar, formulário de backup/reestaurar, contagem de
  achados e `CRITICO`, estado do backup, botão de wipe em dois cliques com
  confirmação e mensagem de status escapada), sem novas páginas
  (`Page::NAV.len() == 10`) e mantendo CSP e toggles de privacidade
  inalterados. Após restore/wipe o app recarrega configuração, histórico,
  cofre de IA e reaplica flags/netd em runtime.
- **`--smoke` estendido** (fases 86–91, offline): retenção via IPC sobre
  fixtures próprios (Normal antigo some, recente fica, CRITICO antigo fica em
  primeiro), exportação JSON+HTML com `label`/`level`/destaque CRITICO e
  nome com rótulo, criação de backup, restauração em instalação nova e
  rejeição de senha errada com `WrongPassword`, restore in-place via IPC e
  wipe confirmado via IPC preservando o backup; PASS final inclui
  `data/retention/export/backup-restore/wipe`.

### Alterado
- `v2/Cargo.toml` 2.9.0; dependência `thiserror` adicionada ao app.
- `v2/src/main.rs`: módulo `data`.
- `v2/src/ai.rs`: `vault_password` exposto em `pub(crate)` para restauração
  do cofre na instalação de destino.
- `crates/oni-vault/src/crypto.rs`: helpers de cifra expostos ao módulo
  `backup` (mesmo contrato de `#![deny(unsafe_code)]`).

## [v2.8] — 2026-12-25 — IA nativa — contexto e ações

### Adicionado
- **Contexto multimodal com screenshot** (`v2/src/screenshot.rs`, `app.rs`):
  captura da viewport da aba ativa via WebView2 `CapturePreview` (PNG),
  validação da assinatura PNG e codificação base64 anexada como `InlineImage`
  (`image_url` `data:image/png;base64,...`) quando o modelo ativo tem visão
  (`gpt-4.1`, Claude etc.); captura assíncrona por token e fallback para envio
  sem imagem quando a captura falha.
- **Tool calling nativo com as 7 ferramentas do `oni-ai`** (`browser_tools`):
  `navigate`, `open_tab`, `read_page`, `scroll`, `fill`, `click` e
  `screenshot`, com laço de até 8 rodadas por mensagem (`ChatRequest.tools`,
  `StreamEvent::ToolCall`, `Message::assistant_with_tool_calls` e
  `Message::tool_result`), fila sequencial de chamadas, resultado real da
  ferramenta devolvido ao modelo (limite de 20 000 caracteres por resultado) e
  histórico final persistido cifrado no cofre. `AI_SYSTEM_PROMPT` passa a
  descrever as ferramentas e a exigir resultado real antes de afirmar execução.
- **Confirmação explícita de ações sensíveis**: política `requires_confirmation`
  (`fill` e `click` sempre; `navigate`/`open_tab` para `.onion`, esquemas não
  http(s) ou URL inválida; ferramenta desconhecida falha fechado;
  `read_page`/`scroll`/`screenshot` nunca), `AiRequest::{ConfirmTool, RejectTool}`,
  `AiToolPromptView { name, summary, detail }` em `AiStateView.tool_prompt`
  (`toolPrompt`), heurística `is_sensitive_selector` destacando campos de
  senha/pagamento/identidade, banner de confirmação no painel com
  "Executar ação" e "Rejeitar"; a rejeição devolve resultado de ferramenta
  "Ação rejeitada pelo usuário; nada foi executado." e o laço continua.
- **Injeção nativa de mouse/teclado Win32** (`v2/src/win_input.rs`):
  `SendInput` para clique, seleção total (`Ctrl+A`), digitação Unicode
  (`KEYEVENTF_UNICODE` em blocos de 64 unidades UTF-16) e foco da janela;
  `css_to_screen` converte o centro do elemento (obtido por
  `getBoundingClientRect` em px CSS, após `scrollIntoView`) para pixels
  físicos da tela aplicando offset do chrome, zoom da aba e escala do monitor;
  `fill`/`click` localizam o seletor por JS e injetam entrada confiável
  (`isTrusted: true`).
- **Ferramentas nativas**: `read_page` lê URL, título e texto limpo da aba
  ativa; `scroll` rola a viewport em alturas de viewport (1–10); `navigate`/
  `open_tab` respeitam `is_navigation_allowed` e o fluxo Tor/`.onion` existente;
  `screenshot` captura a viewport em PNG base64; `fill` preenche via input
  nativo; `click` clica via input nativo.
- **Spike de download de vídeo** (`v2/src/video.rs` + hook CDP
  `Network.responseReceived` em `build_tab`): classifica MIME `video/mp4`,
  `video/webm` e HLS (`application/vnd.apple.mpegurl`,
  `application/x-mpegurl`) e registra candidatos como logs de rede da aba
  ("Vídeo (mp4/webm/hls): URL"). O download/mux completo de HLS e a UI de
  download de vídeo ficam documentados como adiados para o motor Gecko (v3).
- **`--smoke` estendido** (fase 73 multimodal + fases 81–85 offline contra o
  servidor SSE falso): verifica `image_url` com PNG base64 no contexto de
  modelo com visão, `tools` com as 7 ferramentas no pedido, `read_page` sem
  confirmação devolvendo texto da página, prompt de confirmação de `click`
  visível em `window.__oniAi.getState().toolPrompt`, `RejectTool` chegando ao
  modelo como rejeição, novo prompt para `navigate` não-http(s), `ConfirmTool`
  com bloqueio de política (`ftp://`), resposta final "Ferramentas ok" e aba
  ativa inalterada.

### Alterado
- `v2/Cargo.toml` 2.8.0; dependências `base64`, `webview2-com`,
  `windows-core` e `windows` (Win32 GDI/COM/Input/WindowsAndMessaging).
- `v2/src/main.rs`: módulos `screenshot`, `video` e `win_input`.
- `v2/src/ipc.rs`: `AiRequest::{ConfirmTool, RejectTool}`, `AiToolPromptView`,
  `AiStateView.tool_prompt` (`toolPrompt`).
- `v2/src/app.rs`: laço de tool calling, execução das ferramentas, prompt de
  confirmação, captura para contexto multimodal, hook CDP de vídeo e foco de
  janela para input nativo; `AI_SYSTEM_PROMPT` atualizado para ferramentas.
- `v2/ui/ai.html`: banner de confirmação de ferramenta (somente
  `createElement`/`textContent`, CSP inalterada), ações `confirmTool` e
  `rejectTool`, `toolPrompt` no estado e em `__oniAi.getState()`.

## [v2.7] — 2026-12-25 — IA nativa — núcleo

### Adicionado
- **Crate `oni-ai`** (novo): `trait AiProvider` com streaming SSE
  (`ChatRequest`, `Message`, `StreamEvent::{TextDelta, ToolCall, Done}`) e
  tool calling; adaptadores DeepSeek (protocolo compatível com OpenAI, URL
  base configurável para endpoints locais), OpenAI GPT e Anthropic Claude;
  `create_provider`, `ProviderKind` com catálogo de modelos, `PageContext`
  com texto/seleção/logs de rede e console, `build_user_message` e
  `is_onion_url`; validação de chave e URL base; erros com chave redigida.
- **Configuração de IA** (`oni-config`): `AiSettings { provider, model,
  base_urls }` com padrões `deepseek` / `deepseek-chat`, validação de
  provedor (`deepseek`, `openai`, `anthropic`), modelo (até 128 caracteres,
  sem controle) e URL base `http(s)://host[/path]` opcional (até 2048
  caracteres, sem credenciais, query, fragmento ou espaços); nenhuma chave em
  `config.json`.
- **Cofre de IA** (`v2/src/ai.rs`, sobre `crates/oni-vault`): chaves de API e
  histórico da conversa gravados cifrados em `<data_dir>/vault/vault.bin`
  (Argon2id + XChaCha20-Poly1305), com a senha derivada da chave aleatória
  selada pelo DPAPI do usuário no keystore do SO (`keystore.bin`). Abertura
  preguiçosa, escrita atômica, `key_status` mascarado (`••••abcd`), remoção
  de chave, histórico limitado a 100 itens e degradação sem pânico (aviso
  legível) quando o cofre está indisponível.
- **Painel lateral de IA** (`v2/ui/ai.html`): webview filho ancorado à
  direita abaixo da barra do chrome, criado sob demanda, com CSP restritiva
  (`default-src 'none'`, `connect-src 'none'`); seletor de provedor e modelo,
  URL base personalizada, campo de chave com salvar/remover, status da
  chave, conversa com streaming, botões "Enviar", "Enviar contexto atual para
  a IA", cancelar, limpar histórico e fechar; aviso de `.onion` com
  confirmação explícita ("Enviar mesmo assim"). Botão de alternância no
  chrome (`#aiToggle`, `aria-pressed` sincronizado).
- **Protocolo IPC da IA** (`v2/src/ipc.rs`): `AiRequest::{Ready, SetProvider,
  SetModel, SetBaseUrl, SaveKey, ClearKey, Send, SendContext, ConfirmOnion,
  CancelOnion, Cancel, ClearHistory, ClosePanel}` com validação estrita;
  estado completo sem segredos (`AiStateView`, provedores, modelos,
  `keySaved`/`keyMasked`, aviso de loja, aviso `.onion`, mensagens,
  `streaming`) e scripts de streaming (`ai_delta_script`, `ai_done_script`,
  `ai_error_script`).
- **Contexto da aba ativa**: script injetado expõe URL, título, texto e
  seleção (`AI_CONTEXT_JS`); `console.debug/info/log/warn/error` das páginas
  são capturados e enviados como logs de console (mensagem limitada e
  saneada); respostas HTTP observadas por `WebResourceResponseReceived` viram
  logs de rede por aba (até 200 entradas, limpos ao navegar ou fechar a aba).
- **Streaming nativo**: chamada HTTP em thread própria ao provedor ativo
  (DeepSeek/OpenAI/Anthropic, endpoint padrão ou URL base configurada), com
  deltas enviados ao painel por eventos da UI, cancelamento por geração,
  finalização do histórico cifrado no vault, redação da chave em erros e
  limite de tamanho exibido.
- **`--smoke` estendido** (fases 66–80, offline): alterna o painel pelo
  chrome, confere 3 provedores e o padrão `deepseek`/`deepseek-chat`, troca
  para `openai`/`gpt-4.1`, valida persistência em `config.json`, aponta a URL
  base para um servidor SSE falso local, salva a chave e confirma que
  `vault.bin`, `keystore.bin` e `config.json` não contêm a chave em claro, que
  o painel mostra `••••3456` sem vazar o segredo, exercita streaming real com
  deltas, envio do contexto de `oni://configuracoes`, histórico cifrado sem
  texto em claro, limpeza de histórico, remoção de chave, erro de envio sem
  chave e fechamento do painel com o botão do chrome restaurado.

### Alterado
- `v2/Cargo.toml` 2.7.0; dependências `oni-ai` e `oni-vault`.
- `v2/src/main.rs`: módulo `ai`.
- `v2/ui/chrome.html`: botão de IA, estilos e `window.__oni.setAiOpen`.
- `crates/oni-config`: `AiSettings`, `AI_PROVIDERS`, `is_ai_provider` e
  validação integrada a `Settings::validate()`.

## [v2.6] — 2026-12-25 — Configurações + anti-tracking base

### Adicionado
- **Página `oni://configuracoes`** (`oni-about`): página de configurações real
  com seis toggles de privacidade — HTTPS-Only, bloquear cookies de terceiros,
  reduzir `Referer` à origem, desligar QUIC, desligar WebRTC e negar permissões
  de dispositivo; aliases `about:configuracoes`, `about:settings`,
  `about:config`; atalho na página inicial (agora 8 atalhos) e chips de
  proteção ativa (`HTTPS-Only`, `Cookies de terceiros bloqueados`,
  `Referer reduzido`). HTTPS-Only e `Referer` aplicam na hora; os demais
  pedem reinício/novas abas.
- **Configuração** (`oni-config`): `https_only`, `block_third_party_cookies` e
  `trim_referrer` em `PrivacySettings` (padrão `true`, schema 1, arquivos
  antigos recebem os defaults sem `.bak`).
- **HTTPS-Only no proxy local** (`oni-netd`): HTTP em texto claro na porta 80
  recebe `301 Moved Permanently` com `Location: https://…` antes de qualquer
  upstream, sem afetar TLS nem `.onion`; estado em `Shared.https_only` com
  `NetdBuilder::https_only` e toggle em runtime
  (`NetdHandle::set_https_only`/`https_only`).
- **Anti-tracking no app** (`v2`): hook COM `WebResourceRequested` reduz o
  cabeçalho `Referer` à origem (`esquema://host[:porta]/`) com toggle em
  runtime; `--test-third-party-cookie-phaseout` nos argumentos do WebView2
  quando cookies de terceiros estão bloqueados; negação de permissões por
  flag atômica em runtime; DNS remoto pelo proxy SOCKS5 mantido (sem resolução
  local, `--dns-prefetch-disable`), QUIC/WebRTC desligados por argumentos.
- **Ações internas**: `setHttpsOnly`, `setBlockThirdPartyCookies`,
  `setTrimReferrer`, `setDisableQuic`, `setDisableWebrtc`,
  `setDenyDevicePermissions` (exigem `enabled` booleano estrito; persistem em
  `config.json` e atualizam o estado de runtime).
- **`--smoke` estendido** (fases 57–65): abre `oni://configuracoes`, confere os
  seis checkboxes marcados, desliga HTTPS-Only e `Referer` via IPC e valida
  config + `oni-netd` + flag + DOM, religa, confere persistência em
  `config.json` e restauração no DOM após recarregar.

### Alterado
- `v2/Cargo.toml` 2.6.0.
- `crates/oni-about`: `Page::Settings`, navegação com 10 páginas, equivalência
  `http://oni.configuracoes` e testes de invariantes atualizados.
- `crates/oni-netd`: `Shared::new(route_clearnet_via_tor, https_only)`,
  `tests/https_only.rs` cobrindo redirect, porta não-80, `.onion`, TLS e
  toggle em runtime.

## [v2.5] — 2026-12-25 — Adblock de rede

### Adicionado
- **Engine própria de adblock** (`crates/oni-adblock`): parser de regras
  EasyList/uBO (domínio, caminho, terceiro, exceções `@@`, cosméticos
  contabilizados e ignorados, inválidos contabilizados), allowlist por host
  (cobre subdomínios), estatísticas `blocked_total`, `allowed_exceptions`,
  `by_host` (cap) e `last_blocked`, contador zerável, lista embutida
  conservadora (`assets/seed.txt`) e `ListStore` em `<data_dir>/adblock/` com
  escrita atômica de `meta.json` e listas cruas (`<id>.txt`), recuperação de
  `meta.json` corrompido para `.bak` + seed, e limite de 8 MiB por lista.
- **Bloqueio no proxy local** (`oni-netd`): decisão do adblock logo após o
  handshake SOCKS5, antes do roteamento — host bloqueado recebe
  `REP_NOT_ALLOWED (0x02)` sem abrir conexão; em HTTP texto claro (porta 80)
  inspeção da requisição (linha + `Host`) aplica também regras de caminho e
  responde `403 Forbidden` sem encaminhar; TLS e outros protocolos passam.
- **Atualização de listas via Tor**: `fetch_url` sobre o engine Tor (HTTP/HTTPS,
  redirects até 5, `Content-Length`/chunked/EOF, teto de 8 MiB, timeout de 120 s),
  comando `UpdateLists` no supervisor, single-flight, eventos
  `AdblockUpdateStarted`/`AdblockUpdateFinished` e relatório agregado
  (`ListsUpdateReport`); falhas por fonte gravam status `erro: …` e não
  derrubam a atualização das demais.
- **Configuração** (`oni-config`): `AdblockSettings { enabled, allowlist }` em
  `settings.json` (schema 1, compatível com arquivos antigos sem o campo).
- **Página `oni://adblock`** (`oni-about`): status Ativo/Desligado, formulário de
  allowlist, tabela de bloqueios por host, último bloqueio, contadores,
  fontes de lista com toggle e data/status, botões "Atualizar listas via Tor" e
  "Zerar contador"; atalho na página inicial e menção em Licenças.
- **Ações internas**: `adblockToggle`, `adblockAllow`, `adblockRemove`,
  `adblockSourceToggle`, `adblockUpdate`, `adblockReset` (só da aba ativa
  interna, com validação estrita de host e id de fonte).
- **`--smoke` estendido**: abre `oni://adblock`, faz CONNECT SOCKS5 real para
  `doubleclick.net` e confere bloqueio + contador, allowlist (persistida em
  config e refletida no DOM), toggle off/on, toggle de fonte, reset do contador
  e remoção da allowlist.
- `oni-adblock` dependência do `v2`; versão do app `2.5.0`.

## [v2.4] — 2026-12-25 — Essenciais de navegador

### Adicionado
- **Downloads**: pasta `data_dir/downloads`, nomes sanitizados e únicos
  (`DownloadRow` em `oni-about`), handlers `download_started`/`download_completed`
  do wry alimentando a lista em memória (até 200) e a página `oni://downloads`.
- **Achar na página**: script injetado nas abas com shadow DOM, `CSS.highlights`
  (`oni-find`/`oni-find-current`), contador `n/m`; Ctrl+F abre, Enter/Shift+Enter
  e F3 circulam, Esc fecha; `window.__oniFind` exposto para o smoke.
- **Zoom**: níveis de 25% a 500% por aba (`step_zoom`, `zoom_percent`), atalhos
  Ctrl+/-/0 no chrome, IPC `zoomIn`/`zoomOut`/`zoomReset`, status `Zoom: N%`.
- **Páginas de erro**: hook COM `NavigationCompleted`; falha de navegação externa
  redireciona a aba para `oni://error?url=…&reason=…&code=…` com título,
  descrição, URL de destino, `Tentar novamente` e `Ir para o Início`; histórico
  só é gravado em navegação externa bem-sucedida.
- **Permissões de site**: hook COM `PermissionRequested` + `PermissionStore`
  persistido em `data_dir/permissions.json` (escrita atômica, 8 tipos),
  página `oni://permissoes` (formulário e remoção de regras), ações internas
  `permissionSet`/`permissionClear`; sem regra, vale `deny_device_permissions`
  (padrão: negar). Tipos: microfone, câmera, localização, notificações, área de
  transferência, downloads automáticos, arquivos, outros.
- **Histórico**: filtro instantâneo por título/URL em `oni://history` com estado
  "Nenhum item corresponde ao filtro".
- `--smoke` estendido: zoom (110% → reset 100%), filtro do histórico, página
  `oni://error` real via `http://127.0.0.1:9/` com achar na página, `oni://downloads`,
  `oni://permissoes` (set/clear) e download real por âncora blob com verificação
  do arquivo em disco.

### Alterado
- `v2/Cargo.toml` 2.4.0; dependências `serde`, `webview2-com 0.39` e
  `windows-core 0.62` (hooks COM pós-build da aba).
- `crates/oni-about`: `Page::Error`/`Page::Permissions`, `DownloadRow`,
  `PermissionRow`, `ErrorReason`, query preservada apenas em `oni://error`,
  aliases `about:permissoes`/`about:permissions`.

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

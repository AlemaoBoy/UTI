//! Proxy SOCKS5 local do `oni-netd` (RFC 1928, somente CONNECT, sem auth).
//!
//! O ponto central de segurança está em [`decide_route`]: a rota é escolhida pelo
//! **hostname** recebido no pedido SOCKS5, antes de qualquer resolução DNS.
//! Hosts `.onion` nunca chegam ao resolver do sistema; com o motor Tor fora do ar
//! (ou iniciando/em erro) a conexão é recusada com `REP 0x02` (not allowed by
//! ruleset). O mesmo vale para clearnet quando "tudo pelo Tor" está ligado e o
//! motor não está pronto (fail-closed).

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use oni_adblock::{Decision, RequestInfo, RequestType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::adblock::{now_ms, AdblockState};
use crate::tor::{BoxStream, TorEngine, TorState};

pub const SOCKS_VERSION: u8 = 0x05;
pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_NO_ACCEPTABLE: u8 = 0xFF;
pub const CMD_CONNECT: u8 = 0x01;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// Rota escolhida para um pedido CONNECT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// TCP direto (clearnet, motor desligado ou modo padrão).
    Direct,
    /// Pelo motor Tor (Arti) — `.onion` ou "tudo pelo Tor".
    Tor,
    /// Recusado com `REP 0x02`, sem tocar na rede.
    Refuse(RefusalReason),
}

/// Motivo da recusa (para logs, testes e diagnóstico).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalReason {
    /// `.onion` sem motor Tor pronto: nunca resolve, nunca conecta.
    OnionRequiresTor,
    /// "Tudo pelo Tor" ligado e motor não pronto: fail-closed para clearnet.
    ClearnetRequiresTor,
}

/// Normaliza o hostname recebido do SOCKS5: sem espaços, sem colchetes IPv6,
/// sem ponto final (FQDN raiz) e em minúsculas.
pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

/// True para hosts `.onion` (inclui o caso degenerado `onion`).
/// Não casa `onion.com` nem `foo.onion.example`.
pub fn is_onion_host(host: &str) -> bool {
    let normalized = normalize_host(host);
    normalized == "onion" || normalized.ends_with(".onion")
}

/// Decide a rota de um destino **antes** de qualquer DNS ou conexão.
///
/// - `.onion`: só vai para o Tor quando o estado é [`TorState::Ready`]; caso
///   contrário, recusa (`OnionRequiresTor`).
/// - clearnet com `route_clearnet_via_tor`: fail-closed — só Tor quando Ready;
///   caso contrário, recusa (`ClearnetRequiresTor`).
/// - clearnet no modo padrão: conexão direta (com o motor desligado ou não).
pub fn decide_route(host: &str, tor_state: &TorState, route_clearnet_via_tor: bool) -> Route {
    let onion = is_onion_host(host);
    let ready = tor_state.is_ready();
    if onion {
        if ready {
            Route::Tor
        } else {
            Route::Refuse(RefusalReason::OnionRequiresTor)
        }
    } else if route_clearnet_via_tor {
        if ready {
            Route::Tor
        } else {
            Route::Refuse(RefusalReason::ClearnetRequiresTor)
        }
    } else {
        Route::Direct
    }
}

/// Pedido CONNECT já parseado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectRequest {
    pub host: String,
    pub port: u16,
}

/// Estado compartilhado entre supervisor, handle e proxy.
pub(crate) struct Shared {
    pub tor_state: TorState,
    pub route_clearnet_via_tor: bool,
    /// HTTPS-Only: redireciona HTTP puro (porta 80) para HTTPS.
    pub https_only: bool,
    pub engine: Option<Arc<dyn TorEngine>>,
}

impl Shared {
    pub(crate) fn new(route_clearnet_via_tor: bool, https_only: bool) -> Self {
        Self {
            tor_state: TorState::Off,
            route_clearnet_via_tor,
            https_only,
            engine: None,
        }
    }
}

/// Parâmetros imutáveis do proxy (tempos e estado compartilhado).
#[derive(Clone)]
pub(crate) struct ProxyContext {
    pub shared: Arc<RwLock<Shared>>,
    pub handshake_timeout: Duration,
    pub direct_timeout: Duration,
    pub tor_timeout: Duration,
    pub adblock: Arc<Mutex<AdblockState>>,
}

/// Tempo que o proxy espera por bytes do cliente para inspecionar uma
/// requisição HTTP em texto claro logo após o CONNECT.
const HTTP_SNIFF_TIMEOUT: Duration = Duration::from_millis(150);
/// Teto de bytes espiados para reconhecer a requisição HTTP.
const HTTP_SNIFF_BYTES: usize = 8 * 1024;

enum AdblockVerdict {
    Allow,
    Block,
}

/// Avalia um CONNECT contra o adblock (bloqueia se `Decision::Blocked`).
fn check_connect_adblock(adblock: &Mutex<AdblockState>, host: &str) -> AdblockVerdict {
    let mut guard = adblock.lock().unwrap_or_else(|poison| poison.into_inner());
    match guard.evaluate_connect(host, now_ms()) {
        Decision::Blocked { .. } => AdblockVerdict::Block,
        _ => AdblockVerdict::Allow,
    }
}

/// Extrai a URL HTTP a partir dos primeiros bytes do cliente, se forem uma
/// requisição HTTP/1.x bem formada com cabeçalho `Host`. Retorna `None`
/// (fail-open) para TLS ou qualquer outra coisa.
fn parse_http_request_url(peeked: &[u8]) -> Option<String> {
    let header_end = peeked.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&peeked[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    let method_ok = matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
    );
    if !method_ok || !version.starts_with("HTTP/1.") {
        return None;
    }
    if target.starts_with("http://") {
        return Some(target.to_string());
    }
    if !target.starts_with('/') {
        return None;
    }
    let mut host = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("host") {
            host = Some(value.trim());
            break;
        }
    }
    let host = host?;
    if host.is_empty()
        || host.len() > 255
        || host.chars().any(|c| {
            c.is_ascii_control() || c.is_whitespace() || !(c.is_ascii() && !matches!(c, '/' | '\\' | '@' | '#' | '?'))
        })
    {
        return None;
    }
    Some(format!("http://{host}{target}"))
}

/// Converte uma URL `http://` em texto claro no alvo `https://` equivalente
/// para o redirecionamento do HTTPS-Only. Remove `:80` explícito da
/// autoridade; retorna `None` se não for uma URL `http://` válida.
fn https_upgrade_url(http_url: &str) -> Option<String> {
    let rest = http_url.strip_prefix("http://")?;
    if rest.is_empty() || rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(split);
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('#')
        || authority.contains('?')
    {
        return None;
    }
    let host = authority.strip_suffix(":80").unwrap_or(authority);
    if host.is_empty() {
        return None;
    }
    let mut path = suffix;
    if path.is_empty() {
        path = "/";
    } else if !path.starts_with('/') {
        let mut with_slash = String::with_capacity(path.len() + 1);
        with_slash.push('/');
        with_slash.push_str(path);
        return Some(format!("https://{host}{with_slash}"));
    }
    Some(format!("https://{host}{path}"))
}

/// Resposta de redirecionamento do HTTPS-Only.
fn https_only_redirect(location: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Avalia uma requisição HTTP em texto claro contra o adblock.
fn check_http_adblock(adblock: &Mutex<AdblockState>, url: &str) -> AdblockVerdict {
    let Some(req) = RequestInfo::new(url, None, RequestType::Document) else {
        return AdblockVerdict::Allow;
    };
    let mut guard = adblock.lock().unwrap_or_else(|poison| poison.into_inner());
    match guard.engine.evaluate(&req, now_ms()) {
        Decision::Blocked { .. } => AdblockVerdict::Block,
        _ => AdblockVerdict::Allow,
    }
}

enum HandshakeAbort {
    /// Já respondemos ao cliente (ex.: métodos inaceitáveis, comando inválido).
    Replied,
    /// Fecha sem resposta (erro de I/O, versão errada, EOF).
    Close,
}

async fn send_reply(stream: &mut TcpStream, rep: u8) -> std::io::Result<()> {
    // BND.ADDR/BND.PORT zerados (0.0.0.0:0): o cliente ignora para CONNECT.
    let reply = [SOCKS_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
    stream.write_all(&reply).await
}

/// Handshake SOCKS5 completo: negociação de método (`no-auth`) + pedido CONNECT.
async fn socks_handshake(stream: &mut TcpStream) -> Result<ConnectRequest, HandshakeAbort> {
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|_| HandshakeAbort::Close)?;
    if head[0] != SOCKS_VERSION || head[1] == 0 {
        return Err(HandshakeAbort::Close);
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream
        .read_exact(&mut methods)
        .await
        .map_err(|_| HandshakeAbort::Close)?;
    if !methods.contains(&METHOD_NO_AUTH) {
        let _ = stream
            .write_all(&[SOCKS_VERSION, METHOD_NO_ACCEPTABLE])
            .await;
        return Err(HandshakeAbort::Replied);
    }
    stream
        .write_all(&[SOCKS_VERSION, METHOD_NO_AUTH])
        .await
        .map_err(|_| HandshakeAbort::Close)?;

    let mut req = [0u8; 4];
    stream
        .read_exact(&mut req)
        .await
        .map_err(|_| HandshakeAbort::Close)?;
    if req[0] != SOCKS_VERSION {
        return Err(HandshakeAbort::Close);
    }
    let (cmd, atyp) = (req[1], req[3]);
    if cmd != CMD_CONNECT {
        let _ = send_reply(stream, REP_COMMAND_NOT_SUPPORTED).await;
        return Err(HandshakeAbort::Replied);
    }

    let host = match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream
                .read_exact(&mut octets)
                .await
                .map_err(|_| HandshakeAbort::Close)?;
            Ipv4Addr::from(octets).to_string()
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream
                .read_exact(&mut octets)
                .await
                .map_err(|_| HandshakeAbort::Close)?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|_| HandshakeAbort::Close)?;
            if len[0] == 0 {
                let _ = send_reply(stream, REP_GENERAL_FAILURE).await;
                return Err(HandshakeAbort::Replied);
            }
            let mut buf = vec![0u8; len[0] as usize];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|_| HandshakeAbort::Close)?;
            let Ok(name) = String::from_utf8(buf) else {
                let _ = send_reply(stream, REP_GENERAL_FAILURE).await;
                return Err(HandshakeAbort::Replied);
            };
            // Hostname de rede é ASCII. Recusar não-ASCII fecha o truque de
            // `abc.onion。` (ponto ideográfico) que viraria `.onion` no IDNA do
            // resolver do sistema e escaparia da checagem de `.onion`.
            if !name.is_ascii()
                || name
                    .chars()
                    .any(|c| c.is_ascii_control() || c.is_whitespace())
            {
                let _ = send_reply(stream, REP_GENERAL_FAILURE).await;
                return Err(HandshakeAbort::Replied);
            }
            name
        }
        _ => {
            let _ = send_reply(stream, REP_ADDRESS_TYPE_NOT_SUPPORTED).await;
            return Err(HandshakeAbort::Replied);
        }
    };

    let mut port_bytes = [0u8; 2];
    stream
        .read_exact(&mut port_bytes)
        .await
        .map_err(|_| HandshakeAbort::Close)?;
    let port = u16::from_be_bytes(port_bytes);
    if port == 0 {
        let _ = send_reply(stream, REP_GENERAL_FAILURE).await;
        return Err(HandshakeAbort::Replied);
    }
    let host = normalize_host(&host);
    if host.is_empty() {
        let _ = send_reply(stream, REP_GENERAL_FAILURE).await;
        return Err(HandshakeAbort::Replied);
    }
    Ok(ConnectRequest { host, port })
}

/// Conexão TCP direta (usada só para clearnet no modo padrão).
/// O cinto-e-suspensório contra `.onion` vazando para o DNS do sistema fica aqui:
/// mesmo que o roteador seja contornado, este caminho recusa host `.onion`.
async fn connect_direct(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, std::io::Error> {
    if is_onion_host(host) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "host .onion exige o motor Tor",
        ));
    }
    let addrs = match tokio::time::timeout(timeout, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "tempo esgotado resolvendo o host",
            ))
        }
    };
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "tempo esgotado conectando",
                ))
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "host não retornou endereços",
        )
    }))
}

fn reply_code_for_io(err: &std::io::Error) -> u8 {
    match err.kind() {
        std::io::ErrorKind::ConnectionRefused => REP_CONNECTION_REFUSED,
        std::io::ErrorKind::TimedOut => REP_HOST_UNREACHABLE,
        std::io::ErrorKind::PermissionDenied => REP_NOT_ALLOWED,
        _ => REP_GENERAL_FAILURE,
    }
}

/// Atende uma conexão do cliente SOCKS5 do início ao fim.
pub(crate) async fn serve_connection(mut client: TcpStream, ctx: ProxyContext) {
    let _ = client.set_nodelay(true);

    let request =
        match tokio::time::timeout(ctx.handshake_timeout, socks_handshake(&mut client)).await {
            Ok(Ok(request)) => request,
            Ok(Err(HandshakeAbort::Replied)) | Ok(Err(HandshakeAbort::Close)) | Err(_) => return,
        };

    // Adblock de rede: bloqueia pelo hostname antes de rotear/DNS.
    if matches!(check_connect_adblock(&ctx.adblock, &request.host), AdblockVerdict::Block) {
        let _ = send_reply(&mut client, REP_NOT_ALLOWED).await;
        return;
    }

    let (tor_state, route_all, https_only, engine) = {
        let shared = ctx.shared.read().unwrap_or_else(|poison| poison.into_inner());
        (
            shared.tor_state.clone(),
            shared.route_clearnet_via_tor,
            shared.https_only,
            shared.engine.clone(),
        )
    };

    let mut upstream: BoxStream = match decide_route(&request.host, &tor_state, route_all) {
        Route::Refuse(_) => {
            let _ = send_reply(&mut client, REP_NOT_ALLOWED).await;
            return;
        }
        Route::Direct => {
            match connect_direct(&request.host, request.port, ctx.direct_timeout).await {
                Ok(stream) => Box::new(stream),
                Err(err) => {
                    let _ = send_reply(&mut client, reply_code_for_io(&err)).await;
                    return;
                }
            }
        }
        Route::Tor => {
            let Some(engine) = engine else {
                let _ = send_reply(&mut client, REP_NOT_ALLOWED).await;
                return;
            };
            let result = tokio::time::timeout(
                ctx.tor_timeout,
                engine.connect(&request.host, request.port),
            )
            .await;
            match result {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) | Err(_) => {
                    let _ = send_reply(&mut client, REP_HOST_UNREACHABLE).await;
                    return;
                }
            }
        }
    };

    if send_reply(&mut client, REP_SUCCEEDED).await.is_err() {
        return;
    }

    // Inspeção limitada de HTTP em texto claro: HTTPS/TLS (ClientHello) e
    // qualquer protocolo binário passam direto sem tocar nos bytes.
    let mut sniff = [0u8; HTTP_SNIFF_BYTES];
    let sniffed = match tokio::time::timeout(
        HTTP_SNIFF_TIMEOUT,
        client.peek(&mut sniff),
    )
    .await
    {
        Ok(Ok(n)) if n > 0 => Some(n),
        _ => None,
    };
    if let Some(n) = sniffed {
        if let Some(url) = parse_http_request_url(&sniff[..n]) {
            if matches!(check_http_adblock(&ctx.adblock, &url), AdblockVerdict::Block) {
                let body = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = client.write_all(body).await;
                let _ = client.shutdown().await;
                let _ = upstream.shutdown().await;
                return;
            }
            // HTTPS-Only: só HTTP puro na porta 80; nunca TLS ou outros
            // protocolos. `.onion` fica de fora (serviços onion costumam ser
            // HTTP puro e não têm certificado válido).
            if https_only && request.port == 80 && !is_onion_host(&request.host) {
                if let Some(location) = https_upgrade_url(&url) {
                    let response = https_only_redirect(&location);
                    let _ = client.write_all(&response).await;
                    let _ = client.shutdown().await;
                    let _ = upstream.shutdown().await;
                    return;
                }
            }
        }
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut *upstream).await;
    let _ = upstream.shutdown().await;
}

/// Aceita conexões do loopback e despacha para [`serve_connection`], com teto de
/// conexões simultâneas (acima do teto a conexão nova é fechada).
pub(crate) async fn accept_loop(listener: TcpListener, ctx: ProxyContext, max_connections: usize) {
    let semaphore = Arc::new(Semaphore::new(max_connections.max(1)));
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                // O bind é em 127.0.0.1; ainda assim recusa qualquer não-loopback.
                if !peer.ip().is_loopback() {
                    continue;
                }
                let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    serve_connection(stream, ctx).await;
                    drop(permit);
                });
            }
            Err(_) => {
                // EMFILE/ENFILE e afins: evita busy-loop quando o sistema está sem handles.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onion_host_detection() {
        for host in [
            "abcdef.onion",
            "ABCDEF.ONION",
            "abcdef.onion.",
            "sub.abcdef.onion",
            "onion",
            "  abc.onion  ",
            "[abc.onion]",
        ] {
            assert!(is_onion_host(host), "deveria ser .onion: {host:?}");
        }
        for host in [
            "",
            "onion.com",
            "notonion",
            "foo.onion.example",
            "abc.onionx",
            "onions",
            "localhost",
            "localhost\u{3002}",
        ] {
            assert!(!is_onion_host(host), "não deveria ser .onion: {host:?}");
        }
    }

    #[test]
    fn normalize_host_rules() {
        assert_eq!(normalize_host("Example.COM."), "example.com");
        assert_eq!(normalize_host("  ABC.Onion. "), "abc.onion");
        assert_eq!(normalize_host("[::1]"), "::1");
        assert_eq!(normalize_host("abc.onion.."), "abc.onion");
    }

    #[test]
    fn route_table_fail_closed() {
        let not_ready = [
            TorState::Off,
            TorState::Starting { percent: 0 },
            TorState::Starting { percent: 99 },
            TorState::Error("falha".to_string()),
        ];
        for state in &not_ready {
            // `.onion` nunca sai do host local sem o motor pronto.
            assert_eq!(
                decide_route("abcdef.onion", state, false),
                Route::Refuse(RefusalReason::OnionRequiresTor)
            );
            assert_eq!(
                decide_route("abcdef.onion", state, true),
                Route::Refuse(RefusalReason::OnionRequiresTor)
            );
            assert_eq!(
                decide_route("ABCDEF.ONION.", state, false),
                Route::Refuse(RefusalReason::OnionRequiresTor)
            );
            // Clearnet padrão é direto independentemente do motor.
            assert_eq!(decide_route("example.com", state, false), Route::Direct);
            // "Tudo pelo Tor" é fail-closed quando o motor não está pronto.
            assert_eq!(
                decide_route("example.com", state, true),
                Route::Refuse(RefusalReason::ClearnetRequiresTor)
            );
            assert_eq!(
                decide_route("127.0.0.1", state, true),
                Route::Refuse(RefusalReason::ClearnetRequiresTor)
            );
        }

        // Motor pronto.
        let ready = TorState::Ready;
        assert_eq!(decide_route("abcdef.onion", &ready, false), Route::Tor);
        assert_eq!(decide_route("ABCDEF.ONION.", &ready, false), Route::Tor);
        assert_eq!(decide_route("example.com", &ready, true), Route::Tor);
        assert_eq!(decide_route("example.com", &ready, false), Route::Direct);
        assert_eq!(decide_route("onion.com", &ready, false), Route::Direct);
        assert_eq!(decide_route("foo.onion.example", &ready, false), Route::Direct);
    }

    #[test]
    fn https_upgrade_url_builds_https_target() {
        assert_eq!(
            https_upgrade_url("http://example.com/path?x=1").as_deref(),
            Some("https://example.com/path?x=1")
        );
        assert_eq!(
            https_upgrade_url("http://example.com").as_deref(),
            Some("https://example.com/")
        );
        assert_eq!(
            https_upgrade_url("http://example.com:80/a/b").as_deref(),
            Some("https://example.com/a/b")
        );
        assert_eq!(
            https_upgrade_url("http://example.com?q=1").as_deref(),
            Some("https://example.com/?q=1")
        );
        assert_eq!(
            https_upgrade_url("http://example.com:8080/a").as_deref(),
            Some("https://example.com:8080/a")
        );
        assert_eq!(https_upgrade_url("https://example.com/a"), None);
        assert_eq!(https_upgrade_url("http://"), None);
        assert_eq!(https_upgrade_url("http://:80/a"), None);
        assert_eq!(https_upgrade_url("http://user@example.com/a"), None);
        assert_eq!(https_upgrade_url("http://example.com/a b"), None);
        assert_eq!(https_upgrade_url("http://example.com/\r\nX: y"), None);
    }

    #[test]
    fn socks5_url_helper() {
        assert_eq!(crate::socks5_url(41234), "socks5://127.0.0.1:41234");
    }
}

//! oni-netd — daemon de rede do oni v2.
//!
//! Responsabilidades:
//! - proxy SOCKS5 local em `127.0.0.1:<porta efêmera>`, somente CONNECT, sem auth;
//! - roteamento fail-closed decidido pelo **hostname** antes de qualquer DNS:
//!   `.onion` só vai para o Tor pronto; clearnet no modo padrão vai direto;
//!   "tudo pelo Tor" só vai para o Tor pronto (caso contrário recusa);
//! - motor Tor (Arti 0.49 por padrão) sob demanda, com estados/progresso.
//!
//! O `oni-netd` não abre portas fora do loopback e não inicia o Tor no boot:
//! o motor só sobe após [`NetdHandle::start_tor`].

pub mod adblock;
mod fetch;
pub mod proxy;
mod supervisor;
pub mod tor;

pub use adblock::{
    normalize_allowlist_host, ListUpdateOutcome, ListsUpdateReport,
};
pub use fetch::MAX_LIST_FETCH_BYTES;
pub use proxy::{decide_route, is_onion_host, normalize_host, RefusalReason, Route};
pub use supervisor::{
    EngineFactory, EventCallback, Netd, NetdBuilder, NetdError, NetdEvent, NetdHandle,
    DEFAULT_DIRECT_TIMEOUT, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_LIST_FETCH_TIMEOUT,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_TOR_CONNECT_TIMEOUT,
};
pub use tor::{ArtiEngine, BoxStream, TorEngine, TorState, Upstream};

/// URL do proxy SOCKS5 local para a porta informada (para `ProxyConfig::Socks5`).
pub fn socks5_url(port: u16) -> String {
    format!("socks5://127.0.0.1:{port}")
}

//! v2.8 — spike de detecção de vídeo (mp4/webm + HLS) via CDP.
//!
//! O WebView2 expõe `Network.responseReceived` pelo protocolo DevTools; cada
//! resposta com MIME de vídeo ou playlist HLS vira um candidato de download
//! registrado nos logs da aba. O download/mux completo de HLS fica adiado para
//! o Gecko (v3), onde o pipeline de mídia é nosso.

use serde_json::Value;

/// Tipo de mídia reconhecido pelo spike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoKind {
    Mp4,
    Webm,
    Hls,
}

impl VideoKind {
    pub fn label(self) -> &'static str {
        match self {
            VideoKind::Mp4 => "mp4",
            VideoKind::Webm => "webm",
            VideoKind::Hls => "HLS",
        }
    }
}

/// Classifica um MIME de resposta como vídeo progressivo ou playlist HLS.
pub fn classify_mime(mime: &str) -> Option<VideoKind> {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "video/mp4" => Some(VideoKind::Mp4),
        "video/webm" => Some(VideoKind::Webm),
        "application/vnd.apple.mpegurl" | "application/x-mpegurl" | "audio/mpegurl"
        | "audio/x-mpegurl" => Some(VideoKind::Hls),
        _ => None,
    }
}

/// Candidato de vídeo detectado numa resposta de rede.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoCandidate {
    pub url: String,
    pub mime: String,
    pub kind: VideoKind,
}

/// Extrai `(url, mimeType)` do JSON de `Network.responseReceived` e devolve o
/// candidato quando o MIME é de vídeo/HLS.
pub fn parse_response_event(json: &str) -> Option<VideoCandidate> {
    let value: Value = serde_json::from_str(json).ok()?;
    let response = value.get("response")?;
    let url = response.get("url")?.as_str()?.trim();
    if url.is_empty() || url.len() > 8192 {
        return None;
    }
    let mime = response.get("mimeType")?.as_str()?.trim();
    let kind = classify_mime(mime)?;
    Some(VideoCandidate {
        url: url.to_string(),
        mime: mime.to_string(),
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_progressive_and_hls_mimes() {
        assert_eq!(classify_mime("video/mp4"), Some(VideoKind::Mp4));
        assert_eq!(classify_mime("VIDEO/MP4; codecs=avc1"), Some(VideoKind::Mp4));
        assert_eq!(classify_mime("video/webm"), Some(VideoKind::Webm));
        assert_eq!(
            classify_mime("application/vnd.apple.mpegurl"),
            Some(VideoKind::Hls)
        );
        assert_eq!(classify_mime("application/x-mpegURL"), Some(VideoKind::Hls));
        assert_eq!(classify_mime("text/html"), None);
        assert_eq!(classify_mime("image/png"), None);
        assert_eq!(classify_mime(""), None);
    }

    #[test]
    fn parses_cdp_response_received_events() {
        let event = r#"{"frameId":"F1","loaderId":"L1","requestId":"R1","response":{"url":"https://cdn.example/clip.mp4","status":200,"mimeType":"video/mp4"}}"#;
        let found = parse_response_event(event).expect("mp4");
        assert_eq!(found.kind, VideoKind::Mp4);
        assert_eq!(found.url, "https://cdn.example/clip.mp4");

        let hls = r#"{"response":{"url":"https://cdn.example/master.m3u8","mimeType":"application/vnd.apple.mpegurl"}}"#;
        assert_eq!(
            parse_response_event(hls).map(|c| c.kind),
            Some(VideoKind::Hls)
        );

        let html = r#"{"response":{"url":"https://example.com/","mimeType":"text/html"}}"#;
        assert_eq!(parse_response_event(html), None);
        assert_eq!(parse_response_event("not json"), None);
        assert_eq!(parse_response_event(r#"{"response":{"url":"","mimeType":"video/mp4"}}"#), None);
    }
}

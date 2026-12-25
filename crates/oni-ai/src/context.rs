//! Browser page context packaging for AI prompts.
//!
//! The browser side extracts a [`PageContext`] (clean page text, selection,
//! network/console logs and an optional viewport screenshot). This module
//! turns it into a bounded prompt and a user [`Message`](crate::Message)
//! without ever embedding the screenshot base64 in the text prompt.

use reqwest::Url;

use crate::types::{InlineImage, Message};

/// Maximum number of characters of page text included in a prompt.
pub const MAX_CONTEXT_TEXT_CHARS: usize = 20_000;
/// Maximum number of characters of selected text included in a prompt.
pub const MAX_CONTEXT_SELECTION_CHARS: usize = 4_000;
/// Maximum number of captured log entries included in a prompt.
pub const MAX_CONTEXT_LOGS: usize = 200;
/// Maximum UTF-8 bytes used by the formatted log section.
pub const MAX_CONTEXT_LOG_BYTES: usize = 8 * 1024;
/// Maximum number of characters kept from one log message.
pub const MAX_CONTEXT_LOG_MESSAGE_CHARS: usize = 512;
/// Maximum number of characters kept from the page URL.
pub const MAX_CONTEXT_URL_CHARS: usize = 2_048;
/// Maximum number of characters kept from the page title.
pub const MAX_CONTEXT_TITLE_CHARS: usize = 512;
/// Marker appended whenever context content is shortened.
pub const TRUNCATION_MARKER: &str = "[truncado]";

/// Origin of a captured log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogSource {
    /// Request/response metadata captured from the tab's network stack.
    Network,
    /// Console messages captured from the tab.
    Console,
}

impl LogSource {
    /// Stable lowercase label used in the prompt.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Console => "console",
        }
    }
}

/// Severity of a captured log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    /// Verbose/debug output.
    Debug,
    /// Informational output.
    Info,
    /// Warning output.
    Warn,
    /// Error output.
    Error,
}

impl LogLevel {
    /// Stable lowercase label used in the prompt.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// One captured network or console log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// Where the entry was captured.
    pub source: LogSource,
    /// Entry severity.
    pub level: LogLevel,
    /// Log text. Newlines are flattened and long messages are truncated.
    pub message: String,
}

impl LogEntry {
    /// Creates a network log entry.
    pub fn network(level: LogLevel, message: impl Into<String>) -> Self {
        Self {
            source: LogSource::Network,
            level,
            message: message.into(),
        }
    }

    /// Creates a console log entry.
    pub fn console(level: LogLevel, message: impl Into<String>) -> Self {
        Self {
            source: LogSource::Console,
            level,
            message: message.into(),
        }
    }
}

/// Snapshot of the active browser tab sent along with an AI request.
///
/// `screenshot_base64` is raw PNG base64 without a `data:` prefix. It is
/// attached to the user message as an image by [`build_user_message`] and is
/// only referenced (never inlined) by [`build_context_prompt`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageContext {
    /// URL of the active tab.
    pub url: String,
    /// Document title.
    pub title: String,
    /// Clean visible page text.
    pub text: String,
    /// Optional user-selected text.
    pub selection: Option<String>,
    /// Captured network and console logs.
    pub logs: Vec<LogEntry>,
    /// Optional viewport screenshot encoded as raw PNG base64.
    pub screenshot_base64: Option<String>,
}

/// Returns `true` when `url` is an `http`/`https` URL whose host ends in
/// `.onion` (case-insensitive, tolerating a trailing DNS dot).
///
/// Unparseable URLs and other schemes return `false`.
pub fn is_onion_url(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host.ends_with(".onion")
}

/// Builds the bounded textual representation of `context`.
///
/// Page text is capped at [`MAX_CONTEXT_TEXT_CHARS`] characters, selection at
/// [`MAX_CONTEXT_SELECTION_CHARS`] characters, logs at [`MAX_CONTEXT_LOGS`]
/// entries and [`MAX_CONTEXT_LOG_BYTES`] bytes, and each shortened field ends
/// with [`TRUNCATION_MARKER`]. A screenshot is only announced; its base64
/// data never enters the prompt.
pub fn build_context_prompt(context: &PageContext) -> String {
    let mut sections: Vec<String> = Vec::new();

    let url = single_line(&context.url);
    let url = if url.is_empty() {
        "(desconhecida)".to_string()
    } else {
        truncate_chars(&url, MAX_CONTEXT_URL_CHARS)
    };
    let title = single_line(&context.title);
    let title = if title.is_empty() {
        "(sem título)".to_string()
    } else {
        truncate_chars(&title, MAX_CONTEXT_TITLE_CHARS)
    };
    sections.push(format!(
        "## Contexto da página\nURL: {url}\nTítulo: {title}"
    ));

    let text = context.text.trim();
    let text_block = if text.is_empty() {
        "(sem texto extraído)".to_string()
    } else {
        truncate_chars(text, MAX_CONTEXT_TEXT_CHARS)
    };
    sections.push(format!("### Texto da página\n{text_block}"));

    if let Some(selection) = context.selection.as_deref().map(str::trim) {
        if !selection.is_empty() {
            sections.push(format!(
                "### Seleção\n{}",
                truncate_chars(selection, MAX_CONTEXT_SELECTION_CHARS)
            ));
        }
    }

    if !context.logs.is_empty() {
        sections.push(format!("### Logs (rede/console)\n{}", format_logs(&context.logs)));
    }

    if let Some(screenshot) = context
        .screenshot_base64
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        sections.push(format!(
            "### Captura de tela\nCaptura da viewport anexada como imagem (image/png; {} bytes em base64).",
            screenshot.len()
        ));
    }

    sections.join("\n\n")
}

/// Builds the user [`Message`] carrying `instruction` plus the active page
/// context.
///
/// When `context.screenshot_base64` holds non-empty data, a PNG
/// [`InlineImage`] is attached to the message. Providers serialize it as a
/// multimodal image part.
pub fn build_user_message(instruction: &str, context: &PageContext) -> Message {
    let context_prompt = build_context_prompt(context);
    let instruction = instruction.trim();
    let text = if instruction.is_empty() {
        context_prompt
    } else {
        format!("{instruction}\n\n{context_prompt}")
    };

    let mut images = Vec::new();
    if let Some(screenshot) = context
        .screenshot_base64
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        images.push(InlineImage::from_png_base64(screenshot));
    }

    Message::user_with_images(text, images)
}

/// Truncates `text` to at most `max_chars` Unicode scalar values, appending
/// [`TRUNCATION_MARKER`] when shortening occurred.
fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let marker_chars = TRUNCATION_MARKER.chars().count();
    if max_chars <= marker_chars {
        return TRUNCATION_MARKER.chars().take(max_chars).collect();
    }
    let mut kept: String = text.chars().take(max_chars - marker_chars).collect();
    kept.push_str(TRUNCATION_MARKER);
    kept
}

/// Flattens line breaks and runs of whitespace in single-line metadata.
fn single_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn format_logs(logs: &[LogEntry]) -> String {
    // Reserve room for a separator newline plus the truncation marker so the
    // marker always fits when at least one entry had to be omitted.
    let usable = MAX_CONTEXT_LOG_BYTES.saturating_sub(TRUNCATION_MARKER.len() + 1);
    let mut body = String::new();
    let mut included = 0usize;
    let mut omitted = 0usize;

    for (index, entry) in logs.iter().enumerate() {
        if index >= MAX_CONTEXT_LOGS {
            omitted = logs.len() - index;
            break;
        }
        let message = single_line(&entry.message);
        let message = truncate_chars(&message, MAX_CONTEXT_LOG_MESSAGE_CHARS);
        let line = format!(
            "- [{}:{}] {}",
            entry.source.as_str(),
            entry.level.as_str(),
            message
        );
        let separator = usize::from(included > 0);
        if body.len() + separator + line.len() > usable {
            omitted = logs.len() - index;
            break;
        }
        if included > 0 {
            body.push('\n');
        }
        body.push_str(&line);
        included += 1;
    }

    if omitted > 0 {
        if !body.is_empty() {
            body.push('\n');
        }
        body.push_str(TRUNCATION_MARKER);
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_context() -> PageContext {
        PageContext {
            url: "https://example.com/docs?q=1".into(),
            title: "Documentação".into(),
            text: "Linha 1\nLinha 2".into(),
            selection: Some("trecho selecionado".into()),
            logs: vec![
                LogEntry::network(LogLevel::Info, "GET /api 200"),
                LogEntry::console(LogLevel::Error, "TypeError: x is undefined"),
            ],
            screenshot_base64: Some("iVBORw0KGgo=".into()),
        }
    }

    #[test]
    fn onion_detection_handles_subdomains_case_and_trailing_dot() {
        assert!(is_onion_url("http://abcdef.onion/"));
        assert!(is_onion_url("https://sub.ABCDEF.ONION/path?x=1#frag"));
        assert!(is_onion_url("http://abcdef.onion./"));
        assert!(is_onion_url("  https://x.onion  "));

        assert!(!is_onion_url("https://onion.com/"));
        assert!(!is_onion_url("https://notonion/"));
        assert!(!is_onion_url("https://example.onion.com/"));
        assert!(!is_onion_url("https://example.com/?next=.onion"));
        assert!(!is_onion_url("http://onion/"));
        assert!(!is_onion_url("ftp://abcdef.onion/"));
        assert!(!is_onion_url(""));
        assert!(!is_onion_url("not a url"));
        assert!(!is_onion_url("https://[::1]/"));
    }

    #[test]
    fn prompt_contains_all_sections_and_never_embeds_screenshot_data() {
        let context = sample_context();
        let prompt = build_context_prompt(&context);
        assert!(prompt.contains("## Contexto da página"));
        assert!(prompt.contains("URL: https://example.com/docs?q=1"));
        assert!(prompt.contains("Título: Documentação"));
        assert!(prompt.contains("### Texto da página\nLinha 1\nLinha 2"));
        assert!(prompt.contains("### Seleção\ntrecho selecionado"));
        assert!(prompt.contains("### Logs (rede/console)"));
        assert!(prompt.contains("- [network:info] GET /api 200"));
        assert!(prompt.contains("- [console:error] TypeError: x is undefined"));
        assert!(prompt.contains("### Captura de tela"));
        assert!(prompt.contains("12 bytes em base64"));
        assert!(!prompt.contains("iVBORw0KGgo="));
    }

    #[test]
    fn prompt_uses_placeholders_for_missing_url_title_and_text() {
        let context = PageContext::default();
        let prompt = build_context_prompt(&context);
        assert!(prompt.contains("URL: (desconhecida)"));
        assert!(prompt.contains("Título: (sem título)"));
        assert!(prompt.contains("(sem texto extraído)"));
        assert!(!prompt.contains("### Seleção"));
        assert!(!prompt.contains("### Logs"));
        assert!(!prompt.contains("### Captura de tela"));
    }

    #[test]
    fn long_text_and_selection_are_capped_with_explicit_marker() {
        let long_text = "é".repeat(MAX_CONTEXT_TEXT_CHARS + 500);
        let long_selection = "🚀".repeat(MAX_CONTEXT_SELECTION_CHARS + 10);
        let context = PageContext {
            text: long_text,
            selection: Some(long_selection),
            ..PageContext::default()
        };
        let prompt = build_context_prompt(&context);
        assert!(prompt.contains(TRUNCATION_MARKER));
        let text_start = prompt.find("### Texto da página\n").unwrap() + "### Texto da página\n".len();
        let text_end = prompt.find("\n\n### Seleção").unwrap();
        let text_section = &prompt[text_start..text_end];
        assert_eq!(text_section.chars().count(), MAX_CONTEXT_TEXT_CHARS);
        assert!(text_section.ends_with(TRUNCATION_MARKER));

        let selection_start = prompt.find("### Seleção\n").unwrap() + "### Seleção\n".len();
        let selection_section = &prompt[selection_start..];
        assert_eq!(selection_section.chars().count(), MAX_CONTEXT_SELECTION_CHARS);
        assert!(selection_section.ends_with(TRUNCATION_MARKER));
    }

    #[test]
    fn short_text_is_not_marked_as_truncated() {
        let context = sample_context();
        let prompt = build_context_prompt(&context);
        assert!(!prompt.contains(TRUNCATION_MARKER));
    }

    #[test]
    fn logs_are_capped_at_entry_count_and_marked() {
        let logs: Vec<LogEntry> = (0..MAX_CONTEXT_LOGS + 5)
            .map(|index| LogEntry::network(LogLevel::Info, format!("req {index}")))
            .collect();
        let context = PageContext {
            logs,
            ..PageContext::default()
        };
        let prompt = build_context_prompt(&context);
        assert!(prompt.contains("- [network:info] req 0"));
        assert!(prompt.contains(&format!("- [network:info] req {}", MAX_CONTEXT_LOGS - 1)));
        assert!(!prompt.contains(&format!("- [network:info] req {}", MAX_CONTEXT_LOGS)));
        assert!(prompt.contains(TRUNCATION_MARKER));
    }

    #[test]
    fn logs_are_capped_by_total_bytes_and_utf8_stays_valid() {
        let message = "ç".repeat(MAX_CONTEXT_LOG_MESSAGE_CHARS + 100);
        let logs: Vec<LogEntry> = (0..MAX_CONTEXT_LOGS)
            .map(|_| LogEntry::console(LogLevel::Warn, message.clone()))
            .collect();
        let context = PageContext {
            logs,
            ..PageContext::default()
        };
        let prompt = build_context_prompt(&context);
        let logs_start = prompt.find("### Logs (rede/console)\n").unwrap()
            + "### Logs (rede/console)\n".len();
        let logs_section = &prompt[logs_start..];
        assert!(logs_section.len() <= MAX_CONTEXT_LOG_BYTES);
        assert!(logs_section.ends_with(TRUNCATION_MARKER));
        assert!(logs_section.contains(TRUNCATION_MARKER));
    }

    #[test]
    fn log_messages_are_flattened_and_per_entry_truncated() {
        let message = format!("linha 1\nlinha 2 {}", "x".repeat(MAX_CONTEXT_LOG_MESSAGE_CHARS + 50));
        let context = PageContext {
            logs: vec![LogEntry::console(LogLevel::Info, message)],
            ..PageContext::default()
        };
        let prompt = build_context_prompt(&context);
        let line = prompt
            .lines()
            .find(|line| line.starts_with("- [console:info]"))
            .unwrap();
        assert!(line.starts_with("- [console:info] linha 1 linha 2 "));
        assert!(line.ends_with(TRUNCATION_MARKER));
        let message_part = line.trim_start_matches("- [console:info] ");
        assert!(message_part.chars().count() <= MAX_CONTEXT_LOG_MESSAGE_CHARS);
    }

    #[test]
    fn long_url_and_title_are_single_line_and_capped() {
        let context = PageContext {
            url: format!("https://example.com/\n{}", "a".repeat(MAX_CONTEXT_URL_CHARS + 100)),
            title: format!("Título\n{}\nquebrado", "b".repeat(MAX_CONTEXT_TITLE_CHARS + 100)),
            ..PageContext::default()
        };
        let prompt = build_context_prompt(&context);
        let url_line = prompt.lines().find(|line| line.starts_with("URL: ")).unwrap();
        let title_line = prompt.lines().find(|line| line.starts_with("Título: ")).unwrap();
        assert!(url_line.ends_with(TRUNCATION_MARKER));
        assert!(title_line.ends_with(TRUNCATION_MARKER));
        assert!(url_line.chars().count() <= "URL: ".len() + MAX_CONTEXT_URL_CHARS);
        assert!(title_line.chars().count() <= "Título: ".len() + MAX_CONTEXT_TITLE_CHARS);
        assert!(title_line.contains("Título bbb"));
    }

    #[test]
    fn build_user_message_attaches_trimmed_png_screenshot_and_instruction() {
        let context = sample_context();
        let message = build_user_message("  Analise esta página.  ", &context);
        assert!(message.content.starts_with("Analise esta página.\n\n"));
        assert!(message.content.contains("## Contexto da página"));
        assert!(!message.content.contains("iVBORw0KGgo="));
        assert_eq!(message.images.len(), 1);
        assert_eq!(message.images[0].media_type, "image/png");
        assert_eq!(message.images[0].data_base64, "iVBORw0KGgo=");
        assert_eq!(message.images[0].data_url(), "data:image/png;base64,iVBORw0KGgo=");
    }

    #[test]
    fn build_user_message_without_instruction_or_screenshot_has_no_image() {
        let context = PageContext {
            url: "https://example.com".into(),
            title: "Exemplo".into(),
            text: "Olá".into(),
            selection: None,
            logs: Vec::new(),
            screenshot_base64: Some("   ".into()),
        };
        let message = build_user_message("  ", &context);
        assert!(message.content.starts_with("## Contexto da página"));
        assert!(message.content.contains("URL: https://example.com"));
        assert!(message.images.is_empty());
    }

    #[test]
    fn truncate_chars_respects_tiny_limits() {
        assert_eq!(truncate_chars("abc", 3), "abc");
        assert_eq!(truncate_chars("abcdef", 10), "abcdef");
        assert_eq!(truncate_chars("abcdef", 0), "");
        assert_eq!(truncate_chars("abcdef", 4), "[tru");
        assert_eq!(
            truncate_chars("abcdefghijklmnop", TRUNCATION_MARKER.chars().count()),
            TRUNCATION_MARKER
        );
    }
}

//! Incremental Server-Sent Events (SSE) line parser.
//!
//! The parser is intentionally transport-agnostic: feed it arbitrary byte
//! chunks (they may split a line, a UTF-8 scalar value, or a `\r\n` pair at
//! any byte) and it returns complete events whenever a blank line is seen.
//! Single lines longer than [`MAX_SSE_LINE_BYTES`] are refused so a malicious
//! or broken server cannot grow the line buffer without bound.

/// Default maximum number of bytes accepted in a single SSE line.
pub const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;

/// One dispatched SSE event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// Value of the `event:` field, or `None` when absent/empty (default
    /// event type).
    pub event: Option<String>,
    /// All `data:` lines of the event joined with `\n`.
    pub data: String,
}

/// Errors produced by [`SseParser`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SseError {
    /// A single line exceeded the configured byte limit.
    #[error("SSE line exceeds the {limit}-byte limit")]
    LineTooLong {
        /// Configured maximum line length in bytes.
        limit: usize,
    },
    /// A complete line was not valid UTF-8.
    #[error("SSE line is not valid UTF-8")]
    InvalidUtf8,
    /// A previous call failed; the parser refuses further input.
    #[error("SSE parser is poisoned after an earlier error")]
    Poisoned,
}

/// Incremental SSE parser.
///
/// Handles LF, CRLF and lone CR line endings, comments (`:`), `event:`
/// fields and multi-line `data:` fields. `id:` and `retry:` fields are parsed
/// as fields and ignored. Feed bytes with [`SseParser::feed`] and call
/// [`SseParser::finish`] at end of stream to flush a trailing partial line or
/// event that was not terminated by a blank line.
#[derive(Debug, Clone)]
pub struct SseParser {
    max_line_bytes: usize,
    line: Vec<u8>,
    /// Set after a CR line terminator until the next byte is inspected, so
    /// the LF of a CRLF pair split across chunks is swallowed.
    swallow_lf: bool,
    event: Option<String>,
    data_lines: Vec<String>,
    failed: bool,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    /// Creates a parser with the default [`MAX_SSE_LINE_BYTES`] line limit.
    pub fn new() -> Self {
        Self::with_max_line_bytes(MAX_SSE_LINE_BYTES)
    }

    /// Creates a parser with a custom single-line byte limit.
    pub fn with_max_line_bytes(max_line_bytes: usize) -> Self {
        Self {
            max_line_bytes,
            line: Vec::new(),
            swallow_lf: false,
            event: None,
            data_lines: Vec::new(),
            failed: false,
        }
    }

    /// Feeds bytes and returns every event completed by them.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<SseEvent>, SseError> {
        if self.failed {
            return Err(SseError::Poisoned);
        }

        let mut events = Vec::new();
        for &byte in bytes {
            if self.swallow_lf {
                self.swallow_lf = false;
                if byte == b'\n' {
                    continue;
                }
            }

            match byte {
                b'\r' => {
                    if let Err(error) = self.end_line(&mut events) {
                        self.failed = true;
                        return Err(error);
                    }
                    self.swallow_lf = true;
                }
                b'\n' => {
                    if let Err(error) = self.end_line(&mut events) {
                        self.failed = true;
                        return Err(error);
                    }
                }
                _ => {
                    if self.line.len() >= self.max_line_bytes {
                        self.failed = true;
                        return Err(SseError::LineTooLong {
                            limit: self.max_line_bytes,
                        });
                    }
                    self.line.push(byte);
                }
            }
        }
        Ok(events)
    }

    /// Flushes the end of the stream.
    ///
    /// A trailing line without a terminator and a pending event without a
    /// final blank line are both dispatched, so a cleanly closed connection
    /// never loses the last event.
    pub fn finish(&mut self) -> Result<Vec<SseEvent>, SseError> {
        if self.failed {
            return Err(SseError::Poisoned);
        }

        let mut events = Vec::new();
        if !self.line.is_empty() {
            if let Err(error) = self.end_line(&mut events) {
                self.failed = true;
                return Err(error);
            }
        }
        self.dispatch(&mut events);
        self.swallow_lf = false;
        Ok(events)
    }

    fn end_line(&mut self, events: &mut Vec<SseEvent>) -> Result<(), SseError> {
        let mut raw = std::mem::take(&mut self.line);
        let result = (|| -> Result<(), SseError> {
            let line = std::str::from_utf8(&raw).map_err(|_| SseError::InvalidUtf8)?;

            if line.is_empty() {
                self.dispatch(events);
                return Ok(());
            }
            if line.starts_with(':') {
                return Ok(());
            }

            let (field, value) = match line.find(':') {
                Some(colon) => {
                    let value = &line[colon + 1..];
                    // The SSE specification removes at most one leading space.
                    let value = value.strip_prefix(' ').unwrap_or(value);
                    (&line[..colon], value)
                }
                None => (line, ""),
            };

            match field {
                "data" => self.data_lines.push(value.to_string()),
                "event" => {
                    self.event = if value.is_empty() {
                        None
                    } else {
                        Some(value.to_string())
                    };
                }
                _ => {}
            }
            Ok(())
        })();

        raw.clear();
        self.line = raw;
        result
    }

    fn dispatch(&mut self, events: &mut Vec<SseEvent>) {
        if self.data_lines.is_empty() {
            self.event = None;
            return;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        events.push(SseEvent {
            event: self.event.take(),
            data,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_byte_by_byte(payload: &[u8]) -> Vec<SseEvent> {
        let mut parser = SseParser::new();
        let mut events = Vec::new();
        for byte in payload {
            events.extend(parser.feed(std::slice::from_ref(byte)).expect("valid SSE"));
        }
        events.extend(parser.finish().expect("valid SSE finish"));
        events
    }

    #[test]
    fn parses_payload_byte_by_byte_with_all_line_endings_and_utf8_splits() {
        let payload = concat!(
            ": keep-alive\r\n",
            "\r\n",
            "event: message_start\r\n",
            "data: {\"text\":\"olá\"}\r\n",
            "\r\n",
            "event: content_block_delta\n",
            "data: linha 1\n",
            "data: linha 2\n",
            "data: açaí 🚀\n",
            "\n",
            "data:sem-espaço\r\n",
            "\r\n",
            "data: cr-only\r",
            "data: second\r",
            "\r",
            "data: sem-linha-final",
        );

        let events = feed_byte_by_byte(payload.as_bytes());

        assert_eq!(events.len(), 5);
        assert_eq!(
            events[0],
            SseEvent {
                event: Some("message_start".to_string()),
                data: "{\"text\":\"olá\"}".to_string(),
            }
        );
        assert_eq!(
            events[1],
            SseEvent {
                event: Some("content_block_delta".to_string()),
                data: "linha 1\nlinha 2\naçaí 🚀".to_string(),
            }
        );
        assert_eq!(
            events[2],
            SseEvent {
                event: None,
                data: "sem-espaço".to_string(),
            }
        );
        assert_eq!(
            events[3],
            SseEvent {
                event: None,
                data: "cr-only\nsecond".to_string(),
            }
        );
        assert_eq!(
            events[4],
            SseEvent {
                event: None,
                data: "sem-linha-final".to_string(),
            }
        );
    }

    #[test]
    fn flushes_trailing_unterminated_event_on_finish() {
        let mut parser = SseParser::new();
        assert!(parser.feed(b"event: ping\ndata: {\"ok\":true}").unwrap().is_empty());
        let events = parser.finish().unwrap();
        assert_eq!(
            events,
            vec![SseEvent {
                event: Some("ping".to_string()),
                data: "{\"ok\":true}".to_string(),
            }]
        );
        // A second finish has nothing left to flush.
        assert!(parser.finish().unwrap().is_empty());
    }

    #[test]
    fn handles_split_crlf_empty_data_and_event_reset() {
        let mut parser = SseParser::new();
        // CR at end of one chunk, LF at start of the next: one terminator.
        let mut events = parser.feed(b"event: custom\r".as_slice()).unwrap();
        events.extend(parser.feed(b"\ndata:\r\n\r\n").unwrap());
        assert_eq!(
            events,
            vec![SseEvent {
                event: Some("custom".to_string()),
                data: String::new(),
            }]
        );

        // Event name without data is discarded on the blank line.
        let mut events = parser.feed(b"event: sem-dados\n\n").unwrap();
        events.extend(parser.feed(b"data: ok\n\n").unwrap());
        assert_eq!(
            events,
            vec![SseEvent {
                event: None,
                data: "ok".to_string(),
            }]
        );
    }

    #[test]
    fn validates_utf8_only_once_a_full_line_is_available() {
        let mut parser = SseParser::new();
        let bytes = b"data: \xF0\x9F\x9A\x80\n\n";
        let mut events = Vec::new();
        for chunk in bytes.chunks(2) {
            events.extend(parser.feed(chunk).unwrap());
        }
        events.extend(parser.finish().unwrap());
        assert_eq!(
            events,
            vec![SseEvent {
                event: None,
                data: "🚀".to_string(),
            }]
        );

        let mut parser = SseParser::new();
        let error = parser.feed(b"data: \xFF\n").unwrap_err();
        assert_eq!(error, SseError::InvalidUtf8);
        // Once failed, the parser stays failed.
        assert_eq!(parser.feed(b"data: ok\n\n").unwrap_err(), SseError::Poisoned);
        assert_eq!(parser.finish().unwrap_err(), SseError::Poisoned);
    }

    #[test]
    fn refuses_lines_over_the_configured_limit() {
        let mut parser = SseParser::with_max_line_bytes(9);
        // Exactly 9 bytes is accepted, including as separate chunks.
        let mut events = parser.feed(b"data: 12").unwrap();
        assert!(events.is_empty());
        events.extend(parser.feed(b"3\n\n").unwrap());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "123");

        let mut parser = SseParser::with_max_line_bytes(4);
        assert!(parser.feed(b"data").unwrap().is_empty());
        let error = parser.feed(b" ").unwrap_err();
        assert_eq!(error, SseError::LineTooLong { limit: 4 });
        assert_eq!(parser.feed(b"\n").unwrap_err(), SseError::Poisoned);
    }
}

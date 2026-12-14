//! What a refused HTTP reply said, as bounded text a caller can display.

use std::io::Read;

use ureq::Body;
use ureq::http::{HeaderMap, Response};

/// Long enough for a consent URL carrying OAuth parameters, short enough that
/// a hostile server cannot flood an error message.
const MAX_EXCERPT_CHARS: usize = 2048;
/// Bytes read from a refusal body; the rest is never downloaded.
const MAX_BODY_BYTES: u64 = 4 * MAX_EXCERPT_CHARS as u64 + 4;

/// One line of at most `MAX_EXCERPT_CHARS` characters, ending in `…` when cut.
/// Control and invisible formatting characters become spaces: they could drive
/// a terminal or make a URL display as another one.
pub(crate) fn excerpt(text: &str) -> String {
    let visible: String = text
        .chars()
        .map(|c| if is_unsafe_to_display(c) { ' ' } else { c })
        .collect();
    let line = visible.split_whitespace().collect::<Vec<_>>().join(" ");
    match line.char_indices().nth(MAX_EXCERPT_CHARS) {
        Some((end, _)) => format!("{}…", &line[..end]),
        None => line,
    }
}

fn is_unsafe_to_display(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

/// Every `WWW-Authenticate` header of a reply, joined as one challenge list.
pub(crate) fn challenge_header(headers: &HeaderMap) -> String {
    headers
        .get_all("www-authenticate")
        .iter()
        .map(|value| String::from_utf8_lossy(value.as_bytes()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The challenge header and the body excerpt of a refused reply, or an empty
/// string when the server sent neither.
pub(crate) fn detail(response: Response<Body>) -> String {
    let challenge = excerpt(&challenge_header(response.headers()));
    let mut bytes = Vec::new();
    // A body that breaks midway still holds what was read before the error.
    let _ = response
        .into_body()
        .into_reader()
        .take(MAX_BODY_BYTES)
        .read_to_end(&mut bytes);
    let body = excerpt(&String::from_utf8_lossy(&bytes));

    let mut parts = Vec::new();
    if !challenge.is_empty() {
        parts.push(format!("www-authenticate: {challenge}"));
    }
    if !body.is_empty() {
        parts.push(format!("body: {body}"));
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Client, ClientInfo, Error, McpServer, McpTransport, direct};
    use std::io::{BufRead, BufReader, Write};

    /// Connect a client to a listener that answers one request with `reply`.
    fn connect_error(reply: String) -> Error {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut request = BufReader::new(stream);
            let mut body_len = 0;
            let mut line = String::new();
            while request.read_line(&mut line).unwrap() > 2 {
                let header = line.to_ascii_lowercase();
                if let Some(value) = header.strip_prefix("content-length:") {
                    body_len = value.trim().parse().unwrap();
                }
                line.clear();
            }
            request.read_exact(&mut vec![0; body_len]).unwrap();
            // The client may hang up before a flood is fully written.
            let _ = request.get_mut().write_all(reply.as_bytes());
        });
        let server = McpServer {
            name: "gateway".into(),
            transport: McpTransport::Http,
            url: Some(url),
            timeout: 5,
            ..Default::default()
        };
        let info = ClientInfo {
            name: "test",
            version: "0",
        };
        match Client::connect(&server, &info, direct) {
            Ok(_) => panic!("the server refused the request"),
            Err(error) => error,
        }
    }

    fn reply(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn a_401_carries_every_challenge_and_the_body() {
        let error = connect_error(reply(
            "401 Unauthorized",
            "www-authenticate: Basic realm=\"a\"\r\nwww-authenticate: Bearer scope=\"b\"\r\n",
            "Consent needed:\n https://gateway.example/consent?id=1",
        ));
        let detail = "www-authenticate: Basic realm=\"a\", Bearer scope=\"b\"; \
                      body: Consent needed: https://gateway.example/consent?id=1";
        assert_eq!(
            error,
            Error::Unauthorized {
                detail: detail.into()
            }
        );
        assert_eq!(
            error.to_string(),
            format!("mcp http: 401 unauthorized: {detail}")
        );
    }

    #[test]
    fn a_bare_401_says_the_server_gave_no_detail() {
        let error = connect_error(reply("401 Unauthorized", "", ""));
        assert_eq!(
            error,
            Error::Unauthorized {
                detail: String::new()
            }
        );
        assert_eq!(
            error.to_string(),
            "mcp http: 401 unauthorized (the server gave no detail)"
        );
    }

    #[test]
    fn a_flooding_401_is_bounded() {
        let error = connect_error(reply("401 Unauthorized", "", &"é".repeat(5_000_000)));
        let Error::Unauthorized { detail } = error else {
            panic!("expected a 401, got {error}");
        };
        assert_eq!(detail, format!("body: {}…", "é".repeat(MAX_EXCERPT_CHARS)));
    }

    #[test]
    fn another_refusal_keeps_its_status_and_body() {
        let error = connect_error(reply("403 Forbidden", "", "ask the gateway admin"));
        assert_eq!(
            error,
            Error::Failed("mcp http: status 403: ask the gateway admin".into())
        );
        let error = connect_error(reply("503 Service Unavailable", "", ""));
        assert_eq!(error, Error::Failed("mcp http: status 503".into()));
    }

    #[test]
    fn excerpt_neutralizes_terminal_escapes_and_bidi_overrides() {
        assert_eq!(
            excerpt("a\u{1b}[2Jb\r\n\tc\u{202E}d\u{200B}e"),
            "a [2Jb c d e"
        );
    }
}

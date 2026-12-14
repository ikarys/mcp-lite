//! The synchronous MCP client: JSON-RPC 2.0 over stdio (a child process) and
//! streamable HTTP (ureq). Only `initialize`, `tools/list` and `tools/call`.
//! No async runtime: a hanging server is bounded by a per-call timeout that
//! kills the child.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::error::Error;
use crate::refusal;
use crate::server::{McpServer, McpTool, McpTransport};

const PROTOCOL_VERSION: &str = "2025-06-18";
/// Bound `tools/list` pagination so a hostile server cannot loop forever.
const MAX_TOOL_PAGES: usize = 100;

/// A connected MCP server, ready for `tools/list` and `tools/call`.
pub struct Client {
    transport: Transport,
    timeout: Duration,
    /// The `Mcp-Session-Id` a streamable-HTTP server assigned at `initialize`.
    session_id: Option<String>,
}

enum Transport {
    Stdio {
        child: Box<Child>,
        stdin: Box<ChildStdin>,
        rx: mpsc::Receiver<String>,
    },
    Http {
        url: String,
        headers: BTreeMap<String, String>,
        /// One agent per client: its connection pool keeps the TCP and TLS
        /// connection alive from `initialize` to the last call.
        agent: ureq::Agent,
    },
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The client identity sent in the `initialize` request.
/// Client identity sent to the server during MCP initialization.
#[derive(Debug, Clone, Copy)]
pub struct ClientInfo<'a> {
    /// Application name shown to the server.
    pub name: &'a str,
    /// Application version shown to the server.
    pub version: &'a str,
}

impl Client {
    /// Open the transport and complete the `initialize` handshake.
    pub fn connect(
        server: &McpServer,
        info: &ClientInfo,
        spawn: impl FnOnce(&str, &[String]) -> Command,
    ) -> Result<Client, Error> {
        let timeout = Duration::from_secs(if server.timeout == 0 {
            60
        } else {
            server.timeout
        });
        let transport = match server.transport {
            McpTransport::Stdio => {
                let program = server
                    .command
                    .as_deref()
                    .filter(|command| !command.trim().is_empty())
                    .ok_or_else(|| format!("mcp {}: no command", server.name))?;
                let mut cmd = spawn(program, &server.args);
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null());
                for (key, value) in &server.env {
                    cmd.env(key, value);
                }
                if let Some(token) = server
                    .auth_token
                    .as_deref()
                    .filter(|token| !token.trim().is_empty())
                {
                    cmd.env("MCP_AUTH_TOKEN", token);
                }
                let mut child = cmd
                    .spawn()
                    .map_err(|error| format!("mcp {}: spawn failed: {error}", server.name))?;
                let stdin = child.stdin.take().ok_or("mcp: no stdin")?;
                let stdout = child.stdout.take().ok_or("mcp: no stdout")?;
                let (tx, rx) = mpsc::channel();
                thread::spawn(move || {
                    for line in BufReader::new(stdout).lines() {
                        match line {
                            Ok(line) => {
                                if tx.send(line).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });
                Transport::Stdio {
                    child: Box::new(child),
                    stdin: Box::new(stdin),
                    rx,
                }
            }
            McpTransport::Http => Transport::Http {
                url: server.url.clone().unwrap_or_default(),
                headers: http_headers(server),
                agent: ureq::Agent::config_builder()
                    .timeout_global(Some(timeout))
                    .http_status_as_error(false)
                    .build()
                    .into(),
            },
        };
        let mut client = Client {
            transport,
            timeout,
            session_id: None,
        };
        client.request(
            "initialize",
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": info.name, "version": info.version },
            }),
        )?;
        client.send_initialized()?;
        Ok(client)
    }

    /// `tools/list`: the server's tools, in its own order.
    pub fn list_tools(&mut self) -> Result<Vec<McpTool>, Error> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;

        for _ in 0..MAX_TOOL_PAGES {
            let params = match &cursor {
                None => json!({}),
                Some(cursor) => json!({ "cursor": cursor }),
            };
            let result = self.request("tools/list", params)?;

            if let Some(page) = result.get("tools").and_then(Value::as_array) {
                for tool in page {
                    tools.push(value_to_tool(tool)?);
                }
            }

            match result.get("nextCursor").and_then(Value::as_str) {
                Some(next) => {
                    if cursor.as_deref() == Some(next) {
                        return Err(Error::Failed(format!(
                            "mcp: tools/list repeated its cursor {next}"
                        )));
                    }
                    cursor = Some(next.to_string());
                }
                None => return Ok(tools),
            }
        }

        Err(Error::Failed(format!(
            "mcp: tools/list exceeded {MAX_TOOL_PAGES} pages"
        )))
    }

    /// `tools/call`: run one tool and return its text result.
    pub fn call_tool(&mut self, name: &str, args: Value) -> Result<String, Error> {
        let result = self.request("tools/call", json!({ "name": name, "arguments": args }))?;
        if result.get("isError").and_then(Value::as_bool) == Some(true) {
            return Err(Error::Failed(
                tool_text(&result).unwrap_or_else(|| "mcp tool error".into()),
            ));
        }
        Ok(tool_text(&result).unwrap_or_default())
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, Error> {
        match &mut self.transport {
            Transport::Stdio { child, stdin, rx } => {
                stdio_request(child, stdin, rx, method, params, self.timeout)
            }
            Transport::Http {
                url,
                headers,
                agent,
            } => {
                let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
                let body =
                    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
                let reply = http_post(agent, url, headers, &mut self.session_id, &body)?;
                reply_response(&reply)
            }
        }
    }

    /// The MCP `notifications/initialized` notification after `initialize`.
    fn send_initialized(&mut self) -> Result<(), Error> {
        match &mut self.transport {
            Transport::Stdio { stdin, .. } => {
                let message = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
                writeln!(stdin, "{message}")
                    .and_then(|()| stdin.flush())
                    .map_err(|error| format!("mcp write failed: {error}"))?;
                Ok(())
            }
            Transport::Http {
                url,
                headers,
                agent,
            } => {
                let body = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
                http_post(agent, url, headers, &mut self.session_id, &body).map(|_| ())
            }
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Transport::Stdio { child, .. } = &mut self.transport {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Spawn a stdio server without a sandbox.
///
/// The caller is responsible for sandboxing an untrusted server.
pub fn direct(program: &str, args: &[String]) -> Command {
    let mut command = Command::new(program);
    command.args(args);
    command
}

fn stdio_request(
    child: &mut Child,
    stdin: &mut ChildStdin,
    rx: &mpsc::Receiver<String>,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value, Error> {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let message = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
    writeln!(stdin, "{message}")
        .and_then(|()| stdin.flush())
        .map_err(|error| format!("mcp write failed: {error}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return kill(child, "mcp: timed out");
        }
        match rx.recv_timeout(remaining) {
            Ok(line) => {
                if let Some(outcome) = parse_response(&line) {
                    return outcome;
                }
                // A notification or log line: keep reading for the response.
            }
            Err(_) => return kill(child, "mcp: timed out"),
        }
    }
}

fn kill(child: &mut Child, message: &str) -> Result<Value, Error> {
    let _ = child.kill();
    let _ = child.wait();
    Err(Error::Failed(message.to_string()))
}

/// A JSON-RPC response line: `None` for notifications, else the `result` or
/// the `error`.
fn parse_response(line: &str) -> Option<Result<Value, Error>> {
    let value: Value = serde_json::from_str(line).ok()?;
    value.get("id")?;
    if let Some(error) = value.get("error") {
        return Some(Err(Error::Failed(format!("mcp error: {error}"))));
    }
    Some(Ok(value.get("result").cloned().unwrap_or(Value::Null)))
}

/// The HTTP headers to send: the server's headers, plus the auth token as a
/// Bearer `Authorization` header when set (a manual `authorization` header,
/// in any case, is overridden).
fn http_headers(server: &McpServer) -> BTreeMap<String, String> {
    let mut headers = server.headers.clone();
    if let Some(token) = server
        .auth_token
        .as_deref()
        .filter(|token| !token.trim().is_empty())
    {
        headers.retain(|key, _| !key.eq_ignore_ascii_case("authorization"));
        headers.insert("Authorization".into(), format!("Bearer {token}"));
    }
    headers
}

/// A server's HTTP reply: its status, content type and body.
struct HttpReply {
    status: u16,
    content_type: String,
    text: String,
}

/// POST one JSON-RPC message. The session id the server assigns (at
/// `initialize`) is kept and sent back on every later message, with the
/// negotiated protocol version, as streamable HTTP requires.
fn http_post(
    agent: &ureq::Agent,
    url: &str,
    headers: &BTreeMap<String, String>,
    session_id: &mut Option<String>,
    body: &Value,
) -> Result<HttpReply, Error> {
    let mut request = agent
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(session) = session_id.as_deref() {
        request = request
            .header("Mcp-Session-Id", session)
            .header("MCP-Protocol-Version", PROTOCOL_VERSION);
    }
    for (key, value) in headers {
        request = request.header(key, value);
    }
    let response = request
        .send_json(body)
        .map_err(|error| format!("mcp http: {error}"))?;
    let status = response.status().as_u16();
    if status == 401 {
        return Err(Error::Unauthorized {
            detail: refusal::detail(response),
        });
    }
    if let Some(session) = response
        .headers()
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
    {
        session_id.replace(session.to_string());
    }
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let text = response
        .into_body()
        .read_to_string()
        .map_err(|error| format!("mcp http body: {error}"))?;
    if !(200..300).contains(&status) && !text.contains("\"jsonrpc\"") {
        let body = refusal::excerpt(&text);
        let separator = if body.is_empty() { "" } else { ": " };
        return Err(Error::Failed(format!(
            "mcp http: status {status}{separator}{body}"
        )));
    }
    Ok(HttpReply {
        status,
        content_type,
        text,
    })
}

/// The JSON-RPC response in a reply: a JSON body, or the last `data:` line of
/// an event stream.
fn reply_response(reply: &HttpReply) -> Result<Value, Error> {
    let parsed = if reply.content_type.contains("text/event-stream") {
        reply
            .text
            .lines()
            .rev()
            .filter_map(|line| line.trim().strip_prefix("data:"))
            .find_map(|data| parse_response(data.trim()))
    } else {
        parse_response(&reply.text)
    };
    parsed.unwrap_or_else(|| {
        Err(Error::Failed(format!(
            "mcp http: no response (status {})",
            reply.status
        )))
    })
}

fn value_to_tool(value: &Value) -> Result<McpTool, Error> {
    Ok(McpTool {
        name: value
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        description: value
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string),
        input_schema: value
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(|| json!({ "type": "object" })),
        annotations: value
            .get("annotations")
            .and_then(|a| serde_json::from_value(a.clone()).ok()),
    })
}

/// The text of a `tools/call` result, from its `content` parts.
fn tool_text(result: &Value) -> Option<String> {
    let content = result.get("content").and_then(Value::as_array);
    let text = content
        .map(|parts| parts.iter().map(part_text).collect::<String>())
        .unwrap_or_default();
    if !text.is_empty() {
        return Some(text);
    }
    if let Some(structured) = result.get("structuredContent") {
        return Some(structured.to_string());
    }
    content.map(|_| String::new())
}

/// One content part as text: binary parts become a marker, never their data.
fn part_text(part: &Value) -> String {
    let part_type = part
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    match part_type {
        "text" => part
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        "image" => format!(
            "[image: {}]",
            part.get("mimeType")
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
        "audio" => format!(
            "[audio: {}]",
            part.get("mimeType")
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
        "resource" => {
            let resource = part.get("resource");
            if let Some(text) = resource
                .and_then(|resource| resource.get("text"))
                .and_then(Value::as_str)
            {
                text.to_string()
            } else {
                let uri = resource
                    .and_then(|resource| resource.get("uri"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                format!("[resource: {uri}]")
            }
        }
        "resource_link" => {
            let uri = part.get("uri").and_then(Value::as_str).unwrap_or_default();
            format!("[resource link: {uri}]")
        }
        _ => format!("[{part_type} content]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_INFO: ClientInfo = ClientInfo {
        name: "test",
        version: "0",
    };

    /// A minimal MCP server in a shell script: answers initialize, reads the
    /// `initialized` notification, then answers tools/list and tools/call in
    /// order, matching the ids the client sends.
    const STDIO_SCRIPT: &str = r#"
read line
echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"t","version":"0"}}}'
read line
read line
echo '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo","description":"echoes","inputSchema":{"type":"object","properties":{"msg":{"type":"string"}}}}]}}'
read line
echo '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"hello mcp"}]}}'
"#;

    fn stdio_server() -> McpServer {
        McpServer {
            name: "t".into(),
            transport: McpTransport::Stdio,
            command: Some("sh".into()),
            args: vec!["-c".into(), STDIO_SCRIPT.into()],
            ..Default::default()
        }
    }

    #[test]
    fn a_stdio_client_lists_and_calls_tools() {
        let mut client = Client::connect(&stdio_server(), &TEST_INFO, direct).unwrap();
        let tools = client.list_tools().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "echo");
        assert_eq!(tools[0].input_schema["type"], "object");
        let text = client.call_tool("echo", json!({ "msg": "hi" })).unwrap();
        assert_eq!(text, "hello mcp");
    }

    #[test]
    fn http_headers_include_the_bearer_token() {
        let server = McpServer {
            transport: McpTransport::Http,
            auth_token: Some("secret".into()),
            ..Default::default()
        };
        let headers = http_headers(&server);
        assert_eq!(
            headers.get("Authorization").map(String::as_str),
            Some("Bearer secret")
        );
    }

    #[test]
    fn a_token_overrides_a_manual_authorization_header_in_any_case() {
        let mut server = McpServer {
            transport: McpTransport::Http,
            auth_token: Some("secret".into()),
            ..Default::default()
        };
        server
            .headers
            .insert("authorization".into(), "Bearer manual".into());
        let headers = http_headers(&server);
        assert_eq!(
            headers.get("Authorization").map(String::as_str),
            Some("Bearer secret")
        );
        assert_eq!(
            headers
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("authorization"))
                .count(),
            1
        );
    }

    #[test]
    fn an_empty_token_sends_no_authorization_header() {
        let mut server = McpServer {
            transport: McpTransport::Http,
            auth_token: Some("".into()),
            ..Default::default()
        };
        server
            .headers
            .insert("authorization".into(), "Bearer manual".into());
        let headers = http_headers(&server);
        assert_eq!(headers.get("Authorization"), None);
        assert_eq!(
            headers.get("authorization").map(String::as_str),
            Some("Bearer manual")
        );
    }

    #[test]
    fn http_headers_omit_authorization_without_a_token() {
        let server = McpServer {
            transport: McpTransport::Http,
            ..Default::default()
        };
        assert!(!http_headers(&server).contains_key("Authorization"));
    }

    #[test]
    fn a_stdio_server_receives_the_auth_token_env_var() {
        // A stdio server that returns its `MCP_AUTH_TOKEN` env var as the tool
        // result: the client must have passed the configured token to it.
        let script = r#"
read line
echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"t","version":"0"}}}'
read line
read line
echo "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"$MCP_AUTH_TOKEN\"}]}}"
"#;
        let server = McpServer {
            name: "t".into(),
            transport: McpTransport::Stdio,
            command: Some("sh".into()),
            args: vec!["-c".into(), script.into()],
            auth_token: Some("secret".into()),
            ..Default::default()
        };
        let mut client = Client::connect(&server, &TEST_INFO, direct).unwrap();
        let text = client.call_tool("env", json!({})).unwrap();
        assert_eq!(text, "secret");
    }

    #[test]
    fn a_hanging_stdio_server_times_out() {
        let server = McpServer {
            name: "hang".into(),
            transport: McpTransport::Stdio,
            command: Some("sh".into()),
            args: vec!["-c".into(), "sleep 5".into()],
            timeout: 1,
            ..Default::default()
        };
        // `sleep` never answers initialize, so connect must time out, not hang.
        let start = Instant::now();
        let result = Client::connect(&server, &TEST_INFO, direct);
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn tool_text_reads_the_content_parts() {
        let result = json!({ "content": [ { "type": "text", "text": "a" }, { "type": "text", "text": "b" } ] });
        assert_eq!(tool_text(&result).as_deref(), Some("ab"));
        assert_eq!(tool_text(&json!({})), None);
    }

    #[test]
    fn a_stdio_client_paginates_tools_list() {
        let script = r#"
read line
id=$(printf '%s' "$line" | sed 's/.*"id":\([0-9]*\).*/\1/')
echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"serverInfo\":{\"name\":\"t\",\"version\":\"0\"}}}"
read line
read line
id=$(printf '%s' "$line" | sed 's/.*"id":\([0-9]*\).*/\1/')
echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"a\",\"description\":\"a\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"p2\"}}"
read line
id=$(printf '%s' "$line" | sed 's/.*"id":\([0-9]*\).*/\1/')
case "$line" in
  *'"cursor":"p2"'*)
    echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"b\",\"description\":\"b\",\"inputSchema\":{\"type\":\"object\"}}]}}"
    ;;
  *)
    echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"error\":{\"code\":-32600,\"message\":\"missing cursor\"}}"
    ;;
esac
"#;
        let server = McpServer {
            name: "t".into(),
            transport: McpTransport::Stdio,
            command: Some("sh".into()),
            args: vec!["-c".into(), script.into()],
            ..Default::default()
        };
        let mut client = Client::connect(&server, &TEST_INFO, direct).unwrap();
        let tools = client.list_tools().unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].name, "a");
        assert_eq!(tools[1].name, "b");
    }

    #[test]
    fn a_repeated_tools_list_cursor_errors() {
        let script = r#"
read line
id=$(printf '%s' "$line" | sed 's/.*"id":\([0-9]*\).*/\1/')
echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"serverInfo\":{\"name\":\"t\",\"version\":\"0\"}}}"
read line
while read line; do
  id=$(printf '%s' "$line" | sed 's/.*"id":\([0-9]*\).*/\1/')
  echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{\"tools\":[{\"name\":\"x\",\"description\":\"x\",\"inputSchema\":{\"type\":\"object\"}}],\"nextCursor\":\"same\"}}"
done
"#;
        let server = McpServer {
            name: "t".into(),
            transport: McpTransport::Stdio,
            command: Some("sh".into()),
            args: vec!["-c".into(), script.into()],
            ..Default::default()
        };
        let mut client = Client::connect(&server, &TEST_INFO, direct).unwrap();
        let error = client.list_tools().unwrap_err();
        assert_eq!(
            error,
            Error::Failed("mcp: tools/list repeated its cursor same".into())
        );
    }

    #[test]
    fn tool_text_renders_non_text_content_parts() {
        let result = json!({
            "content": [
                { "type": "image", "mimeType": "image/png", "data": "base64" },
                { "type": "resource", "resource": { "uri": "file:///a", "text": "resource text" } },
                { "type": "resource", "resource": { "uri": "file:///b", "blob": "base64" } },
                { "type": "resource_link", "uri": "file:///c" },
                { "type": "weird" },
            ]
        });
        assert_eq!(
            tool_text(&result).as_deref(),
            Some(
                "[image: image/png]resource text[resource: file:///b][resource link: file:///c][weird content]"
            )
        );
    }

    #[test]
    fn tool_text_falls_back_to_structured_content() {
        let result = json!({ "content": [], "structuredContent": { "n": 1 } });
        assert_eq!(tool_text(&result).as_deref(), Some("{\"n\":1}"));
    }
}

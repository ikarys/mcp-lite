# Changelog

## 0.3.0

### Breaking

- `McpServer` has a new public field `oauth`. Struct literals without `..Default::default()` must add it; stored JSON is unchanged without it.

### Added

- `McpOauthClient`, set on `McpServer::oauth`: the OAuth client a human registered beforehand with the server's authorization server. `clientId` skips dynamic client registration, `redirectUri` replaces the redirect passed to `oauth::begin`, `scope` replaces the scopes the server announces.

### Fixed

- OAuth discovery follows RFC 8414 §3.1 for an issuer with a path: the metadata of `https://h/mcp/api` is looked up at `https://h/.well-known/oauth-authorization-server/mcp/api`.
- The scopes a server announces in its resource metadata are now requested when the challenge names none.

## 0.2.0

### Breaking

- `Error::Unauthorized` is now `Error::Unauthorized { detail: String }`. `detail` holds the server's `WWW-Authenticate` challenge and the start of its body, on one line, bounded and without control characters; it is empty when the server sent neither. Its `Display` text includes the detail or says there is none.

### Fixed

- OAuth discovery follows RFC 9728 §3.1: the metadata of `https://h/mcp/gitlab` is looked up at `https://h/.well-known/oauth-protected-resource/mcp/gitlab`.
- OAuth discovery no longer stops at the first missing document. It tries the URL announced by `WWW-Authenticate`, the RFC 9728 URL, then the origin root.

### Changed

- When discovery or registration fails, the error of `oauth::begin` ends with what the server's 401 said; when no resource metadata is usable, it also lists the URLs tried.
- A refusal other than 401 keeps an excerpt of its body in `Error::Failed`.

### Security

- Require `serde_json` 1.0.157 or later: earlier versions can overflow the stack on untrusted JSON (RUSTSEC-2026-0650), and this crate parses what servers send.

## 0.1.0

- First release, extracted from fennec.

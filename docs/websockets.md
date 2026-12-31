# WebSocket Authentication (`bloody_auth.ws`)

`bloody_auth.ws` is an opt-in, pure-Blood RFC 6455 WebSocket authentication and connection-lifecycle namespace shipped directly inside the `bloody_auth` package (`src/ws/`).

Because upstream Better Auth `v1.7.31` has no WebSocket plugin, `bloody_auth.ws` lives strictly outside the core HTTP router and schema:

- **Zero Better Auth parity drift:** Adds `0` HTTP routes, `0` database tables/columns, `0` OpenAPI or `.d.ts` changes, and `0` extra `package.blood` dependencies or capabilities.
- **Zero extra install steps:** Available automatically when you `blood pkg add github:aerox0/bloody-auth@vX.Y.Z` — and completely dead-code-eliminated if unused.
- **Works with official `better-auth@1.7.31` frontend clients:** Reuses your existing session cookies, `oneTimeToken` tickets, `bearer` tokens, or `jwt` tokens minted by Bloody Auth.

---

## Security Features

1. **CSWSH (`Origin`) defense (`require_origin = true` by default):**
   - Validates the `Origin` header against `config.origin` and `config.trusted_origins` (including safe wildcard patterns such as `https://*.app.example` and `ws://`/`wss://` scheme normalization).
   - Rejects CRLF, NUL, userinfo (`@`), path segments, and invalid schemes fail-closed.
   - Cookie-authenticated upgrades **always** require a trusted `Origin` header (even when `allow_missing_origin_for_non_cookie = true` for native/CLI Bearer, OTT, or JWT clients).
2. **Strict RFC 6455 §4.2.1 handshake validation:**
   - Enforces `GET` (`405`), `Upgrade: websocket` (`400`), `Connection: Upgrade` without `close` (`400`), `Sec-WebSocket-Version: 13` (`426`), and a valid 16-byte base64 `Sec-WebSocket-Key` (`400`).
3. **Authoritative session, ban, freshness & email verification checks:**
   - `Cookie`, `Bearer`, and `OneTimeToken` auth resolve against PostgreSQL/SQLite (and `SecondaryStorage`), never trusting stale cookie caches.
   - Direct session verification (`verify_session_token_direct`) works even when the `bearer` plugin is disabled (`features.bearer = false`).
   - Enforces active Admin bans (`403 user_banned` / `CLOSE 4403`), optional `require_email_verified`, and optional `require_fresh_session` (using `config.durations.session_fresh_age_seconds`).
4. **Zero secret leakage:**
   - Credential-bearing subprotocols (`bloody-auth.ticket.<token>`, `bloody-auth.jwt.<token>`) are **never** echoed in the `101 Switching Protocols` `Sec-WebSocket-Protocol` response header (only non-credential application subprotocols like `graphql-ws` are echoed).
   - Query-string tickets (`?ticket=...`) are **disabled by default** (`allow_query_ticket = false`) to prevent access-log and proxy leaks.
   - `WsPrincipal` intentionally does **not** derive `Show` — use `WsPrincipal.summary(p)` for safe redacted logging.
   - `WsAuthError` carries sanitized error codes and messages only.
5. **Two production connection primitives over `http.DetachedConn`:**
   - **`WsSocket`** (ergonomic 1-task-per-connection): non-blocking I/O with a reusable `std.sys.Poller` for real wall-clock `auth_timeout_ms` (`4408`), `read_message_timeout`, `write_timeout_ms`, and short `close_timeout_ms` (`250 ms` so stalled peers never pin workers).
   - **`WsConn`** (C10K+ multiplexed event-loop primitive): **zero per-connection `std.sys.Poller`** (1 OS fd per socket total — never hits Linux `fs.epoll.max_user_instances`), non-blocking `try_authenticate_first_frame` / `try_read_message` / `queue_text` / `flush_tx` with bounded `max_tx_buffer_bytes` slow-consumer backpressure and instant non-blocking `WsConn.close`.
   - Both wipe raw first-frame auth credentials from memory immediately after verification (`std.crypto.Wipe.wipe_in_place`), use O(1) amortized head-cursor RX buffering, and implement full RFC 6455 §5.4 fragmented `TEXT`/`BINARY` reassembly bounded by `max_frame_bytes`, `max_message_bytes`, and `max_fragments`, strict client-mask enforcement (`1002`), UTF-8 validation (`1007`), and interleaved `PING` (auto-`PONG`), `PONG`, and `CLOSE`.
6. **Live mid-connection revocation (`WsSessionGuard`):**
   - Periodically re-verifies active connections against the session store + Admin ban status (for Cookie/Bearer/OTT) or JWT expiry + JWKS signature re-verification (for JWT), closing zombie sockets cleanly with `4440` (`session_revoked`), `4403` (`user_banned`), or `4401` (`jwt_expired`).

---

## Supported Authentication Transports

Default priority order (`WsAuthPolicy.default()`):

| Priority | Method | Where the client sends it | Best for |
| --- | --- | --- | --- |
| 1 | `WsAuthMethod.OneTimeToken` | First frame `{"type":"auth","method":"ott","token":"..."}`, `Sec-WebSocket-Protocol: bloody-auth.ticket.<token>`, or opt-in `?ticket=<token>` | Cross-origin browsers (single-use, no cookie needed) |
| 2 | `WsAuthMethod.Jwt` | First frame `{"type":"auth","method":"jwt","token":"..."}`, `Authorization: Bearer <jwt>`, or `Sec-WebSocket-Protocol: bloody-auth.jwt.<token>` | Stateless / multi-service fanout with short-lived JWTs |
| 3 | `WsAuthMethod.Bearer` | `Authorization: Bearer <token>` or first frame `{"type":"auth","method":"bearer","token":"..."}` | Native mobile, desktop, CLI, and server-to-server clients |
| 4 | `WsAuthMethod.Cookie` | Browser `Cookie` header (requires trusted `Origin`) | Same-origin browser apps using standard Better Auth cookies |

---

## Server Integration in Blood

`http.Outcome.Upgrade` must be returned inline from `http.Exchange.handle`, and `http.Exchange.on_upgrade` receives ownership of the `http.DetachedConn`.

### Pattern A: Pre-Upgrade Auth (`authenticate_upgrade`)

Best for same-origin Cookie, Bearer, or subprotocol OTT/JWT upgrades:

```blood
fn handle(meta: http.RequestMeta, mut req: http.Request, _body: http.CompletedBody) -> http.Outcome {
    if meta.route_id == WS_ROUTE_ID {
        let policy: bloody_auth.ws.WsAuthPolicy = bloody_auth.ws.WsAuthPolicy.default()
        match bloody_auth.ws.authenticate_upgrade(auth.clone(), req, policy) {
            .Ok(accepted) => http.Outcome.Upgrade {
                head: accepted.response_head,
                flight: http.FlightId.new(store_principal(accepted.principal)),
            },
            .Err(resp) => http.Outcome.Reply(resp),
        }
    } else {
        http.Outcome.Reply(bloody_auth.handle(auth.clone(), req))
    }
}
```

### Pattern B: Non-Blocking Reactor Upgrade + First-Frame Auth (Recommended for High Concurrency)

Validates RFC 6455 headers and CSWSH `Origin` inline with **zero DB I/O**, then hands `DetachedConn` off-reactor to `WsSocket.authenticate_first_frame` under a real `std.sys.Poll` wall-clock deadline (`auth_timeout_ms`, default `5_000 ms`):

```blood
fn handle(_meta: http.RequestMeta, mut req: http.Request, _body: http.CompletedBody) -> http.Outcome {
    let policy: bloody_auth.ws.WsAuthPolicy = bloody_auth.ws.WsAuthPolicy.default()
    match bloody_auth.ws.prepare_deferred_upgrade(auth.clone(), req, policy) {
        .Ok(deferred) => http.Outcome.Upgrade {
            head: deferred.response_head,
            flight: http.FlightId.new(1u64),
        },
        .Err(resp) => http.Outcome.Reply(resp),
    }
}

fn on_upgrade(
    _meta: http.RequestMeta,
    _flight: http.FlightId,
    move detached: http.DetachedConn,
) -> Option<http.DetachedConn> {
    // Non-blocking handoff to a bounded pool of WebSocket worker tasks so the
    // HTTP accept/upgrade reactor never blocks on long-lived sockets.
    // Returning `.Some(move detached)` on `.Full` applies clean backpressure
    // and lets the reactor close the descriptor with zero leaks.
    match std.sync.Channel.try_send<http.DetachedConn>(ws_ch, move detached) {
        .Ok(()) => .None,
        .Err(.Full { item }) => .Some(move item),
        .Err(.Closed { item }) => .Some(move item),
    }
}

// Each concurrent worker task pulls `move detached` from `ws_ch` and runs:
fn serve_ws_connection(
    auth: bloody_auth.Auth,
    move detached: http.DetachedConn,
) {
    let policy: bloody_auth.ws.WsAuthPolicy = bloody_auth.ws.WsAuthPolicy.default()
    let sock: bloody_auth.ws.WsSocket = match bloody_auth.ws.WsSocket.from_detached(move detached, policy.clone()) {
        .Ok(s) => s,
        .Err(_) => return,
    }
    let principal: bloody_auth.ws.WsPrincipal =
        match bloody_auth.ws.WsSocket.authenticate_first_frame(auth.clone(), mut sock, policy.clone()) {
            .Ok(p) => p,
            .Err(err) => {
                // Slowloris clients close cleanly with 4408 (auth_timeout).
                bloody_auth.ws.WsSocket.close(move sock, err.close_code, err.code)
                return
            },
        }

    let guard: bloody_auth.ws.WsSessionGuard = bloody_auth.ws.WsSessionGuard.new(principal, policy)
    while true {
        match bloody_auth.ws.WsSocket.read_message_timeout(mut sock, .Some(10_000u64)) {
            .Ok(.Message { message: .Text { text } }) => {
                let _ = bloody_auth.ws.WsSocket.send_text(mut sock, text)
            },
            .Ok(.Message { message: .Binary { data } }) => {
                let _ = bloody_auth.ws.WsSocket.send_binary(mut sock, data.view_of())
            },
            .Ok(.Message { message: .Close { .. } }) => break,
            .Ok(.Timeout) => {
                // Periodically re-verify session revocation, admin bans, or JWT expiry.
                let now_ms: i64 = std.sys.Clock.wall().ns / 1_000_000i64
                if bloody_auth.ws.WsSessionGuard.needs_reverify(guard.clone(), now_ms) {
                    match bloody_auth.ws.WsSessionGuard.reverify(auth.clone(), mut guard) {
                        .Ok(()) => (),
                        .Err(err) => {
                            bloody_auth.ws.WsSocket.close(move sock, err.close_code, err.code)
                            return
                        },
                    }
                }
            },
            .Err(err) => {
                bloody_auth.ws.WsSocket.close(move sock, err.close_code, err.code)
                return
            },
        }
    }
    bloody_auth.ws.WsSocket.close(move sock, bloody_auth.ws.WS_CLOSE_NORMAL, "bye".clone())
}
```

---

## Frontend Usage with Official `better-auth@1.7.31` Client

### Same-Origin Cookie (Zero Extra Client Code)

```ts
// Browser automatically sends the Better Auth session cookie and Origin header.
const ws = new WebSocket("wss://app.example/ws");
```

### Cross-Origin Single-Use One-Time Token (First-Frame Auth — Recommended)

```ts
import { createAuthClient } from "better-auth/client";
import { oneTimeTokenClient } from "better-auth/client/plugins";

const authClient = createAuthClient({
  baseURL: "https://auth.example",
  plugins: [oneTimeTokenClient()],
});

const { data } = await authClient.oneTimeToken.generate();
const ws = new WebSocket("wss://realtime.example/ws");
ws.addEventListener("open", () => {
  ws.send(JSON.stringify({ type: "auth", method: "ott", token: data!.token }));
});
```

### Cross-Origin Single-Use OTT via Subprotocol

```ts
const { data } = await authClient.oneTimeToken.generate();
// `bloody-auth.ticket.<token>` is stripped on the server and never echoed in 101;
// `chat.v1` is negotiated normally.
const ws = new WebSocket("wss://realtime.example/ws", [
  `bloody-auth.ticket.${data!.token}`,
  "chat.v1",
]);
```

### Stateless JWT (`jwtClient`)

```ts
import { createAuthClient } from "better-auth/client";
import { jwtClient } from "better-auth/client/plugins";

const authClient = createAuthClient({
  baseURL: "https://auth.example",
  plugins: [jwtClient()],
});

const { data } = await authClient.token();
// Send via subprotocol (or first frame: `{ type: "auth", method: "jwt", token }`).
const ws = new WebSocket("wss://realtime.example/ws", [
  `bloody-auth.jwt.${data!.token}`,
  "chat.v1",
]);
```

### Native / Bun / Node Clients (`Bearer`) & Handling Close Codes

Capture `set-auth-token` in `fetchOptions.onSuccess` (when `[auth.features] bearer = true`) and send `Authorization: Bearer <token>` on upgrade or `{"type":"auth","method":"bearer","token":"..."}` in the first frame. Handle close codes `4440` (session revoked) and `4403` (banned/forbidden) by stopping reconnects and prompting sign-in, and handle `4401`/`4408` by minting a fresh OTT or JWT.

See [`examples/configs/better-auth-ws-client.ts`](../examples/configs/better-auth-ws-client.ts) for a complete TypeScript client covering Cookie, OTT, JWT, Bearer, and close-code handling.

---

## Close Codes & Policy Defaults

| Constant | Code | Meaning |
| --- | ---: | --- |
| `WS_CLOSE_NORMAL` | `1000` | Normal shutdown |
| `WS_CLOSE_PROTOCOL_ERROR` | `1002` | RFC 6455 protocol violation (e.g., unmasked client frame, unexpected continuation) |
| `WS_CLOSE_INVALID_DATA` | `1007` | Invalid UTF-8 in `TEXT` frame or reassembled `TEXT` message |
| `WS_CLOSE_MESSAGE_TOO_BIG` | `1009` | Frame, reassembled message, or fragment count exceeded policy bounds |
| `WS_CLOSE_BAD_REQUEST` | `4400` | Malformed auth JSON or unexpected first-frame type/opcode |
| `WS_CLOSE_UNAUTHORIZED` | `4401` | Missing/invalid credentials or expired JWT |
| `WS_CLOSE_FORBIDDEN` | `4403` | Untrusted `Origin`, banned user (`user_banned`), unverified email, stale session, or disallowed auth method |
| `WS_CLOSE_AUTH_TIMEOUT` | `4408` | First-frame auth deadline (`auth_timeout_ms`) exceeded |
| `WS_CLOSE_PAYLOAD_TOO_LARGE` | `4413` | Auth frame exceeded `max_auth_frame_bytes` |
| `WS_CLOSE_SESSION_REVOKED` | `4440` | Underlying session was signed out, expired, or revoked mid-connection |

Key `WsAuthPolicy` defaults:

- `require_origin = true`
- `allow_missing_origin_for_non_cookie = true`
- `allow_query_ticket = false`
- `require_email_verified = false`
- `require_fresh_session = false`
- `reverify_jwt_signature = true`
- `auth_timeout_ms = 5_000`
- `write_timeout_ms = 5_000`
- `close_timeout_ms = 250`
- `max_tx_buffer_bytes = 524_288` (512 KiB slow-consumer cap for `WsConn`)
- `reverify_interval_ms = 30_000`
- `max_auth_frame_bytes = 4_096`
- `max_frame_bytes = 65_536`
- `max_message_bytes = 262_144` (256 KiB)
- `max_fragments = 64`

Call `WsAuthPolicy.validate(policy)` at startup to fail fast on invalid limits or control characters (also enforced automatically on every upgrade/auth entrypoint). All HTTP error responses emit `Cache-Control: no-store`, and `426 Upgrade Required` includes `Sec-WebSocket-Version: 13` per RFC 6455 §4.4.

See [`examples/websocket_auth.blood`](../examples/websocket_auth.blood) (`blood run bloody_auth_examples.websocket_auth.main`) for an in-memory walkthrough, and [`examples/websocket_server_sqlite.blood`](../examples/websocket_server_sqlite.blood) (`blood run bloody_auth_examples.websocket_server_sqlite.main`) for a full live-TCP `http.BoundServer` + single-`Poller` `WsConn` server.

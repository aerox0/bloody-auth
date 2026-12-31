/**
 * Drop-in Better Auth TypeScript client authenticating WebSocket connections
 * against a Bloody Auth (`bloody_auth.ws`) server.
 *
 * Works with official `better-auth@1.7.31` frontend SDKs (Vanilla, React, Vue,
 * Svelte, Solid) with zero custom client forks.
 *
 * Install in your frontend/JS app:
 *   npm install better-auth@1.7.31
 */
import { createAuthClient } from "better-auth/client";
import { jwtClient, oneTimeTokenClient } from "better-auth/client/plugins";

let bearerToken: string | null = null;

export const authClient = createAuthClient({
  baseURL: "https://auth.example",
  plugins: [oneTimeTokenClient(), jwtClient()],
  fetchOptions: {
    onSuccess(ctx) {
      const token = ctx.response.headers.get("set-auth-token");
      if (token) {
        bearerToken = token;
      }
    },
  },
});

/** Handle Bloody Auth WebSocket close codes without blind reconnect loops. */
function attachCloseHandler(
  ws: WebSocket,
  onReconnect?: () => void,
): void {
  ws.addEventListener("close", (event) => {
    switch (event.code) {
      case 4440: // session_revoked (signed out or revoked mid-connection)
      case 4403: // forbidden (user_banned, untrusted Origin, unverified email)
        console.warn(`WebSocket closed (${event.code}: ${event.reason}); re-authentication required.`);
        break;
      case 4401: // unauthorized / jwt_expired
      case 4408: // auth_timeout (first-frame deadline exceeded)
        console.warn(`WebSocket auth expired/timed out (${event.code}); minting fresh credential...`);
        onReconnect?.();
        break;
      default:
        break;
    }
  });
}

/** 1. Same-origin browser WebSocket using the Better Auth session cookie. */
export function connectSameOriginCookie(wsUrl = "wss://auth.example/ws"): WebSocket {
  const ws = new WebSocket(wsUrl);
  attachCloseHandler(ws);
  return ws;
}

/** 2. Cross-origin browser WebSocket using a single-use One-Time Token (first-frame auth). */
export async function connectWithOneTimeToken(
  wsUrl = "wss://realtime.example/ws",
): Promise<WebSocket> {
  const { data, error } = await authClient.oneTimeToken.generate();
  if (error || !data?.token) {
    throw new Error(error?.message ?? "Failed to generate one-time token");
  }

  const ws = new WebSocket(wsUrl);
  ws.addEventListener("open", () => {
    ws.send(JSON.stringify({ type: "auth", method: "ott", token: data.token }));
  });
  attachCloseHandler(ws, () => {
    void connectWithOneTimeToken(wsUrl);
  });
  return ws;
}

/** 3. Cross-origin browser WebSocket using a short-lived Better Auth JWT (`jwtClient`). */
export async function connectWithJwt(
  wsUrl = "wss://realtime.example/ws",
): Promise<WebSocket> {
  const { data, error } = await authClient.token();
  if (error || !data?.token) {
    throw new Error(error?.message ?? "Failed to mint JWT");
  }

  // `bloody-auth.jwt.<token>` is stripped on the server and never echoed in 101;
  // `chat.v1` is negotiated normally.
  const ws = new WebSocket(wsUrl, [`bloody-auth.jwt.${data.token}`, "chat.v1"]);
  attachCloseHandler(ws, () => {
    void connectWithJwt(wsUrl);
  });
  return ws;
}

/** 4. Non-browser (Bun/Node/native) WebSocket using a Bearer session token via first frame. */
export function connectWithBearer(wsUrl = "wss://realtime.example/ws"): WebSocket {
  if (!bearerToken) {
    throw new Error("Sign in first so set-auth-token is captured.");
  }
  const token = bearerToken;
  const ws = new WebSocket(wsUrl);
  ws.addEventListener("open", () => {
    ws.send(JSON.stringify({ type: "auth", method: "bearer", token }));
  });
  attachCloseHandler(ws);
  return ws;
}

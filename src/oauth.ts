import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { z } from "zod";
import { httpsUrl } from "./protocol.ts";

const publicEndpoint = httpsUrl.refine(value => !URL.parse(value)?.hash);
const protectedMetadata = z.object({
  resource: publicEndpoint,
  authorization_servers: z.array(publicEndpoint).min(1),
  scopes_supported: z.array(z.string()).optional(),
});
const authMetadata = z.object({
  issuer: publicEndpoint.optional(),
  authorization_endpoint: publicEndpoint,
  registration_endpoint: publicEndpoint,
  token_endpoint: publicEndpoint,
  revocation_endpoint: publicEndpoint.optional(),
  code_challenge_methods_supported: z.array(z.string()).optional(),
  scopes_supported: z.array(z.string()).optional(),
});
const clientRegistration = z.object({
  client_id: z.string().min(1).max(1024),
  token_endpoint_auth_method: z.literal("none").optional(),
  redirect_uris: z.array(z.string()).optional(),
});
const tokens = z.object({
  access_token: z.string().min(1),
  refresh_token: z.string().min(1).optional(),
  token_type: z.string().regex(/^bearer$/i),
});
const connectionSchema = z.object({
  runnerUrl: publicEndpoint,
  name: z.string().min(1).max(256),
  clientId: z.string().min(1).max(1024),
  tokenEndpoint: publicEndpoint,
  revocationEndpoint: publicEndpoint.optional(),
  tokens,
});

export type Connection = z.infer<typeof connectionSchema>;
export type Authorization = Omit<Connection, "tokens"> & {
  authorizeUrl: string;
  state: string;
  verifier: string;
  redirectUri: string;
};
const browserAttemptSchema = z.object({
  auth: connectionSchema.omit({ tokens: true }).extend({
    authorizeUrl: z.url({ protocol: /^https$/ }),
    state: z.string().regex(/^[a-zA-Z0-9_-]{43}$/),
    verifier: z.string().regex(/^[a-zA-Z0-9_-]{43}$/),
    redirectUri: z.string().url(),
  }),
  expiresAt: z.number().int().positive(),
});

export function loadBrowserAttempt(value: string) {
  try {
    return browserAttemptSchema.safeParse(JSON.parse(value)).data;
  } catch {
    return undefined;
  }
}

export type Fetch = typeof fetch;
export class RunnerError extends Error {
  constructor(message: string, readonly definitive = false, readonly code?: string) {
    super(message);
  }
}

export function loadConnection(value: string | undefined): Connection | undefined {
  try {
    return connectionSchema.safeParse(JSON.parse(value ?? "null")).data;
  } catch {
    return undefined;
  }
}

export function request(fetcher: Fetch, url: string, init: RequestInit, signal: AbortSignal, timeout = 12_000): Promise<Response> {
  return fetcher(url, {
    ...init,
    redirect: "error",
    signal: AbortSignal.any([signal, AbortSignal.timeout(timeout)]),
  });
}

export function isTimeout(error: unknown): boolean {
  return error instanceof DOMException && error.name === "TimeoutError";
}

async function authorizationRequest(fetcher: Fetch, url: string, init: RequestInit, signal: AbortSignal) {
  try {
    return await request(fetcher, url, init, signal);
  } catch (error) {
    if (isTimeout(error)) throw new RunnerError("Context authorization timed out. Try connecting again.");
    throw error;
  }
}

async function jsonBody(response: Response) {
  try {
    return await response.json();
  } catch (error) {
    if (isTimeout(error)) throw new RunnerError("Context authorization timed out. Try connecting again.");
    return null;
  }
}

async function readJson<T>(response: Response, schema: z.ZodType<T>, error: string): Promise<T> {
  if (!response.ok) {
    await response.body?.cancel();
    throw new RunnerError(error);
  }
  // Decode without exposing response bodies or parser diagnostics in logs.
  const parsed = schema.safeParse(await jsonBody(response));
  if (!parsed.success) throw new RunnerError(error);
  return parsed.data;
}

export function runnerEndpoint(raw: string): string {
  const checked = publicEndpoint.safeParse(raw);
  if (!checked.success) throw new RunnerError("Runner URL must use HTTPS and end in /mcp/runner.");
  const url = new URL(checked.data);
  if (url.pathname !== "/mcp/runner" || url.search) {
    throw new RunnerError("Runner URL must use HTTPS and end in /mcp/runner.");
  }
  return url.href;
}

export async function beginAuthorization(
  fetcher: Fetch, runnerUrl: string, name: string, redirectUri: string, signal: AbortSignal,
): Promise<Authorization> {
  const resourceUrl = new URL("/.well-known/oauth-protected-resource/mcp/runner", runnerUrl);
  const resource = await readJson(
    await authorizationRequest(fetcher, resourceUrl.href, {}, signal), protectedMetadata, "Context runner discovery failed.",
  );
  if (resource.resource !== runnerUrl) throw new RunnerError("OAuth discovery returned a different runner resource.");

  const issuer = new URL(resource.authorization_servers[0]);
  const metadataUrl = new URL("/.well-known/oauth-authorization-server" + issuer.pathname.replace(/\/$/, ""), issuer);
  const metadata = await readJson(
    await authorizationRequest(fetcher, metadataUrl.href, {}, signal), authMetadata, "Context OAuth metadata is unavailable.",
  );
  const endpoints = [metadata.authorization_endpoint, metadata.registration_endpoint, metadata.token_endpoint,
    metadata.revocation_endpoint].filter((url): url is string => Boolean(url));
  if ((metadata.issuer && new URL(metadata.issuer).href !== issuer.href) ||
      endpoints.some(endpoint => new URL(endpoint).origin !== issuer.origin) ||
      (metadata.code_challenge_methods_supported && !metadata.code_challenge_methods_supported.includes("S256"))) {
    throw new RunnerError("Context OAuth metadata does not match the discovered authorization server or PKCE S256.");
  }

  const scope = (resource.scopes_supported ?? metadata.scopes_supported ?? ["offline_access"]).join(" ");
  const client = await readJson(await authorizationRequest(fetcher, metadata.registration_endpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_name: "BB",
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    }),
  }, signal), clientRegistration, "Context declined BB OAuth client registration.");
  if (client.redirect_uris && !client.redirect_uris.includes(redirectUri)) {
    throw new RunnerError("Context registered a different OAuth redirect.");
  }

  const verifier = randomBytes(32).toString("base64url");
  const state = randomBytes(32).toString("base64url");
  const authorizeUrl = new URL(metadata.authorization_endpoint);
  for (const [key, value] of Object.entries({
    response_type: "code", client_id: client.client_id, redirect_uri: redirectUri, state, scope,
    resource: runnerUrl, code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  })) authorizeUrl.searchParams.set(key, value);

  return {
    runnerUrl, name, clientId: client.client_id, tokenEndpoint: metadata.token_endpoint,
    revocationEndpoint: metadata.revocation_endpoint, authorizeUrl: authorizeUrl.href, state, verifier, redirectUri,
  };
}

function authorizationCode(auth: Authorization, input: string, allowRawCode: boolean): string {
  if (allowRawCode && /^[a-zA-Z0-9._~-]{1,4096}$/.test(input)) return input;
  const url = URL.parse(input);
  const redirect = new URL(auth.redirectUri);
  if (!url || url.origin !== redirect.origin || url.pathname !== redirect.pathname || url.username || url.password ||
      url.hash || url.searchParams.get("state") !== auth.state) {
    throw new RunnerError("OAuth callback does not match this BB connection attempt.");
  }
  const code = url.searchParams.get("code");
  if (!code || url.searchParams.has("error")) throw new RunnerError("Context did not grant authorization.");
  return code;
}

export function matchesBrowserState(auth: Authorization, query: URLSearchParams): boolean {
  const states = query.getAll("state");
  return states.length === 1 && states[0] === auth.state;
}

function browserAuthorizationCode(auth: Authorization, query: URLSearchParams): string {
  if (!matchesBrowserState(auth, query)) {
    throw new RunnerError("OAuth callback does not match this BB connection attempt.");
  }
  const codes = query.getAll("code");
  if (codes.length !== 1 || !codes[0] || codes[0].length > 4096 || query.has("error")) {
    throw new RunnerError("Context did not return a valid authorization code.");
  }
  return codes[0];
}

async function grantTokens(response: Response, requestType: "exchange" | "refresh") {
  if (response.status === 400 || response.status === 401) {
    const error = z.object({ error: z.string() }).safeParse(await jsonBody(response)).data?.error;
    if (error === "invalid_grant") {
      throw new RunnerError(requestType === "exchange"
        ? "The Context authorization expired or was declined. Run connect again."
        : "Context revoked or expired the grant. Disconnect and connect again.");
    }
    throw new RunnerError(`Context declined the OAuth ${requestType} (HTTP ${response.status}).`);
  }
  if (!response.ok) {
    await response.body?.cancel();
    throw new RunnerError(`Context OAuth ${requestType} failed (HTTP ${response.status}). Try again.`);
  }
  return readJson(response, tokens, "Context returned an invalid OAuth token response.");
}

export async function exchange(
  fetcher: Fetch, auth: Authorization, callback: string | URLSearchParams, allowRawCode: boolean, signal: AbortSignal,
): Promise<Connection> {
  const { runnerUrl, name, clientId, tokenEndpoint, revocationEndpoint, redirectUri, verifier } = auth;
  const code = typeof callback === "string"
    ? authorizationCode(auth, callback.trim(), allowRawCode)
    : browserAuthorizationCode(auth, callback);
  const result = await grantTokens(await authorizationRequest(fetcher, tokenEndpoint, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "authorization_code", client_id: clientId, code, redirect_uri: redirectUri,
      code_verifier: verifier, resource: runnerUrl,
    }),
  }, signal), "exchange");
  return { runnerUrl, name, clientId, tokenEndpoint, revocationEndpoint, tokens: result };
}

export async function refresh(fetcher: Fetch, connection: Connection, signal: AbortSignal): Promise<Connection> {
  const previous = connection.tokens.refresh_token;
  if (!previous) throw new RunnerError("Context authorization expired. Disconnect and connect again.");
  const response = await request(fetcher, connection.tokenEndpoint, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "refresh_token", client_id: connection.clientId, refresh_token: previous,
      resource: connection.runnerUrl,
    }),
  }, signal);
  const result = await grantTokens(response, "refresh");
  return { ...connection, tokens: { ...result, refresh_token: result.refresh_token ?? previous } };
}

export async function revoke(fetcher: Fetch, connection: Connection, signal: AbortSignal): Promise<boolean> {
  if (!connection.revocationEndpoint) return false;
  const token = connection.tokens.refresh_token ?? connection.tokens.access_token;
  const response = await request(fetcher, connection.revocationEndpoint, {
    method: "POST",
    body: new URLSearchParams({
      token, client_id: connection.clientId,
      token_type_hint: connection.tokens.refresh_token ? "refresh_token" : "access_token",
    }),
  }, signal);
  await response.body?.cancel();
  return response.ok;
}

export async function loopbackCallback(handle: (callback: string) => Promise<boolean>) {
  const server = createServer(async (req, res) => {
    const address = server.address();
    const authority = address && typeof address !== "string" ? `127.0.0.1:${address.port}` : "";
    const callback = URL.parse(req.url ?? "", `http://${authority}`);
    if (req.method !== "GET" || req.headers.host !== authority || callback?.pathname !== "/callback") {
      res.writeHead(404).end();
      return;
    }
    const accepted = await handle(callback.href).catch(() => false);
    res.writeHead(accepted ? 200 : 400, {
      "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer",
    }).end(accepted ? "BB is connected to Context. You can close this tab." : "Connection failed. Check bb context-runner status.");
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new RunnerError("Could not start the OAuth callback listener.");
  return {
    redirectUri: `http://127.0.0.1:${address.port}/callback`,
    close: () => server.close(),
  };
}

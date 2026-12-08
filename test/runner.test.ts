import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { chmod, lstat, mkdir, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { createFakePluginHost, experimental_scanPublicSdkOnly, makeMessageDispatchHookContext, makeQueueEntry, makeThreadResponse, makeTurnFailedEvent } from "@get-bb/plugin-sdk/testing";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { register } from "../server.ts";
import { Journal } from "../src/journal.ts";
import { fingerprint } from "../src/policy.ts";
import type { Fetch } from "../src/oauth.ts";
import { reportInput } from "../src/protocol.ts";
import type { RunnerStatus } from "../src/rpc.ts";
import { Secrets } from "../src/secrets.ts";

const fixture = JSON.parse(readFileSync(new URL("./wire-v1.json", import.meta.url), "utf8"));
const staging = "https://staging.context.build";
const runnerUrl = `${staging}/mcp/runner`;
const firstAccess = "mock-access-credential";
const refreshedAccess = "mock-refreshed-credential";
const refreshValue = "mock-refresh-credential";
const rotatedRefresh = "mock-rotated-refresh-credential";
const code = "mock-authorization-code";

async function contextMock(t: TestContext) {
  const observed = {
    commands: [] as object[],
    registrations: [] as Record<string, unknown>[],
    grants: [] as URLSearchParams[],
    revoked: [] as URLSearchParams[],
    syncs: [] as Record<string, unknown>[],
    policyChecks: [] as Record<string, unknown>[],
    reports: [] as Record<string, unknown>[],
    posts: [] as Record<string, unknown>[],
    mcpHeaders: [] as Record<string, string | undefined>[],
    attempts: [] as Record<string, unknown>[],
    acceptedAccess: firstAccess,
    rotatedRefresh: undefined as string | undefined,
    grantFailure: null as 400 | 503 | null,
    toolError: null as object | null,
    rpcError: false,
    inventorySyncError: false,
    disabledTargetIds: undefined as string[] | undefined,
    directoryRequest: undefined as object | undefined,
    reportHttpStatus: undefined as number | undefined,
    strictLegacy: false,
    supportsRunOptions: false,
    forbidsRunOptions: false,
    legacyRunOptions: false,
    referenceRunOptions: false,
    paginateTools: false,
    truncatedStream: false,
    loseReply: false,
    invalidReport: false,
    reportRefusal: null as object | null,
    sse: false,
    fallback: false,
    stall: false,
    advertiseRevoke: true,
    stalled: Promise.withResolvers<void>(),
    aborted: Promise.withResolvers<void>(),
    reported: Promise.withResolvers<void>(),
  };
  const seen = new Set<string>();
  const server = createServer(async (req, res) => {
    const path = req.url;
    const json = (value: unknown, status = 200) => {
      res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
    };
    switch (path) {
      case "/.well-known/oauth-protected-resource/mcp/runner":
        json({ resource: runnerUrl, authorization_servers: [staging], scopes_supported: ["offline_access"] });
        return;
      case "/.well-known/oauth-authorization-server":
        json({
          issuer: staging, authorization_endpoint: staging + "/mcp/authorize", token_endpoint: staging + "/mcp/token",
          registration_endpoint: staging + "/mcp/register", code_challenge_methods_supported: ["S256"],
          ...(observed.advertiseRevoke ? { revocation_endpoint: staging + "/mcp/revoke" } : {}),
        });
        return;
    }
    let body = "";
    for await (const part of req) body += part.toString();
    if (path === "/mcp/register") {
      const registration = JSON.parse(body);
      observed.registrations.push(registration);
      json({ client_id: "mock-bb-client", redirect_uris: registration.redirect_uris, token_endpoint_auth_method: "none" }, 201);
      return;
    }
    if (path === "/mcp/token") {
      const grant = new URLSearchParams(body);
      observed.grants.push(grant);
      if (observed.grantFailure) {
        json({ error: "invalid_grant", error_description: [grant.get("code"), grant.get("code_verifier"), firstAccess].join(" ") }, observed.grantFailure);
      } else if (grant.get("grant_type") === "refresh_token") {
        json({ access_token: observed.acceptedAccess, refresh_token: observed.rotatedRefresh, token_type: "Bearer" });
      } else {
        json({ access_token: firstAccess, refresh_token: refreshValue, token_type: "Bearer" });
      }
      return;
    }
    if (path === "/mcp/revoke") {
      observed.revoked.push(new URLSearchParams(body));
      res.writeHead(200).end();
      return;
    }
    const rpc = JSON.parse(body);
    if (path !== "/mcp/runner") {
      res.writeHead(404).end();
      return;
    }
    observed.mcpHeaders.push({
      accept: req.headers.accept, bearer: req.headers.authorization, version: String(req.headers["mcp-protocol-version"] ?? ""),
    });
    if (req.headers.authorization !== `Bearer ${observed.acceptedAccess}`) {
      json({ error: "invalid_token" }, 401);
      return;
    }
    const reply = (result: object) => {
      const payload = { jsonrpc: "2.0", id: rpc.id, result };
      if (observed.sse) {
        res.writeHead(200, { "content-type": "text/event-stream" }).end(`event: message\ndata: ${JSON.stringify(payload)}\n\n`);
      } else json(payload);
    };
    if (rpc.method === "initialize") {
      reply({ protocolVersion: "2025-11-25" });
    } else if (rpc.method === "notifications/initialized") {
      res.writeHead(202).end();
    } else if (rpc.method === "tools/list") {
      if (observed.paginateTools && !rpc.params.cursor) {
        reply({ tools: [], nextCursor: "runner-tools" });
        return;
      }
      const properties = {
        ...(observed.disabledTargetIds !== undefined ? { openThreads: { items: { properties: { targetId: { type: "string" } } } } } : {}),
        ...(observed.directoryRequest ? { threadDirectoryPage: { type: "object" } } : {}),
        ...(observed.supportsRunOptions ? { runOptions: { type: "object" } } : {}),
        ...(observed.forbidsRunOptions ? { runOptions: false } : {}),
        ...(observed.legacyRunOptions ? { runOptions: { type: "object", additionalProperties: false,
          properties: { supportsReasoningLevel: { type: "boolean" }, supportsBaseBranch: { type: "boolean" } },
        } } : {}),
      };
      if (observed.referenceRunOptions) {
        reply({ tools: [{ name: "coding_runner_sync", inputSchema: {
          properties: { ...properties, runOptions: { $ref: "#/$defs/options" } },
          $defs: { options: properties.runOptions },
        } }] });
      } else {
        reply({ tools: [{ name: "coding_runner_sync", inputSchema: { properties } }] });
      }
    } else if (rpc.method === "tools/call" && rpc.params.name === "coding_runner_sync") {
      const policyOnly = rpc.params.arguments.openThreads === undefined;
      (policyOnly ? observed.policyChecks : observed.syncs).push(rpc.params.arguments);
      if (observed.toolError) {
        reply(observed.toolError);
        return;
      }
      const claimLimit = rpc.params.arguments.claimLimit;
      if (observed.legacyRunOptions && (rpc.params.arguments.runOptions?.supportsModel !== undefined ||
          rpc.params.arguments.runOptions?.supportsProviderId !== undefined)) {
        reply(fixture.refusals.invalid);
        return;
      }
      if (observed.strictLegacy && (rpc.params.arguments.threadDirectoryPage || rpc.params.arguments.runOptions ||
          rpc.params.arguments.openThreads?.some((thread: { targetId?: string; status: string }) => thread.targetId || thread.status === "idle"))) {
        reply(fixture.refusals.invalid);
        return;
      }
      if (observed.rpcError || (!policyOnly && claimLimit === 0 && observed.inventorySyncError)) {
        json({ jsonrpc: "2.0", id: rpc.id, error: { code: -32603, message: firstAccess } });
        return;
      }
      if (observed.truncatedStream) {
        res.writeHead(200, { "content-type": "text/event-stream" }).end(": disconnected\n\n");
        return;
      }
      if (observed.stall) {
        res.once("close", () => observed.aborted.resolve());
        observed.stalled.resolve();
        return;
      }
      const payload = { ...fixture.commands, commands: observed.commands.slice(0, claimLimit),
        disabledTargetIds: observed.disabledTargetIds, threadDirectoryRequest: observed.directoryRequest };
      reply(observed.fallback ? { content: [{ type: "text", text: JSON.stringify(payload) }] } : { structuredContent: payload });
    } else if (rpc.method === "tools/call" && rpc.params.name === "coding_runner_report") {
      const input = rpc.params.arguments;
      observed.attempts.push(input);
      if (observed.reportHttpStatus) {
        json({ arbitrary: "private HTTP details" }, observed.reportHttpStatus);
        observed.reportHttpStatus = undefined;
        return;
      }
      if (observed.reportRefusal) {
        reply(observed.reportRefusal);
        observed.reportRefusal = null;
        return;
      }
      if (!reportInput.safeParse(input).success) {
        reply(fixture.refusals.invalid);
        return;
      }
      if (observed.invalidReport) {
        reply({ structuredContent: { contractVersion: 1, taskId: "unrelated-task" } });
        return;
      }
      if (!seen.has(JSON.stringify(input))) {
        seen.add(JSON.stringify(input));
        observed.reports.push(input);
        observed.reported.resolve();
        if (input.summary || input.question || input.prUrl) observed.posts.push(input);
      }
      if (observed.loseReply) {
        observed.loseReply = false;
        req.socket.destroy();
        return;
      }
      reply({ structuredContent: { contractVersion: 1, taskId: input.taskId } });
    } else json({ error: "unexpected test request" }, 500);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => { server.close(); server.closeAllConnections(); });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const fetcher: Fetch = (input, init) => {
    const url = new URL(String(input));
    assert.equal(url.origin, staging);
    return fetch(`http://127.0.0.1:${address.port}${url.pathname}${url.search}`, init);
  };
  return { observed, fetcher };
}

type Sdk = BbPluginApi["sdk"];
type EventRow = Awaited<ReturnType<Sdk["threads"]["events"]["list"]>>[number];
type RequestData = Extract<EventRow, { type: "client/turn/requested" }>["data"];
type SendInput = Parameters<Sdk["threads"]["send"]>[0]["input"];
const project = {
  id: "proj_test", name: "Example repo", createdAt: 0, updatedAt: 0, kind: "standard" as const,
  gitRemoteUrl: "https://github.com/example/test.git",
  sources: [{ id: "source", path: "/code/repo", hostId: "host_test", projectId: "proj_test", isDefault: true,
    createdAt: 0, updatedAt: 0, type: "local_path" as const }],
};
function fake(t: TestContext, fetcher: Fetch, options: {
  pluginId?: string; appUrl?: string | null; extraProjects?: typeof project[];
  hostRpc?: NonNullable<Parameters<typeof createFakePluginHost>[0]>["experimental_callHostRpc"];
} = {}) {
  const pluginId = options.pluginId ?? "bb-plugin-context-runner";
  const threads = new Map([["thr_existing", makeThreadResponse({
    id: "thr_existing", projectId: project.id, title: "Existing work", status: "active", updatedAt: 1796150000000,
  })]]);
  const texts = new Map<string, string>();
  const metadata = new Map<string, object>();
  const records: EventRow[] = [];
  const row = (threadId: string, turnId?: string) => ({
    threadId, id: `event-${records.length + 1}`, seq: records.length + 1, createdAt: 1,
    scope: turnId ? { kind: "turn" as const, turnId } : { kind: "thread" as const },
  });
  function requestTurn(threadId: string, input: SendInput, routing?: Partial<Pick<RequestData, "target" | "inputGroups" | "initiator" | "retryOfRequestId">>) {
    const requestId = `request-${records.length + 1}`;
    records.push({ ...row(threadId), type: "client/turn/requested", data: {
      input, requestId, initiator: "user", senderThreadId: null, source: "tell", target: { kind: "new-turn" },
      direction: "outbound", request: { method: "turn/start", params: {} },
      execution: { source: "client/turn/requested", model: "test", reasoningLevel: "", serviceTier: "", permissionMode: "full" },
      ...routing,
    } });
    return requestId;
  }
  function acceptTurn(threadId: string, requestId: string, turnId = requestId) {
    records.push({ ...row(threadId, turnId), type: "turn/input/accepted", data: {
      clientRequestId: requestId, providerThreadId: "provider-thread",
    } });
  }
  function finishTurn(threadId: string, turnId: string, ...texts: string[]) {
    for (const [index, text] of texts.entries()) {
      records.push({ ...row(threadId, turnId), type: "item/completed", data: {
        providerThreadId: "provider-thread", item: { type: "agentMessage", id: `answer-${turnId}-${index}`, text },
      } });
    }
    records.push({ ...row(threadId, turnId), type: "turn/completed", data: { providerThreadId: "provider-thread", status: "completed" } });
    const existing = threads.get(threadId);
    if (existing) threads.set(threadId, { ...existing, updatedAt: existing.updatedAt + 1 });
  }
  function rejectTurn(threadId: string, requestId: string, reason: string) {
    records.push({ ...row(threadId), type: "client/turn/rejected", data: { requestId, reason, message: "The provider refused the approved input." } });
  }
  function exitTurn(threadId: string, turnId: string) {
    records.push({ ...row(threadId, turnId), type: "system/error", data: {
      code: "provider_process_exited", message: "The provider stopped responding.",
    } });
  }
  function failTurn(threadId: string, turnId: string) {
    records.push({ ...row(threadId, turnId), type: "provider/error", data: {
      providerThreadId: "provider-thread", message: "The provider stopped responding.",
      errorInfo: { category: "rate-limit", httpStatusCode: null, providerCode: null },
    } });
    records.push({ ...row(threadId, turnId), type: "system/error", data: { code: "fallback", message: "Generic failure." } });
    records.push({ ...row(threadId, turnId), type: "turn/completed", data: { providerThreadId: "provider-thread", status: "failed" } });
  }
  const lastRequest = () => records.findLast(record => record.type === "client/turn/requested")!.data.requestId;
  const fixtureState = { spawnReplyLost: false, providerUnavailable: false, spawnCount: 0, unavailableProjects: false };
  const dataDir = mkdtempSync(join(tmpdir(), "context-runner-test-"));
  let { bb, harness } = createFakePluginHost({
    pluginId, appUrl: options.appUrl === undefined ? "https://example.getbb.app" : options.appUrl,
    loopbackBaseUrl: "http://127.0.0.1:38886",
    dataDir, experimental_callHostRpc: options.hostRpc,
    sdk: {
      projects: {
        list: async () => {
          if (fixtureState.unavailableProjects) throw new Error("Synthetic project inventory failure.");
          return [project, ...options.extraProjects ?? []];
        },
        branches: async () => ({ defaultWorktreeBaseBranch: "main" }),
      },
      threads: {
        list: async ({ threadIds, originPluginId, archived, limit, offset = 0 }: NonNullable<Parameters<Sdk["threads"]["list"]>[0]> = {}) =>
          [...threads.values()].filter(thread => (!threadIds || threadIds.includes(thread.id)) &&
            (!originPluginId || thread.originPluginId === originPluginId) &&
            (archived === undefined || archived === (thread.archivedAt !== null)))
            .slice(offset, limit === undefined ? undefined : offset + limit)
            .map(thread => ({
              ...thread,
              hasPendingInteraction: false,
              activity: {
                activeBackgroundAgentCount: thread.activeBackgroundAgentCount ?? 0,
                activeBackgroundCommandCount: 0,
                activeGoalCount: 0,
                activePlanModeCount: 0,
                activeWorkflowCount: 0,
              },
            })),
        get: async ({ threadId }: Parameters<Sdk["threads"]["get"]>[0]) => threads.get(threadId),
        events: { list: async ({ threadId, afterSeq, beforeSeq, types, limit, order }: Parameters<Sdk["threads"]["events"]["list"]>[0]) => {
          const matching = records.filter(record => record.threadId === threadId &&
            (afterSeq === undefined || record.seq > Number(afterSeq)) &&
            (beforeSeq === undefined || record.seq < Number(beforeSeq)) &&
            (!types || types.includes(record.type)));
          if (order === "desc") matching.reverse();
          return matching.slice(0, Number(limit ?? 100));
        } },
        queuedMessages: { list: async () => [] },
        output: async ({ threadId }: Parameters<Sdk["threads"]["output"]>[0]) => ({ output: texts.get(threadId) ?? null }),
        spawn: async (input: Parameters<Sdk["threads"]["spawn"]>[0]) => {
          fixtureState.spawnCount++;
          if (fixtureState.providerUnavailable) {
            throw Object.assign(new Error("private provider details"), { code: "provider_unavailable", status: 409 });
          }
          const thread = makeThreadResponse({ id: "thr_new", projectId: input.projectId, status: "active",
            originPluginId: pluginId });
          threads.set(thread.id, thread);
          metadata.set(thread.id, input.pluginMetadata ?? {});
          // The host v0.47.1 probe independently verified that SDK spawn
          // persists the pending row and metadata before forwarding submission
          // data into the start-turn hook. This harness exercises our response.
          const hook = harness.registrations.hooks["message.dispatch"];
          assert.ok(hook);
          const admission = await hook(makeMessageDispatchHookContext({ thread, experimental_submission: input.pluginSubmission }));
          assert.equal(admission.action, "proceed");
          if (fixtureState.spawnReplyLost) throw new Error("Synthetic interruption after spawn.");
          return thread;
        },
        send: async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
          acceptTurn(threadId, requestTurn(threadId, input));
          return { ok: true, delivery: "sent" };
        },
        stop: async () => ({ ok: true }),
        experimental_listPluginMetadata: async ({ threadIds }: Parameters<Sdk["threads"]["experimental_listPluginMetadata"]>[0]) =>
          ({ threads: threadIds.map(threadId => ({ threadId, metadata: metadata.get(threadId) ?? {} })) }),
      },
    },
  });
  register(bb, fetcher);
  t.after(async () => {
    await harness.lifecycle.dispose();
    await rm(dataDir, { recursive: true, force: true });
  });
  const run = (...args: string[]) => harness.behavior.runCli(args);
  const cli = async (...args: string[]) => {
    const result = await run(...args);
    assert.equal(result.exitCode, 0, result.stderr);
    return result.stdout ?? "";
  };
  const reload = async () => {
    ({ bb, harness } = await harness.lifecycle.reload(next => register(next, fetcher)));
    return harness;
  };
  const finish = (callback: string, origin = "https://example.getbb.app") => harness.behavior.fetchHttp("POST", "/oauth/finish", {
    headers: { origin, "content-type": "application/json" }, body: JSON.stringify({ callback }),
  });
  return { harness, reload, run, cli, finish, threads, texts, fixtureState, dataDir, storage: bb.storage, kv: bb.storage.kv, records,
    requestTurn, acceptTurn, finishTurn, rejectTurn, exitTurn, failTurn, lastRequest };
}

function authorization(output: string) {
  return new URL(output.match(/^https:\/\/\S+$/m)?.[0] ?? "");
}

async function connect(host: Pick<ReturnType<typeof fake>, "cli" | "finish">) {
  const instruction = await host.cli("connect", "--staging", "--headless", "--name", "Example BB");
  assert.match(instruction, /https:\/\/example.getbb.app\/api\/v1\/plugins\/bb-plugin-context-runner\/http\/oauth\/finish/);
  const auth = authorization(instruction);
  const callback = new URL(auth.searchParams.get("redirect_uri")!);
  callback.searchParams.set("state", auth.searchParams.get("state")!);
  callback.searchParams.set("code", code);
  const response = await host.finish(callback.href);
  assert.equal(response.status, 200, await response.text());
  return auth;
}

test("headless dynamically registers a public client, binds PKCE to the runner, refreshes and revokes", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness: initial, reload, cli, run, finish } = fake(t, fetcher);
  const auth = await connect({ cli, finish });
  const grant = observed.grants[0];
  assert.deepEqual(observed.registrations[0], {
    client_name: "BB", redirect_uris: ["http://127.0.0.1:49152/callback"], token_endpoint_auth_method: "none",
    grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
  });
  assert.equal(auth.origin, staging);
  assert.equal(auth.searchParams.get("resource"), runnerUrl);
  assert.equal(auth.searchParams.get("scope"), "offline_access");
  assert.equal(auth.searchParams.get("code_challenge_method"), "S256");
  assert.equal(auth.searchParams.get("code_challenge"), createHash("sha256").update(grant.get("code_verifier")!).digest("base64url"));
  assert.equal(auth.searchParams.get("redirect_uri"), grant.get("redirect_uri"));
  assert.equal(grant.get("code"), code);
  assert.equal(grant.get("resource"), runnerUrl);
  await cli("sync-now");
  assert.deepEqual(observed.syncs[0], fixture.sync);
  observed.acceptedAccess = refreshedAccess;
  observed.rotatedRefresh = rotatedRefresh;
  await cli("sync-now");
  assert.equal(observed.grants[1].get("refresh_token"), refreshValue);
  assert.equal(observed.grants[1].get("grant_type"), "refresh_token");
  assert.equal(observed.mcpHeaders.at(-1)?.bearer, `Bearer ${refreshedAccess}`);
  assert.equal(observed.mcpHeaders.at(-1)?.version, "2025-11-25");
  const firstLogs = JSON.stringify(initial.logEntries);
  const harness = await reload();
  observed.acceptedAccess = "mock-next-access-credential";
  observed.rotatedRefresh = undefined;
  await cli("sync-now");
  assert.equal(observed.grants[2].get("refresh_token"), rotatedRefresh);
  assert.equal(observed.mcpHeaders.at(-1)?.bearer, `Bearer ${observed.acceptedAccess}`);
  const status = await cli("status");
  assert.equal(JSON.parse(status).runnerUrl, runnerUrl);
  assert.equal(JSON.parse(status).advertisedTargets, 1);
  const logs = firstLogs + JSON.stringify(harness.logEntries);
  for (const secret of [firstAccess, refreshValue, refreshedAccess, rotatedRefresh, observed.acceptedAccess, code, grant.get("code_verifier")!]) {
    assert.ok(!status.includes(secret) && !logs.includes(secret) && !auth.href.includes(secret));
  }
  assert.match(await cli("disconnect"), /revoked the OAuth grant/);
  assert.equal(observed.revoked[0].get("token"), rotatedRefresh);
  assert.equal(JSON.parse(await cli("status")).runnerUrl, null);
  assert.notEqual((await run("sync-now")).exitCode, 0);
});

test("loopback accepts the registered path and state, and headless errors redact the exchange", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, run, finish } = fake(t, fetcher);
  const auth = authorization(await cli("connect", "--staging"));
  const callback = new URL(auth.searchParams.get("redirect_uri")!);
  assert.equal(callback.hostname, "127.0.0.1");
  callback.searchParams.set("code", code);
  callback.searchParams.set("state", "different");
  assert.equal((await fetch(callback)).status, 400);
  assert.equal(observed.grants.length, 0);
  callback.searchParams.set("state", auth.searchParams.get("state")!);
  observed.grantFailure = 400;
  assert.equal((await fetch(callback)).status, 400);
  assert.match(JSON.parse(await cli("status")).lastError, /expired or was declined/);
  observed.grantFailure = null;
  const reply = await fetch(callback);
  assert.equal(reply.status, 200);
  assert.match(await reply.text(), /connected to Context/);
  observed.advertiseRevoke = false;
  await cli("disconnect");
  await cli("connect", "--staging", "--headless");
  observed.grantFailure = 400;
  const page = await harness.behavior.fetchHttp("GET", "/oauth/finish");
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);
  const foreign = await finish(code, "https://unexpected.example");
  assert.equal(foreign.status, 403);
  assert.equal((await run("connect-finish", "--callback", "mock-value")).exitCode, 1);
  const denied = await finish(code);
  assert.equal(denied.status, 400);
  const message = await denied.text();
  assert.match(message, /expired or was declined/);
  observed.grantFailure = 503;
  const unavailable = await finish(code);
  assert.match(await unavailable.text(), /HTTP 503/);
  for (const secret of [code, firstAccess, observed.grants.at(-1)!.get("code_verifier")!]) {
    assert.ok(!message.includes(secret));
  }
});

const callbackRoute = "/oauth/callback";
const callbackApiPath = "/api/v1/plugins/context-runner/http" + callbackRoute;
const pluginPage = "/settings/plugins/context-runner";
const browserInput = { runnerUrl };
const browserOptions = { pluginId: "context-runner" };
const authorizeResult = (result: unknown) => new URL((result as { authorizeUrl: string }).authorizeUrl);
const callbackState = (auth: URL) => auth.searchParams.get("state")!;
const browserCallback = (query: Record<string, string>) => callbackRoute + "?" + new URLSearchParams(query);

test("browser RPC accepts only this BB's exact configured origins and validates the runner and input", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli } = fake(t, fetcher, browserOptions);
  const rpc = harness.behavior.callRpc;
  const configured = "https://configured.getbb.app";
  const app = "https://example.getbb.app";
  const loopback = "http://127.0.0.1:38886";
  assert.equal((await rpc("status", {}) as { defaultOrigin: string }).defaultOrigin, app);
  await cli("config", "--base-url", configured + "/app");
  assert.equal((await rpc("status", {}) as { defaultOrigin: string }).defaultOrigin, configured);
  for (const callbackOrigin of [app + "/", app + ".other.test", app + ":444", "https://name@example.getbb.app",
    app + "/path", app + "?foo=1", "http://example.getbb.app", "https://untrusted.example"]) {
    await assert.rejects(rpc("startConnect", { ...browserInput, callbackOrigin }), {
      code: "forbidden", message: /from this BB server/,
    });
  }
  for (const badRunnerUrl of ["http://example.com/mcp/runner", staging + "/mcp", runnerUrl + "?extra=1"]) {
    await assert.rejects(rpc("startConnect", { runnerUrl: badRunnerUrl }), /must use HTTPS/);
  }
  await assert.rejects(rpc("startConnect", { ...browserInput, extra: true }));
  await assert.rejects(rpc("status", { extra: true }));
  assert.equal(observed.registrations.length, 0);
  for (const [callbackOrigin, expected] of [[undefined, configured], [configured, configured], [app, app], [loopback, loopback]]) {
    const auth = authorizeResult(await rpc("startConnect", { ...browserInput, ...(callbackOrigin ? { callbackOrigin } : {}) }));
    assert.equal(auth.searchParams.get("redirect_uri"), expected + callbackApiPath);
    assert.deepEqual(observed.registrations.at(-1)?.redirect_uris, [expected + callbackApiPath]);
  }
  const local = fake(t, fetcher, { ...browserOptions, appUrl: null }).harness.behavior.callRpc;
  assert.equal((await local("status", {}) as { defaultOrigin: string }).defaultOrigin, loopback);
  const auth = authorizeResult(await local("startConnect", browserInput));
  assert.equal(auth.searchParams.get("redirect_uri"), loopback + callbackApiPath);
});

test("browser callback binds its code to state and PKCE and syncs All without claiming commands", async t => {
  const { observed, fetcher } = await contextMock(t);
  const all = { ...project, id: "proj_all", name: "All", gitRemoteUrl: "https://github.com/contextdotbuild/backoffice",
    sources: [{ ...project.sources[0], path: "/home/bo/Code" }] };
  const { harness, finish, threads } = fake(t, fetcher, { ...browserOptions, extraProjects: [all] });
  const { callRpc: rpc, fetchHttp: http } = harness.behavior;
  observed.commands = [fixture.commands.commands[0]];
  const auth = authorizeResult(await rpc("startConnect", { ...browserInput, runnerName: "  Example BB  " }));
  assert.deepEqual(await rpc("status", {}), {
    connected: false, runnerUrl: null, runnerName: null, authorizationPending: true,
    lastSync: null, lastError: null, defaultOrigin: "https://example.getbb.app",
    advertisedTargets: [], trackedThreads: [],
  });
  assert.equal((await finish(code)).status, 400); // The CLI paste endpoint cannot consume a browser attempt.
  const input = browserCallback({ code, state: callbackState(auth) });
  const replies = await Promise.all([http("GET", input), http("GET", input)]);
  for (const reply of replies) {
    assert.equal(reply.status, 302);
    assert.equal(reply.headers.get("cache-control"), "no-store");
    assert.equal(reply.headers.get("referrer-policy"), "no-referrer");
  }
  const locations = replies.map(reply => reply.headers.get("location")!);
  assert.ok(locations.includes(pluginPage + "?connected=1"));
  assert.ok(locations.some(location => location.startsWith(pluginPage + "?connectError=")));
  assert.equal(observed.grants.length, 1);
  const grant = observed.grants[0];
  assert.equal(grant.get("code"), code);
  assert.equal(grant.get("redirect_uri"), auth.searchParams.get("redirect_uri"));
  assert.equal(auth.searchParams.get("code_challenge"),
    createHash("sha256").update(grant.get("code_verifier")!).digest("base64url"));
  assert.equal(observed.syncs.length, 1);
  assert.equal(observed.syncs[0].runnerName, "Example BB");
  assert.equal(observed.syncs[0].claimLimit, 0);
  assert.deepEqual(observed.syncs[0].openThreads, fixture.sync.openThreads);
  assert.equal(threads.has("thr_new"), false);
  assert.deepEqual(observed.reports, []);
  const workspaces = [{ id: project.id, name: project.name }, { id: all.id, name: all.name }];
  assert.deepEqual(observed.syncs[0].workspaces, workspaces);

  await rpc("syncNow", {});
  assert.equal(observed.syncs[1].claimLimit, 10);
  const thread = threads.get("thr_new")!;
  threads.set(thread.id, { ...thread, title: "Started " + firstAccess });
  const status = await rpc("status", {}) as RunnerStatus;
  assert.equal(status.connected, true);
  assert.equal(status.runnerUrl, runnerUrl);
  assert.equal(status.runnerName, fixture.commands.runnerName);
  assert.equal(status.authorizationPending, false);
  assert.ok(status.lastSync);
  assert.equal(status.lastError, null);
  assert.deepEqual(status.advertisedTargets, workspaces);
  assert.deepEqual(status.trackedThreads, [{
    taskId: fixture.commands.commands[0].taskId, externalThreadId: "thr_new", title: "Started [redacted]",
    status: "running", url: "https://example.getbb.app/?thread=thr_new",
  }]);
  for (const secret of [code, firstAccess, refreshValue, grant.get("code_verifier")!, callbackState(auth)]) {
    assert.ok(!JSON.stringify({ locations, status }).includes(secret));
  }
  observed.commands = [];
  assert.deepEqual((await rpc("syncNow", {}) as typeof status).trackedThreads, status.trackedThreads);
  assert.equal(observed.syncs.length, 3);
  assert.deepEqual(await rpc("disconnect", {}), {
    connected: false, runnerUrl: null, runnerName: null, authorizationPending: false,
    lastSync: null, lastError: null, defaultOrigin: "https://example.getbb.app",
    advertisedTargets: [], trackedThreads: [],
  });
  assert.equal(observed.revoked[0].get("token"), refreshValue);
  assert.deepEqual(harness.inspection.experimental_rpcInvalidations, [null, null, null, null, null, null]);
});

for (const firstSyncFails of [false, true]) {
  test(`the browser callback wakes the waiting service after the initial sync ${firstSyncFails ? "fails" : "succeeds"}`,
    { timeout: 3_000 }, async t => {
      const { observed, fetcher } = await contextMock(t);
      const { harness } = fake(t, fetcher, browserOptions);
      const { callRpc: rpc, fetchHttp: http, runService } = harness.behavior;
      const auth = authorizeResult(await rpc("startConnect", browserInput));
      const service = runService("sync");
      try {
        // Queue a read behind the disconnected service pass before the callback.
        await rpc("status", {});
        observed.inventorySyncError = firstSyncFails;
        observed.commands = [fixture.commands.commands[0]];
        const response = await http("GET", browserCallback({ code, state: callbackState(auth) }));
        assert.equal(response.headers.get("location"), pluginPage + "?connected=1");
        await observed.reported.promise;
        assert.deepEqual(observed.syncs.map(sync => sync.claimLimit), [0, 10]);
        assert.equal(observed.reports[0].externalThreadId, "thr_new");
      } finally {
        service.controller.abort();
        await service.done;
      }
    });
}

test("a caller timing out during the checkout check does not abandon a leased start", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  await connect(host);
  const caller = new AbortController();
  host.harness.sdk.stub("projects.branches", async ({ signal }: Parameters<Sdk["projects"]["branches"]>[0]) => {
    caller.abort(new DOMException("Caller timed out", "TimeoutError"));
    signal?.throwIfAborted();
    return { defaultWorktreeBaseBranch: "main" };
  });
  observed.commands = [fixture.commands.commands[0]];
  const result = await host.harness.behavior.runCli(["sync-now"], { signal: caller.signal });
  assert.equal(result.exitCode, 0, result.stderr);
  assert.equal(host.fixtureState.spawnCount, 1);
  assert.deepEqual(observed.reports, [fixture.report]);
});

test("browser authorization survives a plugin reload and can only finish once", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher, browserOptions);
  const secrets = join(host.dataDir, "plugins", "context-runner", "secrets");
  assert.deepEqual(host.harness.registrations.settingsDescriptors, {});
  const auth = authorizeResult(await host.harness.behavior.callRpc("startConnect", browserInput));
  assert.equal((await lstat(secrets)).mode & 0o777, 0o700);
  assert.deepEqual(await readdir(secrets), ["pendingBrowser"]);
  assert.equal((await lstat(join(secrets, "pendingBrowser"))).mode & 0o777, 0o600);
  const { behavior } = await host.reload();
  assert.equal((await behavior.callRpc("status", {}) as RunnerStatus).authorizationPending, true);
  const callback = browserCallback({ code, state: callbackState(auth) });
  const first = await behavior.fetchHttp("GET", callback);
  assert.equal(first.headers.get("location"), pluginPage + "?connected=1");
  assert.deepEqual(await readdir(secrets), ["credentials"]);
  assert.equal((await lstat(join(secrets, "credentials"))).mode & 0o777, 0o600);
  const replay = await behavior.fetchHttp("GET", callback);
  assert.match(replay.headers.get("location")!, /connectError=/);
  assert.equal(observed.grants.length, 1);
  await behavior.callRpc("disconnect", {});
  assert.deepEqual(await readdir(secrets), []);
});

test("secret storage refuses a symlinked plugin directory", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher, browserOptions);
  const plugins = join(host.dataDir, "plugins");
  const outside = join(host.dataDir, "unrelated");
  await mkdir(plugins, { mode: 0o700 });
  await mkdir(outside);
  await symlink(outside, join(plugins, "context-runner"));
  await assert.rejects(host.harness.behavior.callRpc("startConnect", browserInput), /unsafe path/);
  assert.deepEqual(await readdir(outside), []);
  assert.equal(observed.registrations.length, 0);
});

async function secretPaths(t: TestContext) {
  const scratch = mkdtempSync(join(tmpdir(), "context-runner-permissions-"));
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const dataDir = join(scratch, "bb");
  const plugins = join(dataDir, "plugins");
  const plugin = join(plugins, "context-runner");
  const secrets = join(plugin, "secrets");
  await mkdir(secrets, { recursive: true, mode: 0o700 });
  return { dataDir, plugins, plugin, secrets };
}

const privateAccounts = {
  "/etc/passwd": `# Local users\nnobody:*:-2:-2::/var/empty:/usr/bin/false\nrunner:x:${process.getuid?.()}:${process.getgid?.()}::/home/runner:/bin/sh\n`,
  "/etc/group": `# Local groups\nnobody:*:-2:\nrunner:x:${process.getgid?.()}:\n`,
};

test("secret storage accepts 0775 ancestors with a user-private group and tightens secrets", async t => {
  const { dataDir, plugins, plugin, secrets } = await secretPaths(t);
  for (const path of [dataDir, plugins, plugin, secrets]) await chmod(path, 0o775);
  // Use local account-file fixtures so this also exercises the parser on Macs with a shared staff group.
  const storage = new Secrets(dataDir, "context-runner", async path => privateAccounts[path]);
  assert.equal(await storage.read("credentials"), undefined);
  assert.equal((await lstat(secrets)).mode & 0o777, 0o700);
  for (const name of ["credentials", "pendingBrowser"] as const) {
    await storage.write(name, "fixture");
    assert.equal(await storage.read(name), "fixture");
    assert.equal((await lstat(join(secrets, name))).mode & 0o777, 0o600);
  }
});

test("secret storage rejects 0775 ancestors unless account files prove group privacy", async t => {
  const cases = {
    "supplementary member": { ...privateAccounts, "/etc/group": `runner:x:${process.getgid?.()}:other\n` },
    "another primary user": {
      ...privateAccounts,
      "/etc/passwd": privateAccounts["/etc/passwd"] + `other:x:999:${process.getgid?.()}::/home/other:/bin/sh\n`,
    },
    "missing group record": { ...privateAccounts, "/etc/group": "" },
    "malformed user record": { ...privateAccounts, "/etc/passwd": privateAccounts["/etc/passwd"] + "broken\n" },
    "unavailable account file": undefined,
  };
  for (const [name, records] of Object.entries(cases)) {
    await t.test(name, async t => {
      const { dataDir, plugins, plugin } = await secretPaths(t);
      const storage = new Secrets(dataDir, "context-runner", async path => {
        if (!records) throw new Error("account file unavailable");
        return records[path];
      });
      const error = records ? /unsafe path/ : /unsafe path.*Could not read the local account files/;
      for (const path of [dataDir, plugins, plugin]) {
        await chmod(path, 0o775);
        await assert.rejects(storage.read("credentials"), error);
        await assert.rejects(storage.write("credentials", "fixture"), error);
        await chmod(path, 0o700);
      }
    });
  }
});

test("secret storage rejects ACL grants on group-writable directories", async t => {
  const { dataDir } = await secretPaths(t);
  await chmod(dataDir, 0o775);
  if (process.platform === "darwin") {
    execFileSync("/bin/chmod", ["+a", "everyone allow search,add_file", dataDir]);
  } else {
    try {
      execFileSync("setfacl", ["-m", "u:1:rwx", "--", dataDir]);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        t.skip("setfacl is unavailable");
        return;
      }
      throw error;
    }
  }
  assert.equal((await lstat(dataDir)).mode & 0o777, 0o775);
  const storage = new Secrets(dataDir, "context-runner", async path => privateAccounts[path]);
  await assert.rejects(storage.read("credentials"), /unsafe path/);
});

test("secret storage fails to clear when the BB data directory is missing", async t => {
  const { dataDir } = await secretPaths(t);
  await rm(dataDir, { recursive: true });
  await assert.rejects(new Secrets(dataDir, "context-runner").clear("credentials"), { code: "ENOENT" });
});

test("secret storage only tightens shared-group secrets behind a private ancestor", async t => {
  const { dataDir, plugins, plugin, secrets } = await secretPaths(t);
  const storage = new Secrets(dataDir, "context-runner", async path =>
    path === "/etc/group" ? `runner:x:${process.getgid?.()}:other\n` : privateAccounts[path]);
  for (const path of [dataDir, plugins, plugin]) await chmod(path, 0o755);
  await chmod(secrets, 0o775);
  await assert.rejects(storage.read("credentials"), /unsafe path/);
  assert.equal((await lstat(secrets)).mode & 0o777, 0o775);
  await chmod(plugin, 0o700);
  assert.equal(await storage.read("credentials"), undefined);
  assert.equal((await lstat(secrets)).mode & 0o777, 0o700);
});

test("secret storage rejects world-writable directories, including below a private parent", async t => {
  const paths = await secretPaths(t);
  const storage = new Secrets(paths.dataDir, "context-runner", async path => privateAccounts[path]);
  for (const path of Object.values(paths)) {
    for (const mode of [0o777, 0o757]) {
      await chmod(path, mode);
      await assert.rejects(storage.read("credentials"), /unsafe path/);
      await assert.rejects(storage.write("credentials", "fixture"), /unsafe path/);
    }
    await chmod(path, 0o700);
  }
});

test("secret storage rejects symlinks at every storage directory", async t => {
  for (const part of ["dataDir", "plugins", "plugin", "secrets"] as const) {
    await t.test(part, async t => {
      const paths = await secretPaths(t);
      const path = paths[part];
      await rm(path, { recursive: true });
      await symlink(join(paths.dataDir, ".."), path);
      const storage = new Secrets(paths.dataDir, "context-runner");
      await assert.rejects(storage.read("credentials"), /unsafe path/);
      await assert.rejects(storage.write("credentials", "fixture"), /unsafe path/);
    });
  }
});

test("CLI config keeps its JSON shape, persists overrides across reload, and rejects HTTP", async t => {
  const { fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  assert.deepEqual(JSON.parse(await host.cli("config")), {
    provider: "", model: "", reasoningLevel: "", baseUrl: "", allowedRepos: "",
  });
  await host.cli("config", "--base-url", "https://runner.getbb.app", "--allowed-repos", project.id);
  await host.cli("config", "--provider", "codex", "--model", "test-model", "--reasoning-level", "high");
  assert.notEqual((await host.run("config", "--base-url", "http://runner.getbb.app")).exitCode, 0);
  await host.reload();
  assert.deepEqual(JSON.parse(await host.cli("config")), {
    provider: "codex", model: "test-model", reasoningLevel: "high",
    baseUrl: "https://runner.getbb.app", allowedRepos: project.id,
  });
});

test("a legacy connection waits for restored overrides before advertising workspaces", async t => {
  const { fetcher, observed } = await contextMock(t);
  const host = fake(t, fetcher);
  await connect(host);
  await host.kv.delete("config");
  await host.reload();
  assert.equal(JSON.parse(await host.cli("status")).runnerUrl, runnerUrl);
  assert.notEqual((await host.run("sync-now")).exitCode, 0);
  assert.equal(observed.syncs.length, 0);
  assert.notEqual((await host.run("config", "--base-url", "https://runner.getbb.app")).exitCode, 0);
  await host.cli("config", "--allowed-repos", "proj_excluded");
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs[0].workspaces, []);
  assert.deepEqual(observed.syncs[0].openThreads, []);
});

test("browser callback handles missing, wrong and cancelled attempts without reflecting provider input", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness } = fake(t, fetcher, browserOptions);
  const { callRpc: rpc, fetchHttp: http } = harness.behavior;
  const get = async (query: Record<string, string>) => {
    const reply = await http("GET", browserCallback(query));
    assert.equal(reply.status, 302);
    const location = reply.headers.get("location")!;
    assert.ok(location.startsWith(pluginPage + "?connectError="));
    for (const secret of [code, firstAccess, refreshValue, staging]) assert.ok(!decodeURIComponent(location).includes(secret));
    return new URL(location, "https://example.getbb.app").searchParams.get("connectError");
  };
  assert.match((await get({ code, state: "none" }))!, /Start a Context connection/);
  const auth = authorizeResult(await rpc("startConnect", browserInput));
  const state = callbackState(auth);
  assert.match((await get({ code, state: "wrong" }))!, /does not match/);
  assert.match((await get({ code }))!, /does not match/);
  assert.match((await get({ error: "access_denied", state: "wrong" }))!, /does not match/);
  assert.match((await get({ error: "access_denied" }))!, /does not match/);
  const cancel = { error: "access_denied", state, error_description: [code, firstAccess, staging].join(" ") };
  assert.equal(await get(cancel), "Connection cancelled in Context.");
  assert.deepEqual(await rpc("status", {}), {
    connected: false, runnerUrl: null, runnerName: null, authorizationPending: false,
    lastSync: null, lastError: "Connection cancelled in Context.", defaultOrigin: "https://example.getbb.app",
    advertisedTargets: [], trackedThreads: [],
  });
  assert.match((await get({ code, state }))!, /Start a Context connection/);
  assert.equal(observed.grants.length, 0);

  const failed = authorizeResult(await rpc("startConnect", browserInput));
  observed.grantFailure = 400;
  const failedQuery = { code, state: callbackState(failed) };
  assert.match((await get(failedQuery))!, /expired or was declined/);
  assert.match((await get(failedQuery))!, /Start a Context connection/);
  assert.equal(observed.grants.length, 1);
});

test("browser callback returns connected when the first sync fails and syncNow can recover", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness } = fake(t, fetcher, browserOptions);
  const { callRpc: rpc, fetchHttp: http } = harness.behavior;
  const auth = authorizeResult(await rpc("startConnect", browserInput));
  observed.rpcError = true;
  const reply = await http("GET", browserCallback({ code, state: callbackState(auth) }));
  assert.equal(reply.headers.get("location"), pluginPage + "?connected=1");
  const status = await rpc("status", {}) as RunnerStatus;
  assert.equal(status.connected, true);
  assert.match(status.lastError!, /Context/);
  assert.ok(!status.lastError!.includes(firstAccess));
  assert.ok((await rpc("syncNow", {}) as typeof status).lastError);
  observed.rpcError = false;
  assert.equal((await rpc("syncNow", {}) as typeof status).lastError, null);
});

test("browser RPC reports a local-only disconnect and an attempted sync without a connection", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.advertiseRevoke = false;
  const { harness } = fake(t, fetcher, browserOptions);
  const { callRpc: rpc, fetchHttp: http } = harness.behavior;
  assert.match((await rpc("syncNow", {}) as RunnerStatus).lastError!, /Connect BB to Context first/);
  const auth = authorizeResult(await rpc("startConnect", browserInput));
  await http("GET", browserCallback({ code, state: callbackState(auth) }));
  const status = await rpc("disconnect", {}) as RunnerStatus;
  assert.equal(status.connected, false);
  assert.match(status.lastError!, /disconnect BB in Context Integrations/);
  assert.deepEqual(await rpc("status", {}), status);
});

test("a Git remote allowlist does not authorize an aggregate workspace without a Git checkout", async t => {
  const { observed, fetcher } = await contextMock(t);
  const all = { ...project, id: "proj_all", name: "All",
    sources: [{ ...project.sources[0], path: "/home/bo/Code" }] };
  const mixed = { ...all, id: "proj_mixed", sources: [...project.sources, { ...all.sources[0], hostId: "host_other" }] };
  const offline = { ...project, id: "proj_offline", name: "Offline" };
  const timedOut = { ...project, id: "proj_timed_out", name: "Timed out" };
  const { harness, cli, finish } = fake(t, fetcher, { extraProjects: [all, mixed, offline, timedOut] });
  harness.sdk.stub("projects.branches", ({ projectId, hostId }: { projectId: string; hostId: string }) => {
    if (projectId === offline.id || projectId === timedOut.id) {
      throw Object.assign(new Error("Private host details"), {
        code: projectId === offline.id ? "host_unavailable" : "command_timeout",
      });
    }
    return { defaultWorktreeBaseBranch: projectId === all.id || hostId === "host_other" ? null : "main" };
  });
  await connect({ cli, finish });
  await cli("config", "--allowed-repos", project.gitRemoteUrl);
  await cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, [{ id: project.id, name: project.name }]);
  await cli("config", "--allowed-repos", all.id);
  await cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, [{ id: all.id, name: all.name }]);
});

test("All without a Git checkout uses its BB project default for a new thread", async t => {
  const { observed, fetcher } = await contextMock(t);
  const all = { ...project, id: "proj_all", name: "All",
    sources: [{ ...project.sources[0], path: "/home/bo/Code" }] };
  const { harness, cli, finish } = fake(t, fetcher, { extraProjects: [all] });
  harness.sdk.stub("projects.branches", () => ({ defaultWorktreeBaseBranch: null }));
  await connect({ cli, finish });
  observed.commands = [{ ...fixture.commands.commands[0], targetId: all.id, targetName: all.name }];
  await cli("sync-now");
  const spawn = harness.inspection.sdk.callsTo("threads.spawn")[0][0] as Parameters<Sdk["threads"]["spawn"]>[0];
  assert.equal(spawn.projectId, all.id);
  assert.deepEqual(spawn.environment, { type: "project-default" });
  assert.equal(observed.reports[0]?.status, "running");
});

test("browser discovery timeouts ask the user to retry without reflecting the runner URL", async t => {
  const { harness } = fake(t, async () => {
    throw new DOMException("private URL " + runnerUrl, "TimeoutError");
  }, browserOptions);
  await assert.rejects(harness.behavior.callRpc("startConnect", browserInput), error => {
    assert.ok(error instanceof Error);
    assert.match(error.message, /authorization timed out.*Try connecting again/);
    assert.ok(!error.message.includes(runnerUrl));
    return true;
  });
});

test("browser exchange and sync timeouts have distinct messages", async t => {
  const { fetcher } = await contextMock(t);
  let timeout = true;
  const { harness } = fake(t, (input, init) => {
    if (timeout && new URL(String(input)).pathname === "/mcp/token") {
      return Promise.resolve(new Response(new ReadableStream({
        start(controller) { controller.error(new DOMException("private exchange URL", "TimeoutError")); },
      })));
    }
    return fetcher(input, init);
  }, browserOptions);
  const { callRpc: rpc, fetchHttp: http } = harness.behavior;
  const finish = async () => {
    const auth = authorizeResult(await rpc("startConnect", browserInput));
    return http("GET", browserCallback({ code, state: callbackState(auth) }));
  };
  const exchange = await finish();
  const location = new URL(exchange.headers.get("location")!, "https://example.getbb.app");
  assert.equal(location.searchParams.get("connectError"), "Context authorization timed out. Try connecting again.");
  assert.equal((await rpc("status", {}) as RunnerStatus).authorizationPending, false);

  timeout = false;
  await finish();
  harness.sdk.stub("projects.list", () => { throw new DOMException("private source details", "TimeoutError"); });
  assert.equal((await rpc("syncNow", {}) as RunnerStatus).lastError, "Sync timed out. Try syncing again.");
});

test("advertises bounded reasoning and models from the public SDK and applies every task override", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  const { harness, cli } = host;
  const model = {
    id: "picker-row", model: "acme/model-v1", displayName: "Acme model", description: "", isDefault: false,
    defaultReasoningEffort: "high",
    supportedReasoningEfforts: [
      { reasoningEffort: "high", description: "" }, { reasoningEffort: "xhigh", description: "" },
      { reasoningEffort: "max", description: "" }, { reasoningEffort: "high", description: "" },
    ],
  };
  harness.sdk.stub("providers.list", async () => [
    { id: "default-provider", available: true }, { id: "acp-custom", available: true },
    { id: "offline", available: false }, { id: "unsafe id", available: true },
  ]);
  harness.sdk.stub("providers.models", async ({ providerId }: { providerId: string }) => ({
    models: providerId === "acp-custom" ? [model, model, { ...model, model: "invalid id" }] : [],
  }));
  await cli("config", "--provider", "default-provider", "--model", "default-model", "--reasoning-level", "low");
  observed.disabledTargetIds = [];
  observed.supportsRunOptions = true;
  observed.referenceRunOptions = true;
  await connect(host);
  const start = fixture.commands.commands[0];
  const options = { providerId: "acp-custom", model: "acme/model-v1", reasoningLevel: "xhigh", baseBranch: "release/next" };
  observed.commands = [{ ...start, options }];
  await cli("sync-now");

  const { runOptions } = observed.syncs.at(-1)!;
  assert.deepEqual(runOptions, {
    supportsModel: true, supportsProviderId: true, supportsReasoningLevel: true, supportsBaseBranch: true,
    models: [
      { id: "default-model", providerId: "default-provider", defaultReasoningLevel: "low", reasoningLevels: ["low"] },
      { id: "acme/model-v1", providerId: "acp-custom", name: "Acme model", reasoningLevels: ["high", "xhigh"], defaultReasoningLevel: "high" },
    ],
  });
  assert.deepEqual(observed.policyChecks.at(-1)?.runOptions, runOptions);
  const queriedProviders = harness.inspection.sdk.callsTo("providers.models").map(([query]) =>
    (query as { providerId: string }).providerId);
  assert.deepEqual(queriedProviders, ["default-provider", "acp-custom"]);
  const [[spawn]] = harness.inspection.sdk.callsTo("threads.spawn") as [Parameters<Sdk["threads"]["spawn"]>];
  assert.equal(spawn.providerId, options.providerId);
  assert.equal(spawn.model, options.model);
  assert.equal(spawn.reasoningLevel, options.reasoningLevel);
  assert.deepEqual(spawn.environment, {
    type: "host", hostId: "host_test", workspace: { type: "managed-worktree", baseBranch: { kind: "named", name: options.baseBranch } },
  });
  observed.commands = [{ ...start, options: { ...options, baseBranch: "release/other" } }];
  assert.match((await host.run("sync-now")).stderr ?? "", /reused a command identity with different data/);
  assert.equal(harness.inspection.sdk.callsTo("threads.spawn").length, 1);

  observed.commands = [{ ...start, outboxId: "partial-start", idempotencyKey: "partial-option",
    options: { providerId: "acp-custom", model: "acme/model-v1" } }];
  await cli("sync-now");
  const partial = harness.inspection.sdk.callsTo("threads.spawn").at(-1)?.[0] as Parameters<Sdk["threads"]["spawn"]>[0];
  assert.equal(partial.reasoningLevel, "high");
  observed.commands = [{ ...start, outboxId: "provider-start", idempotencyKey: "provider-option",
    options: { providerId: "acp-custom" } }];
  await cli("sync-now");
  const providerOnly = harness.inspection.sdk.callsTo("threads.spawn").at(-1)?.[0] as Parameters<Sdk["threads"]["spawn"]>[0];
  assert.equal(providerOnly.model, undefined);
  assert.equal(providerOnly.reasoningLevel, undefined);
});

test("advertises capability flags when the public catalog is unavailable, and omits them for a strict legacy endpoint", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  host.harness.sdk.stub("providers.list", async () => { throw new Error("synthetic catalog failure"); });
  await connect(host);
  observed.strictLegacy = true;
  await host.cli("sync-now");
  assert.equal(observed.syncs.at(-1)?.runOptions, undefined);
  assert.equal(host.harness.inspection.sdk.callsTo("providers.list").length, 0);
  observed.forbidsRunOptions = true;
  await host.cli("sync-now");
  assert.equal(observed.syncs.at(-1)?.runOptions, undefined);
  assert.equal(host.harness.inspection.sdk.callsTo("providers.list").length, 0);

  observed.forbidsRunOptions = false;
  observed.strictLegacy = false;
  observed.legacyRunOptions = true;
  observed.referenceRunOptions = true;
  host.harness.sdk.stub("providers.list", async () => [{ id: "available", available: true }]);
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.runOptions, { supportsReasoningLevel: true, supportsBaseBranch: true });
  assert.equal(host.harness.inspection.sdk.callsTo("providers.list").length, 0);

  observed.legacyRunOptions = false;
  observed.strictLegacy = false;
  observed.supportsRunOptions = true;
  host.harness.sdk.stub("providers.list", async () => { throw new Error("synthetic catalog failure"); });
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.runOptions, { supportsModel: true, supportsProviderId: true, supportsReasoningLevel: true, supportsBaseBranch: true });
  assert.equal(host.harness.inspection.sdk.callsTo("providers.list").length, 1);
});

test("a malformed option is refused without abandoning other leased commands", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  observed.disabledTargetIds = [];
  observed.supportsRunOptions = true;
  await connect(host);
  const start = fixture.commands.commands[0];
  observed.commands = [
    { ...start, options: { baseBranch: "-main" } },
    { ...start, kind: "message", externalThreadId: "thr_existing", outboxId: "bad-message",
      idempotencyKey: "bad-message", options: { model: "model" } },
    { ...start, outboxId: "valid-start", idempotencyKey: "valid-start" },
  ];
  await host.cli("sync-now");
  assert.equal(host.harness.inspection.sdk.callsTo("threads.send").length, 0);
  assert.equal(host.harness.inspection.sdk.callsTo("threads.spawn").length, 1);
  assert.equal(observed.reports.find(report => report.outboxId === "valid-start")?.status, "running");
  const followUpRefusal = observed.reports.find(report => report.outboxId === "bad-message");
  assert.equal(followUpRefusal?.externalThreadId, "thr_existing");
  assert.equal(followUpRefusal?.status, "failed");
  assert.match(String(followUpRefusal?.summary), /Run options apply only to coding starts/);
  const existingThread = host.threads.get("thr_existing")!;
  host.threads.set(existingThread.id, { ...existingThread, archivedAt: Date.now() });
  observed.commands = [{ ...start, kind: "message", externalThreadId: "thr_existing",
    outboxId: "bad-message-replay", idempotencyKey: "bad-message", options: { model: "model" } }];
  await host.cli("sync-now");
  assert.equal(observed.reports.find(report => report.outboxId === "bad-message-replay")?.status, "failed");
  const refused = observed.reports.find(report => report.outboxId === start.outboxId);
  assert.equal(refused?.status, "failed");
  assert.match(String(refused?.summary), /invalid coding base branch/);
});

test("a known unavailable configured provider is excluded from advertised models", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  host.harness.sdk.stub("providers.list", async () => [{ id: "offline", available: false }]);
  await host.cli("config", "--provider", "offline", "--model", "offline-model");
  observed.supportsRunOptions = true;
  await connect(host);
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.runOptions, { supportsModel: true, supportsProviderId: true, supportsReasoningLevel: true, supportsBaseBranch: true });
  assert.equal(host.harness.inspection.sdk.callsTo("providers.models").length, 0);
});

test("an uninvoked pre-options claim records the first replay's options", async t => {
  const { fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  const journal = new Journal(host.storage);
  const start = fixture.commands.commands[0];
  const { claim } = journal.claim("scope", start, null);
  host.storage.database().prepare("UPDATE claims SET optionsSignature = NULL WHERE id = ?").run(claim.id);
  const options = { model: "new-model", baseBranch: "main" };
  const replay = journal.claim("scope", { ...start, options }, null);
  assert.equal(replay.first, false);
  assert.equal(replay.claim.id, claim.id);
  assert.equal(replay.claim.threadId, null);
  assert.throws(() => journal.claim("scope", { ...start, options: { ...options, model: "different" } }, null),
    /reused a command identity with different data/);
});

test("replayed options cannot be attached to an already-started legacy thread", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  observed.disabledTargetIds = [];
  await connect(host);
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await host.cli("sync-now");
  host.storage.database().prepare("UPDATE claims SET optionsSignature = NULL WHERE threadId = ?").run("thr_new");

  const options = { model: "other-model", baseBranch: "release/next" };
  const reportCount = observed.reports.length;
  observed.commands = [{ ...start, options }];
  assert.match((await host.run("sync-now")).stderr ?? "", /already handled this start without recording run options/);
  assert.equal(observed.reports.length, reportCount);

  // Recreate an undelivered acknowledgement left by the earlier plugin.
  host.storage.database().prepare("UPDATE reports SET payload = ? WHERE key = ?")
    .run(JSON.stringify({ contractVersion: 1, outboxId: start.outboxId, taskId: start.taskId,
      externalThreadId: "thr_new", status: "running" }), `ack:${start.outboxId}`);
  observed.commands = [{ ...start, options }];
  await host.cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "failed");
  assert.equal(observed.reports.at(-1)?.outboxId, start.outboxId);

  observed.commands = [{ ...start, outboxId: "legacy-start-with-options", options }];
  await host.cli("sync-now");
  assert.equal(host.harness.inspection.sdk.callsTo("threads.spawn").length, 1);
  const refused = observed.reports.find(report => report.outboxId === "legacy-start-with-options");
  assert.equal(refused?.status, "failed");
  assert.equal(refused?.externalThreadId, "thr_new");
  assert.match(String(refused?.summary), /already handled this start without recording run options/);
  observed.commands = [{ ...start, outboxId: "legacy-start-with-options", idempotencyKey: "conflicting-operation",
    text: "A different task brief", options: { model: "other-model" } }];
  assert.match((await host.run("sync-now")).stderr ?? "", /reused a command identity with different data/);
  assert.equal(host.harness.inspection.sdk.callsTo("threads.spawn").length, 1);
  assert.equal(host.storage.database().prepare("SELECT optionsSignature FROM claims WHERE threadId = ?").pluck().get("thr_new"), null);
});

test("a base branch requires a Git checkout and fails before spawning", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  host.harness.sdk.stub("projects.branches", () => ({ defaultWorktreeBaseBranch: null }));
  observed.supportsRunOptions = true;
  await connect(host);
  observed.commands = [{ ...fixture.commands.commands[0], options: { baseBranch: "release/next" } }];
  await host.cli("sync-now");
  assert.equal(host.harness.inspection.sdk.callsTo("threads.spawn").length, 0);
  assert.equal(observed.reports.at(-1)?.status, "failed");
  assert.match(String(observed.reports.at(-1)?.summary), /Git checkout is required/);
});

test("claims start, deduplicates both IDs, delivers follow-up, and reports thread lifecycle", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads, finishTurn, lastRequest } = fake(t, fetcher);
  await cli("config", "--provider", "test-provider", "--model", "test-model", "--reasoning-level", "high");
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  observed.sse = true;
  observed.fallback = true;
  await cli("sync-now");
  assert.deepEqual(observed.reports[0], fixture.report);
  const spawn = harness.inspection.sdk.callsTo("threads.spawn")[0][0] as Parameters<Sdk["threads"]["spawn"]>[0];
  assert.deepEqual(spawn.environment, { type: "host", hostId: "host_test", workspace: { type: "managed-worktree", baseBranch: { kind: "default" } } });
  assert.equal("permissionMode" in spawn, false);
  assert.equal(spawn.providerId, "test-provider");
  assert.equal(spawn.model, "test-model");
  assert.equal(spawn.reasoningLevel, "high");
  assert.equal(spawn.title, start.title);
  assert.ok(spawn.prompt?.startsWith(`Context task: ${start.title}\n`));
  assert.match(spawn.prompt ?? "", /Context Huddle: https:\/\/staging\.context\.build\/work\/example\nRequested by: Test Author\n\nUpdate the parser\./);
  assert.equal(spawn.pluginMetadata?.contextTaskId, start.taskId);
  assert.equal(spawn.pluginMetadata?.runnerUrl, runnerUrl);
  observed.commands = [start, { ...start, outboxId: "outbox-alias" }, { ...start, idempotencyKey: "operation-alias" }];
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.spawn").length, 1);
  assert.equal(observed.reports.length, 2);
  observed.commands = [{ ...start, title: "A different approved title" }];
  assert.match((await harness.behavior.runCli(["sync-now"])).stderr ?? "", /reused a command identity with different data/);
  assert.equal(harness.inspection.sdk.callsTo("threads.spawn").length, 1);
  const thread = threads.get("thr_new")!;
  const emit = harness.behavior.emitThreadEvent;
  await emit("thread.idle", { thread, lastAssistantText: "Could you pick a default?" });
  const message = { ...start, kind: "message", externalThreadId: "thr_new", text: "Use a focused fix.", outboxId: "outbox-2", idempotencyKey: "operation-2" };
  observed.commands = [message, message];
  await cli("sync-now");
  const [sent] = harness.inspection.sdk.callsTo("threads.send");
  assert.match(JSON.stringify(sent[0]), /Context follow-up reference: [0-9a-f]{16}/);
  assert.equal((sent[0] as Parameters<Sdk["threads"]["send"]>[0]).mode, "queue-if-active");
  assert.deepEqual((sent[0] as Parameters<Sdk["threads"]["send"]>[0]).input[0],
    { type: "text", text: message.text, mentions: [] });
  assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 1);
  assert.equal(observed.reports.at(-1)?.outboxId, message.outboxId);

  const turnId = lastRequest();
  await emit("interaction.pending", {
    thread,
    interaction: {
      id: "interaction-1", threadId: thread.id, turnId, createdAt: 0, resolvedAt: null, statusReason: null,
      resolution: null, status: "pending", origin: { kind: "plugin", pluginId: "form", rendererId: "form" },
      payload: { kind: "plugin", title: "Private controls", data: "private-form-payload" },
    },
  });
  finishTurn(thread.id, turnId, "The change is complete.");
  await emit("thread.idle", { thread, lastAssistantText: "The change is complete." });
  await emit("thread.failed", { thread: makeThreadResponse({ id: "thr_unrelated" }), error: "private unrelated data" });
  assert.deepEqual(observed.posts.map(post => post.status), ["running", "waiting_for_input", "done"]);
  const reportIds = observed.posts.map(post => post.reportId);
  for (const reportId of reportIds) assert.match(String(reportId), /^[a-f0-9]{64}$/);
  assert.equal(new Set(reportIds).size, reportIds.length);
  assert.equal(observed.posts[0].question, undefined);
  assert.equal(observed.posts[0].summary, "Could you pick a default?");
  assert.equal(observed.posts[1].question, "The coding thread needs your input in BB.");
  assert.equal(observed.posts[2].summary, "The change is complete.");
  assert.doesNotMatch(JSON.stringify(observed.posts), /private-/);
  assert.equal(JSON.parse(await cli("status")).trackedThreads, 1);
});

for (const status of ["done", "failed", "cancelled", "pr_opened"] as const) {
  test(`ignores ordinary turns after ${status} and reports an approved Context follow-up`, async t => {
    const { observed, fetcher } = await contextMock(t);
    const { harness, cli, finish, threads, finishTurn, lastRequest } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = threads.get("thr_new")!;
    const emit = harness.behavior.emitThreadEvent;
    if (status === "done") {
      finishTurn(thread.id, "start", "Context task complete.");
      await emit("thread.idle", { thread, lastAssistantText: "Context task complete." });
    } else if (status === "pr_opened") {
      await emit("thread.idle", { thread, lastAssistantText: "Opened https://github.com/example/test/pull/14." });
    } else if (status === "failed") {
      await emit("thread.failed", { thread, error: "Authorization: Bearer private-provider-credential" });
      assert.equal(observed.reports.at(-1)?.summary, "The coding thread failed. Open BB for details.");
    } else {
      observed.commands = [{ ...start, kind: "cancel", externalThreadId: thread.id,
        outboxId: "cancel", idempotencyKey: "cancel" }];
      await cli("sync-now");
    }
    assert.equal(observed.reports.at(-1)?.status, status);
    const attempts = observed.attempts.length;
    const idle = { ...thread, status: "idle" as const };
    threads.set(thread.id, idle);
    await emit("thread.idle", { thread: idle, lastAssistantText: "A separate BB conversation." });
    const failed = { ...thread, status: "error" as const, latestAttentionAt: 123 };
    threads.set(thread.id, failed);
    await emit("thread.failed", { thread: failed, error: "A separate BB failure." });
    assert.equal(observed.attempts.length, attempts);

    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id,
      text: "Check the parser again.", outboxId: "approved-follow-up", idempotencyKey: "approved-follow-up" }];
    await cli("sync-now");
    assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 1);
    assert.equal(observed.attempts.length, attempts + 1);
    assert.equal(observed.attempts.at(-1)?.outboxId, "approved-follow-up");
    assert.equal(observed.attempts.at(-1)?.status, "running");

    threads.set(thread.id, idle);
    finishTurn(thread.id, lastRequest(), "The approved parser check passed.");
    await emit("thread.idle", { thread: idle, lastAssistantText: "The approved parser check passed." });
    assert.equal(observed.attempts.length, attempts + 2);
    assert.deepEqual(observed.attempts.at(-1), {
      contractVersion: 1, taskId: start.taskId, externalThreadId: thread.id,
      externalThreadUrl: "https://example.getbb.app/?thread=thr_new", reportId: observed.reports.at(-1)?.reportId,
      status: status === "pr_opened" ? "pr_opened" : "done", summary: "The approved parser check passed.",
      ...(status === "pr_opened" ? { prState: "open" } : {}),
    });
    assert.match(String(observed.reports.at(-1)?.reportId), /^[a-f0-9]{64}$/);
  });
}

for (const drainDuringSync of [false, true]) {
  test(`keeps reporting open when a preceding turn ends ${drainDuringSync ? "as the BB queue drains" : "with a Context follow-up queued"}`, async t => {
    const { observed, fetcher } = await contextMock(t);
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = threads.get("thr_new")!;
    const idle = { ...thread, status: "idle" as const, updatedAt: 1 };
    const failed = { ...thread, status: "error" as const, updatedAt: 2 };
    const emit = harness.behavior.emitThreadEvent;
    threads.set(thread.id, idle);
    await emit("thread.idle", { thread: idle, lastAssistantText: "The original Context task finished." });
    threads.set(thread.id, thread);
    const preceding = requestTurn(thread.id, [{ type: "text", text: "Ordinary request", mentions: [] }]);
    acceptTurn(thread.id, preceding);
    let queued: ReturnType<typeof makeQueueEntry>[] = [];
    let approvedInput: SendInput = [];
    let approvedRequest: string;
    const drain = () => {
      queued = [];
      finishTurn(thread.id, preceding, "A private preceding reply.");
      approvedRequest = requestTurn(thread.id, approvedInput);
      acceptTurn(thread.id, approvedRequest);
    };
    const delayed: Promise<unknown>[] = [];
    harness.sdk.stub("threads.send", async ({ mode, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      assert.equal(mode, "queue-if-active");
      const entry = makeQueueEntry({ threadId: thread.id, originPluginId: "bb-plugin-context-runner", content: input });
      approvedInput = input;
      if (drainDuringSync) {
        drain();
        delayed.push(emit("thread.idle", { thread: idle, lastAssistantText: "The delayed preceding idle event." }));
        delayed.push(emit("thread.failed", { thread: failed, error: "The delayed preceding failure event." }));
      } else {
        queued.push(entry);
      }
      return { ok: true, delivery: "queued", queuedMessage: entry };
    });
    harness.sdk.stub("threads.queuedMessages.list", async () => queued);
    const attempts = observed.attempts.length + 1;
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Check the parser again.",
      outboxId: "queued-follow-up", idempotencyKey: "queued-follow-up" }];
    await cli("sync-now");
    assert.equal(observed.attempts.at(-1)?.outboxId, "queued-follow-up");
    assert.equal(observed.attempts.at(-1)?.status, "running");
    if (drainDuringSync) {
      await Promise.all(delayed);
    } else {
      assert.equal(queued.length, 1);
      threads.set(thread.id, idle);
      await emit("thread.idle", { thread: idle, lastAssistantText: "A separate BB turn finished." });
      threads.set(thread.id, failed);
      await emit("thread.failed", { thread: failed, error: "A separate BB turn failed." });
    }
    assert.equal(observed.attempts.length, attempts);
    if (!drainDuringSync) drain();

    // The predecessor's callback can also arrive just after the ack, with
    // the approved input accepted and BB's native queue already empty.
    await emit("thread.idle", { thread: idle, lastAssistantText: "A private preceding reply." });
    assert.equal(observed.attempts.length, attempts);
    finishTurn(thread.id, approvedRequest!, "The approved parser check passed.", " ");
    const later = requestTurn(thread.id, [{ type: "text", text: "Another ordinary request", mentions: [] }]);
    acceptTurn(thread.id, later);
    finishTurn(thread.id, later, "A private later reply.");
    const completion = { ...idle, updatedAt: 4 };
    threads.set(thread.id, completion);
    await emit("thread.idle", { thread: idle, lastAssistantText: "A private preceding reply." });
    await emit("thread.idle", { thread: completion, lastAssistantText: "A private later reply." });
    assert.equal(observed.attempts.length, attempts + 1);
    assert.equal(observed.attempts.at(-1)?.status, "done");
    assert.equal(observed.attempts.at(-1)?.summary, "The approved parser check passed.");
  });
}

test("keeps the genuine Context result when BB has already started another turn", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const completion = { ...thread, status: "idle" as const, updatedAt: 1 };
  threads.set(thread.id, { ...thread, updatedAt: 2 });
  const emit = harness.behavior.emitThreadEvent;
  await emit("thread.idle", { thread: completion, lastAssistantText: "Approved Context work finished." });
  const attempts = observed.attempts.length;
  assert.equal(observed.attempts.at(-1)?.summary, "Approved Context work finished.");
  await emit("thread.idle", { thread: { ...completion, updatedAt: 3 }, lastAssistantText: "A later unrelated BB reply." });
  assert.equal(observed.attempts.length, attempts);
});

test("reports an approved failure received before the BB send receipt", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads, requestTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const emit = harness.behavior.emitThreadEvent;
  await emit("thread.idle", { thread, lastAssistantText: "The original Context task finished." });
  const callbacks: Promise<unknown>[] = [];
  harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
    const requestId = requestTurn(threadId, input);
    const preceding = makeTurnFailedEvent({ threadId, requestId: "ordinary-request" });
    callbacks.push(emit("turn.failed", preceding));
    callbacks.push(emit("turn.failed", makeTurnFailedEvent({ threadId, requestId, turnId: null })));
    return { ok: true, delivery: "sent" };
  });
  const attempts = observed.attempts.length;
  observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Check the parser again.",
    outboxId: "early-failure", idempotencyKey: "early-failure" }];
  await cli("sync-now");
  await Promise.all(callbacks);
  assert.deepEqual(observed.attempts.slice(attempts).map(report => [report.status, report.summary]), [
    ["running", undefined], ["failed", "The coding thread failed. Open BB for details."],
  ]);
});

for (const mode of ["later steer", "existing turn", "grouped queue", "edited queue entry", "deferred setup"] as const) {
  test(`keeps private reply text in BB after ${mode}`, async t => {
    const { observed, fetcher } = await contextMock(t);
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = threads.get("thr_new")!;
    const ordinaryInput = [{ type: "text" as const, text: "Private input", mentions: [] }];
    const existing = requestTurn(thread.id, ordinaryInput);
    acceptTurn(thread.id, existing);
    requestTurn(thread.id, ordinaryInput); // Put the prior acceptance before the follow-up search window.
    const turn = mode === "existing turn" ? existing : "approved-turn";
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      const routing: Pick<RequestData, "target" | "inputGroups"> = mode === "existing turn"
        ? { target: { kind: "steer", expectedTurnId: existing } }
        : { target: { kind: "new-turn" } };
      if (mode === "grouped queue") routing.inputGroups = [[...ordinaryInput, input[1]], input];
      const dispatched = mode === "edited queue entry" ? [ordinaryInput[0], input[1]]
        : mode === "deferred setup" ? [...ordinaryInput, ...input]
        : routing.inputGroups?.flat() ?? input;
      const request = requestTurn(threadId, dispatched, routing);
      acceptTurn(threadId, request, turn);
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Check the parser again.",
      outboxId: "steered-follow-up", idempotencyKey: "steered-follow-up" }];
    await cli("sync-now");
    if (mode === "later steer") acceptTurn(thread.id, requestTurn(thread.id, ordinaryInput), turn);
    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread,
      interaction: {
        id: "mixed-interaction", threadId: thread.id, turnId: turn, createdAt: 0, resolvedAt: null,
        statusReason: null, resolution: null, status: "pending",
        providerId: "provider", providerRequestId: "provider-request", providerThreadId: "provider-thread",
        payload: { kind: "user_question", questions: [
          { id: "question", prompt: "A question about private input?", allowFreeText: true, multiSelect: false },
        ] },
      },
    });
    assert.equal(observed.attempts.at(-1)?.question, "The coding thread needs your input in BB.");
    finishTurn(thread.id, turn, "Private input and approved reply.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Private input and approved reply." });
    assert.equal(observed.attempts.at(-1)?.status, "done");
    assert.equal(observed.attempts.at(-1)?.summary, undefined);
  });
}

test("reports a clarification when BB groups two approved Context follow-ups", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads, requestTurn, acceptTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const groups: SendInput[] = [];
  harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
    groups.push(input);
    return { ok: true, delivery: "queued", queuedMessage: makeQueueEntry({ threadId, content: input }) };
  });
  observed.commands = ["first", "second"].map(key => ({ ...start, kind: "message", externalThreadId: thread.id,
    text: `Check the ${key} parser.`, outboxId: key, idempotencyKey: key }));
  await cli("sync-now");
  assert.equal(groups.length, 2);
  const request = requestTurn(thread.id, groups.flat(), { target: { kind: "new-turn" }, inputGroups: groups });
  acceptTurn(thread.id, request);
  await harness.behavior.emitThreadEvent("interaction.pending", {
    thread, interaction: {
      id: "grouped-question", threadId: thread.id, turnId: request, createdAt: 0, resolvedAt: null, statusReason: null,
      resolution: null, status: "pending", providerId: "provider", providerRequestId: "grouped-request",
      providerThreadId: "provider-thread", payload: { kind: "user_question", questions: [
        { id: "priority", prompt: "Which parser should take precedence?", allowFreeText: true, multiSelect: false },
      ] },
    },
  });
  assert.equal(observed.attempts.at(-1)?.status, "waiting_for_input");
  assert.equal(observed.attempts.at(-1)?.question, "Which parser should take precedence?");
});

for (const reason of [
  "auth_required", "rate_limited", "unauthorized", "rate-limit", "acp_session_missing", "connection-failed",
  "context-window-exceeded", "billing", "budget-exceeded", "stream-disconnected", "provider_process_exited",
  "recorded-rate-limit", "thread_not_found",
] as const) {
  test(`reports the approved follow-up when BB records ${reason}`, async t => {
    const { observed, fetcher } = await contextMock(t);
    const host = fake(t, fetcher);
    const { harness, cli, threads } = host;
    await connect(host);
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = threads.get("thr_new")!;
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Check the parser again.",
      outboxId: "approved-outcome", idempotencyKey: "approved-outcome" }];
    await cli("sync-now");
    observed.commands = [];
    const attempts = observed.attempts.length;
    if (reason === "provider_process_exited" || reason === "recorded-rate-limit") {
      if (reason === "provider_process_exited") host.exitTurn(thread.id, host.lastRequest());
      else host.failTurn(thread.id, host.lastRequest());
      threads.set(thread.id, { ...thread, status: "error" });
      await host.reload();
      await cli("sync-now");
    } else if (reason === "thread_not_found") {
      harness.sdk.stub("threads.events.list", async () => {
        throw Object.assign(new Error("Private BB details"), { code: "thread_not_found" });
      });
      await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Private BB reply" });
    } else if (reason === "auth_required" || reason === "rate_limited" || reason === "acp_session_missing") {
      host.rejectTurn(thread.id, host.lastRequest(), reason);
      await harness.behavior.emitThreadEvent("thread.failed", { thread, error: "Private provider details" });
    } else {
      await harness.behavior.emitThreadEvent("turn.failed", makeTurnFailedEvent({
        threadId: thread.id, requestId: host.lastRequest(), errorInfo: { category: reason, httpStatusCode: null, providerCode: null },
      }));
    }
    assert.equal(observed.attempts.length, attempts + 1);
    const summary = {
      auth_required: "The coding provider needs you to sign in again in BB.",
      rate_limited: "The coding provider reached its rate limit. Open BB to retry.",
      unauthorized: "The coding provider needs you to sign in again in BB.",
      "rate-limit": "The coding provider reached its rate limit. Open BB to retry.",
      acp_session_missing: "The coding provider lost its connection. Open BB to retry.",
      "connection-failed": "The coding provider lost its connection. Open BB to retry.",
      "context-window-exceeded": "The coding thread reached the provider's context limit. Open BB to continue.",
      billing: "The coding provider reported a billing problem. Open BB for details.",
      "budget-exceeded": "The coding thread reached its budget. Open BB for details.",
      "stream-disconnected": "The coding provider reported an error (stream disconnected). Open BB for details.",
      "recorded-rate-limit": "The coding provider reached its rate limit. Open BB to retry.",
      provider_process_exited: "The coding provider stopped before the turn finished. Open BB to retry.",
      thread_not_found: "The coding thread is no longer available in BB.",
    }[reason];
    assert.equal(observed.attempts.at(-1)?.status, "failed");
    assert.equal(observed.attempts.at(-1)?.summary, summary);
  });
}

test("reports a missing thread without relaying the stale idle text", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const attempts = observed.attempts.length;
  const thread = threads.get("thr_new")!;
  harness.sdk.stub("threads.queuedMessages.list", async () => {
    throw Object.assign(new Error("BB could not find this thread."), { code: "thread_not_found" });
  });
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "The deleted thread has no report." });
  assert.equal(observed.attempts.length, attempts + 1);
  assert.equal(observed.attempts.at(-1)?.status, "failed");
  assert.equal(observed.attempts.at(-1)?.summary, "The coding thread is no longer available in BB.");
  assert.equal(JSON.parse(await cli("status")).lastError, null);
});

test("recovers a committed thread after SDK response loss, and retries identical progress across reload", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness: initial, reload, cli, run, finish, threads, texts, fixtureState,
    finishTurn, lastRequest } = fake(t, fetcher);
  await connect({ cli, finish });
  const { title, ...start } = fixture.commands.commands[0];
  observed.commands = [start];
  fixtureState.spawnReplyLost = true;
  assert.notEqual((await run("sync-now")).exitCode, 0);
  const spawnCall = initial.inspection.sdk.callsTo("threads.spawn")[0][0] as Parameters<Sdk["threads"]["spawn"]>[0];
  assert.equal(spawnCall.title, undefined);
  assert.ok(spawnCall.prompt?.startsWith("Context Huddle: "));
  const harness = await reload();
  assert.ok(JSON.parse(await cli("status")).lastSync);
  await cli("sync-now");
  assert.equal(fixtureState.spawnCount, 1);
  assert.deepEqual(observed.reports[0], fixture.report);
  const thread = { ...threads.get("thr_new")!, status: "idle" as const, archivedAt: 1796150000001 };
  threads.set(thread.id, thread);
  texts.set(thread.id, "Updated the parser.");
  observed.commands = [];
  observed.loseReply = true;
  finishTurn(thread.id, "start", "Updated the parser.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Updated the parser." });
  assert.match(JSON.parse(await cli("status")).lastError, /retry|could not|failed/i);
  await reload();
  await cli("sync-now");
  // This checks identical producer retries. The separate Wave 2A Convex
  // suite checks that its real handler makes a single Huddle post.
  assert.deepEqual(observed.attempts.at(-1), observed.attempts.at(-2));
  assert.equal(JSON.parse(await cli("status")).lastError, null);
  await reload();
  await cli("sync-now");
  assert.equal(observed.attempts.filter(report => report.summary === "Updated the parser.").length, 2);
  const firstCompletion = observed.reports.at(-1);
  assert.equal(firstCompletion?.status, "done");
  const reopened = { ...thread, archivedAt: null };
  threads.set(thread.id, reopened);
  observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id,
    text: "Check the fix again.", outboxId: "follow-up", idempotencyKey: "follow-up" }];
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "running");
  finishTurn(thread.id, lastRequest(), "Updated the parser.");
  texts.set(thread.id, "An unrelated reply from a later BB turn.");
  observed.commands = [];
  const restarted = await reload();
  await cli("sync-now");
  assert.equal(restarted.inspection.sdk.callsTo("threads.output").length, 0);
  const nextCompletion = observed.reports.at(-1);
  assert.deepEqual(nextCompletion, { ...firstCompletion, reportId: nextCompletion?.reportId });
  assert.match(String(nextCompletion?.reportId), /^[a-f0-9]{64}$/);
  assert.notEqual(nextCompletion?.reportId, firstCompletion?.reportId);
});

test("upgrades pending SQLite progress without changing acknowledgements or observation keys", async t => {
  const { bb, harness } = createFakePluginHost();
  t.after(() => harness.lifecycle.dispose());
  const storage = bb.storage;
  new Journal({
    ...storage,
    database: () => storage.database(),
    migrate: (database, migrations) => storage.migrate(database, migrations.slice(0, 5)),
  });
  const { reportId, ...progress } = fixture.prReport;
  const key = "a".repeat(64);
  const insert = storage.database().prepare("INSERT INTO reports (scope, key, payload) VALUES (?, ?, ?)");
  insert.run("scope", key, JSON.stringify(progress));
  insert.run("scope", "ack:outbox-1", JSON.stringify(fixture.report));
  insert.run("scope", "already-valid", null);
  new Journal({
    ...storage,
    database: () => storage.database(),
    migrate: (database, migrations) => storage.migrate(database, migrations.slice(0, 6)),
  });
  const after = new Journal(storage);
  assert.equal(after.hasReport("scope", key), true);
  assert.equal(after.hasReport("scope", "already-valid"), true);
  assert.deepEqual(after.pending("scope", 0).map(item => item.report), [
    { ...progress, reportId: key }, fixture.report,
  ]);
  assert.deepEqual(new Journal(storage).pending("scope", 0), after.pending("scope", 0));
  assert.ok(after.claim("scope", fixture.commands.commands[0], null).first);
});

test("records a start title on an older claim without changing its identity", async t => {
  const { bb, harness } = createFakePluginHost();
  t.after(() => harness.lifecycle.dispose());
  const storage = bb.storage;
  const journal = new Journal(storage);
  const start = fixture.commands.commands[0];
  const { claim } = journal.claim("scope", { ...start, title: undefined }, null);
  storage.database().prepare("UPDATE claims SET startTitle = NULL WHERE id = ?").run(claim.id);
  assert.equal(journal.claim("scope", start, null).claim.id, claim.id);
  assert.throws(() => journal.lookup("scope", { ...start, title: undefined }), /reused a command identity/);
});

test("associates an already-running follow-up with its completed claim when upgrading", async t => {
  const { bb, harness } = createFakePluginHost();
  t.after(() => harness.lifecycle.dispose());
  const storage = bb.storage;
  new Journal({
    ...storage,
    database: () => storage.database(),
    migrate: (database, migrations) => storage.migrate(database, migrations.slice(0, 7)),
  });
  const start = fixture.commands.commands[0];
  const scope = "scope";
  const threadId = "thr_existing";
  const db = storage.database();
  const signature = fingerprint("message", start.taskId, start.targetId, start.text, start.workUrl, start.authorName, threadId);
  const claimId = Number(db.prepare(
    "INSERT INTO claims (scope, signature, baseline, threadId, status) VALUES (?, ?, ?, ?, 'running')",
  ).run(scope, signature, 41, threadId).lastInsertRowid);
  db.prepare("INSERT INTO claim_keys (scope, key, claimId) VALUES (?, ?, ?)")
    .run(scope, `outbox:${start.outboxId}`, claimId);
  db.prepare("INSERT INTO tracking (scope, threadId, taskId, status) VALUES (?, ?, ?, ?)")
    .run(scope, threadId, start.taskId, "running");
  db.prepare("INSERT INTO tracking (scope, threadId, taskId, status) VALUES (?, ?, ?, ?)")
    .run(scope, "thr_terminal", "terminal-task", "done");
  const upgraded = new Journal(storage);
  assert.equal(upgraded.tracked(scope, threadId)?.followUpClaimId, claimId);
  assert.equal(upgraded.tracked(scope, threadId)?.followUpBaseline, 41);
  assert.equal(upgraded.tracked(scope, threadId)?.commandId, start.outboxId);
  assert.deepEqual(upgraded.recoverableThreads(scope).map(row => row.threadId), [threadId]);
  assert.deepEqual(upgraded.recoverableThreads(scope, true).map(row => row.threadId), []);
});

test("restricts command targets and cancel scope, and uses the configured HTTPS base", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, run, finish } = fake(t, fetcher);
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  await cli("config", "--allowed-repos", "proj_other");
  observed.commands = [start];
  assert.notEqual((await run("sync-now")).exitCode, 0);
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, []);
  assert.equal(harness.inspection.sdk.callsTo("threads.spawn").length, 0);
  await cli("config", "--allowed-repos", "proj_test", "--base-url", "https://new.getbb.app");
  observed.commands = [{ ...start, kind: "cancel", externalThreadId: "thr_existing" }];
  assert.notEqual((await run("sync-now")).exitCode, 0);
  assert.equal(harness.inspection.sdk.callsTo("threads.stop").length, 0);
  observed.commands = [start];
  await cli("sync-now");
  observed.commands = [{ ...start, outboxId: "cancel", idempotencyKey: "cancel", kind: "cancel", externalThreadId: "thr_new" }];
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.stop").length, 1);
  assert.equal(observed.reports.at(-1)?.status, "cancelled");
  assert.equal(observed.reports.at(-1)?.externalThreadUrl, "https://new.getbb.app/?thread=thr_new");
});

test("unload aborts the polling request and closes a pending browser callback", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { reload, cli, finish } = fake(t, fetcher);
  const auth = authorization(await cli("connect", "--staging"));
  const callback = auth.searchParams.get("redirect_uri")!;
  const harness = await reload();
  await assert.rejects(fetch(callback));
  await connect({ cli, finish });
  observed.stall = true;
  const service = harness.behavior.runService("sync");
  await observed.stalled.promise;
  await harness.lifecycle.dispose();
  await service.done;
  await observed.aborted.promise;
  assert.equal(observed.policyChecks.length, 0);
  assert.equal(observed.syncs.length, 1);
});

test("uses the linked PR and ignores unrelated BB prose", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads } = fake(t, fetcher);
  const url = "https://github.com/example/test/pull/93";
  harness.sdk.stub("plugins.callRpc", (input: Parameters<Sdk["plugins"]["callRpc"]>[0]) => {
    assert.deepEqual(input.input, { keys: ["env_pr"] });
    return { env_pr: { outcome: "available", pullRequest: { url, state: "draft" } } };
  });
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = { ...threads.get("thr_new")!, environmentId: "env_pr" };
  const emit = harness.behavior.emitThreadEvent;
  await emit("thread.idle", { thread, lastAssistantText: "The fix is ready for review." });
  await emit("thread.idle", { thread, lastAssistantText: "The fix is ready for review." });
  await emit("thread.idle", { thread, lastAssistantText: "Which reviewer should I ask?" });
  assert.deepEqual(observed.posts.map(post => post.status), ["pr_opened"]);
  assert.equal(observed.posts[0].prUrl, url);
  assert.equal(observed.posts[0].prState, "draft");
  assert.equal(observed.posts[0].summary, "The fix is ready for review.");
});

test("disconnect aborts an active poll and clears the connection without a revocation endpoint", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { cli, run, finish } = fake(t, fetcher);
  observed.advertiseRevoke = false;
  await connect({ cli, finish });
  observed.stall = true;
  const sync = run("sync-now");
  await observed.stalled.promise;
  const disconnect = cli("disconnect");
  await observed.aborted.promise;
  assert.equal((await sync).exitCode, 1);
  assert.match(await disconnect, /Context Integrations/);
  assert.equal(JSON.parse(await cli("status")).runnerUrl, null);
  assert.equal(observed.revoked.length, 0);
});

test("leaves an invalid receipt pending and pauses delivery until project sharing resumes", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, run, finish, threads } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  observed.commands = [];
  observed.invalidReport = true;
  const thread = threads.get("thr_new")!;
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "A private project summary." });
  assert.match(JSON.parse(await cli("status")).lastError, /mismatched BB report receipt/);
  assert.equal((await run("sync-now")).exitCode, 1);
  const attempts = observed.attempts.length;
  await cli("config", "--allowed-repos", "proj_other");
  observed.invalidReport = false;
  await cli("sync-now");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Another private project summary." });
  assert.equal(observed.attempts.length, attempts);
  assert.equal(observed.posts.length, 0);
  await cli("config", "--allowed-repos", "proj_test");
  await cli("sync-now");
  assert.equal(observed.posts.at(-1)?.summary, "A private project summary.");
});

test("durably reports a refused start without creating a thread or retrying a lease", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { cli, run, reload, finish, fixtureState } = fake(t, fetcher);
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  fixtureState.providerUnavailable = true;
  observed.loseReply = true;
  assert.notEqual((await run("sync-now")).exitCode, 0);
  const failure = observed.attempts.at(-1);
  assert.deepEqual(failure, {
    contractVersion: 1, outboxId: start.outboxId, taskId: start.taskId,
    status: "failed", summary: "The configured provider is unavailable. Check its BB plugin or update the runner provider.",
  });
  await reload();
  fixtureState.providerUnavailable = false;
  await cli("sync-now");
  assert.deepEqual(observed.attempts.at(-1), failure);
  assert.equal(fixtureState.spawnCount, 1);
  assert.equal(JSON.parse(await cli("status")).trackedThreads, 0);
});

test("reports actionable MCP errors without leaking unrelated server response bodies", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { cli, run, finish } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.toolError = fixture.refusals.disconnected;
  assert.match((await run("sync-now")).stderr ?? "", /Reconnect the coding runner/);
  observed.toolError = { isError: true, structuredContent: { code: "runner_unknown" },
    content: [{ type: "text", text: firstAccess }] };
  assert.doesNotMatch((await run("sync-now")).stderr ?? "", new RegExp(firstAccess));
  observed.toolError = null;
  observed.rpcError = true;
  const rpc = (await run("sync-now")).stderr ?? "";
  assert.match(rpc, /JSON-RPC -32603/);
  assert.doesNotMatch(rpc, new RegExp(firstAccess));
  observed.rpcError = false;
  observed.truncatedStream = true;
  assert.match((await run("sync-now")).stderr ?? "", /closed the MCP stream before replying/);
});

test("recovers a follow-up without sending it again when its response was lost", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, run, finish } = fake(t, fetcher);
  let accepted: Parameters<Sdk["threads"]["send"]>[0]["input"] = [];
  harness.sdk.stub("threads.send", (input: Parameters<Sdk["threads"]["send"]>[0]) => {
    accepted = input.input;
    throw new Error("BB accepted the message then the connection dropped.");
  });
  harness.sdk.stub("threads.queuedMessages.list", () => [makeQueueEntry({ content: accepted })]);
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const followup = { ...start, kind: "message", externalThreadId: "thr_new", outboxId: "followup", idempotencyKey: "followup" };
  observed.commands = [followup];
  assert.notEqual((await run("sync-now")).exitCode, 0);
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 1);
  assert.equal(observed.reports.at(-1)?.outboxId, followup.outboxId);
});

for (const deferred of [false, true]) {
  test(`recovers an older follow-up marker after a lost ack${deferred ? " and deferred setup" : ""}`, async t => {
    const { observed, fetcher } = await contextMock(t);
    const { harness, cli, run, finish, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    harness.sdk.stub("threads.send", ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      const [text, marker] = input;
      assert.equal(marker.type, "text");
      const prefix = deferred ? [{ type: "text" as const, text: "Private setup", mentions: [] }] : [];
      const request = requestTurn(threadId, [...prefix, text, { type: "text", text: marker.text, mentions: [] }]);
      acceptTurn(threadId, request);
      finishTurn(threadId, request, "The approved parser check passed.");
      throw new Error("BB's send receipt was lost.");
    });
    observed.commands = [{ ...start, kind: "message", externalThreadId: "thr_new", text: "Check the parser again.",
      outboxId: "older-marker", idempotencyKey: "older-marker" }];
    assert.notEqual((await run("sync-now")).exitCode, 0);
    await cli("sync-now");
    assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 1);
    assert.deepEqual(observed.attempts.slice(-2).map(report => [report.status, report.summary]), [
      ["running", undefined], ["done", deferred ? undefined : "The approved parser check passed."],
    ]);
  });
}

test("reconciles an archived completion that occurred while the plugin was unloaded", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { reload, cli, finish, threads, texts } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  await reload();
  const thread = { ...threads.get("thr_new")!, status: "idle" as const, archivedAt: 1796150000001 };
  threads.set(thread.id, thread);
  texts.set(thread.id, "Archived after completion.");
  observed.commands = [];
  assert.equal(observed.posts.length, 0);
  await cli("sync-now");
  assert.equal(observed.posts.at(-1)?.summary, "Archived after completion.");
});

test("reconciles restored project sharing and retries a transient event inventory failure", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads, texts, fixtureState } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  observed.commands = [];
  const thread = { ...threads.get("thr_new")!, status: "idle" as const };
  threads.set(thread.id, thread);
  texts.set(thread.id, "Ready after restoring sharing.");
  await cli("config", "--allowed-repos", "proj_other");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: texts.get(thread.id)! });
  assert.equal(observed.posts.length, 0);
  await cli("config", "--allowed-repos", "proj_test");
  threads.set(thread.id, { ...thread, status: "active" });
  await cli("sync-now");
  threads.set(thread.id, thread);
  fixtureState.unavailableProjects = true;
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: texts.get(thread.id)! });
  fixtureState.unavailableProjects = false;
  await cli("sync-now");
  assert.equal(observed.posts.at(-1)?.summary, "Ready after restoring sharing.");
});

test("restores an outstanding start acknowledgement after project sharing resumes", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { cli, run, finish, fixtureState } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  observed.invalidReport = true;
  assert.notEqual((await run("sync-now")).exitCode, 0);
  assert.equal(fixtureState.spawnCount, 1);
  await cli("config", "--allowed-repos", "proj_other");
  observed.commands = [];
  observed.invalidReport = false;
  await cli("sync-now");
  assert.equal(observed.reports.length, 0);
  await cli("config", "--allowed-repos", "proj_test");
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  assert.deepEqual(observed.reports[0], fixture.report);
  assert.equal(fixtureState.spawnCount, 1);
});

test("reports an opened PR changing after reload and reaching its terminal state", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, reload, cli, finish, threads, texts } = fake(t, fetcher);
  const url = "https://github.com/example/test/pull/94";
  const pr = { url, state: "draft" };
  const snapshot = () => ({ env_pr: { outcome: "available", pullRequest: pr } });
  harness.sdk.stub("plugins.callRpc", snapshot);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  observed.commands = [];
  const thread = { ...threads.get("thr_new")!, environmentId: "env_pr", status: "idle" as const };
  threads.set(thread.id, thread);
  texts.set(thread.id, "Tests passed.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Tests passed." });
  pr.state = "open";
  const replacement = await reload();
  replacement.sdk.stub("plugins.callRpc", snapshot);
  await cli("sync-now");
  assert.deepEqual(observed.posts.map(post => post.prState), ["draft", "open"]);
  assert.equal(replacement.inspection.sdk.callsTo("threads.output").length, 0);
  pr.state = "merged";
  await cli("sync-now");
  assert.equal(observed.posts.at(-1)?.prState, "merged");
  assert.equal(observed.posts.at(-1)?.status, "done");
  await cli("sync-now");
  assert.deepEqual(observed.posts.map(post => post.prState), ["draft", "open", "merged"]);
});

test("retries a start whose preflight failed before submitting a spawn to BB", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, run, finish, fixtureState } = fake(t, fetcher);
  let ready = false;
  harness.sdk.stub("projects.branches", async () => {
    if (!ready) throw Object.assign(new Error("Synthetic check timeout."), { code: "command_timeout" });
    return { defaultWorktreeBaseBranch: "main" };
  });
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  const result = await run("sync-now");
  assert.notEqual(result.exitCode, 0);
  assert.match(result.stderr ?? "", /timed out checking the project checkout/);
  assert.equal(fixtureState.spawnCount, 0);
  ready = true;
  await cli("sync-now");
  assert.equal(fixtureState.spawnCount, 1);
  assert.deepEqual(observed.reports[0], fixture.report);
});

test("uses the admitted thread ID if a lost spawn reply is followed by deletion", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { cli, run, finish, fixtureState, threads } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  fixtureState.spawnReplyLost = true;
  assert.notEqual((await run("sync-now")).exitCode, 0);
  assert.ok(threads.delete("thr_new"));
  fixtureState.spawnReplyLost = false;
  await cli("sync-now");
  assert.equal(fixtureState.spawnCount, 1);
  assert.deepEqual(observed.reports[0], { ...fixture.report, status: "failed" });
});

test("retries a lost stop on the same turn after a steer and preserves later turns", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, run, finish, threads } = fake(t, fetcher);
  let startedAt = 10;
  let requestedAt = 11;
  const readTurn = (request: Parameters<Sdk["threads"]["events"]["list"]>[0]) =>
    [{ seq: request.types?.includes("turn/started") ? startedAt : requestedAt }];
  harness.sdk.stub("threads.events.list", readTurn);
  let attempts = 0;
  let reachable = false;
  harness.sdk.stub("threads.stop", () => {
    attempts++;
    if (!reachable) throw new Error("Request did not reach BB.");
    return { ok: true };
  });
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const cancel = { ...start, outboxId: "cancel-replay", idempotencyKey: "cancel-replay", kind: "cancel", externalThreadId: "thr_new" };
  observed.commands = [cancel];
  assert.equal((await run("sync-now")).exitCode, 1);
  threads.set("thr_new", { ...threads.get("thr_new")!, updatedAt: 17 });
  requestedAt = 12;
  reachable = true;
  await cli("sync-now");
  assert.equal(attempts, 2);
  assert.equal(observed.reports.at(-1)?.status, "cancelled");

  observed.commands = [{ ...cancel, outboxId: "cancel-next", idempotencyKey: "cancel-next" }];
  reachable = false;
  assert.equal((await run("sync-now")).exitCode, 1);
  startedAt = 20;
  await cli("sync-now");
  assert.equal(attempts, 3);
  assert.equal(observed.reports.at(-1)?.status, "failed");
});

test("admission rejects a delayed first spawn once a retry claims the command", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, run, finish } = fake(t, fetcher);
  let delayed: Parameters<Sdk["threads"]["spawn"]>[0]["pluginSubmission"];
  let attempts = 0;
  const hostThread = makeThreadResponse({ id: "thr_new", projectId: project.id, status: "active" });
  harness.sdk.stub("threads.spawn", async (input: Parameters<Sdk["threads"]["spawn"]>[0]) => {
    if (++attempts === 1) {
      delayed = input.pluginSubmission;
      throw new Error("A spawn response timed out before dispatch.");
    }
    const hook = harness.registrations.hooks["message.dispatch"];
    assert.ok(hook);
    const stale = await hook(makeMessageDispatchHookContext({ thread: { id: "thr_stale" }, experimental_submission: delayed }));
    assert.equal(stale.action, "reject");
    const fresh = await hook(makeMessageDispatchHookContext({ thread: hostThread, experimental_submission: input.pluginSubmission }));
    assert.equal(fresh.action, "proceed");
    return hostThread;
  });
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  assert.equal((await run("sync-now")).exitCode, 1);
  await cli("sync-now");
  assert.equal(attempts, 2);
  assert.deepEqual(observed.reports[0], fixture.report);
});

test("keeps an actionable permanent report refusal through later successful reports in the same sync", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { cli, run, finish } = fake(t, fetcher);
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start, { ...start, outboxId: "following-receipt" }];
  observed.reportRefusal = { ...fixture.refusals.stale, content: [{ type: "text", text: "The request is stale." }] };
  const result = await run("sync-now");
  assert.equal(result.exitCode, 1);
  assert.match(result.stderr ?? "", /The original conversation is no longer available to this runner/);
  assert.equal(observed.reports.at(-1)?.outboxId, "following-receipt");
  observed.commands = [];
  await cli("sync-now");
  assert.equal(observed.attempts.filter(report => report.outboxId === start.outboxId).length, 1);
});

test("retries disconnected reports and drops invalid ones by their structured codes", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  observed.commands = [];
  const thread = threads.get("thr_new")!;
  const emit = harness.behavior.emitThreadEvent;
  const ask = (id: string) => emit("interaction.pending", {
    thread, interaction: { id, threadId: thread.id, turnId: "start", createdAt: 0, resolvedAt: null,
      statusReason: null, resolution: null, status: "pending", origin: { kind: "plugin", pluginId: "form", rendererId: "form" },
      payload: { kind: "plugin", title: "Input needed", data: null } },
  });
  observed.reportRefusal = { ...fixture.refusals.disconnected, content: fixture.refusals.stale.content };
  await ask("Which branch should I use?");
  assert.match(JSON.parse(await cli("status")).lastError, /Reconnect the coding runner/);
  await cli("sync-now");
  assert.deepEqual(observed.attempts.at(-1), observed.attempts.at(-2));
  observed.reportRefusal = fixture.refusals.invalid;
  await ask("Which fix should I use?");
  assert.match(JSON.parse(await cli("status")).lastError, /Supply a reportId for a task update without an outboxId/);
  const fieldDiagnostic = "Check reportId. String must contain at most 256 character(s)";
  observed.reportRefusal = { ...fixture.refusals.invalid, content: [{ type: "text", text: fieldDiagnostic }] };
  await ask("Which checks should I run?");
  assert.equal(JSON.parse(await cli("status")).lastError, fieldDiagnostic);
  observed.reportRefusal = { ...fixture.refusals.invalid, content: [{ type: "text", text: `Check reportId. ${firstAccess}` }] };
  await ask("Which build should I use?");
  assert.equal(JSON.parse(await cli("status")).lastError, "Context rejected invalid runner input.");
  observed.reportRefusal = { isError: true, content: fixture.refusals.stale.content };
  await emit("thread.failed", { thread, error: "Synthetic failure" });
  assert.match(JSON.parse(await cli("status")).lastError, /The original conversation is no longer available/);
  const attempts = observed.attempts.length;
  await cli("sync-now");
  assert.equal(observed.attempts.length, attempts);
});

test("runs the Context brief after reloading with only an unadmitted BB row", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, reload, cli, run, finish, threads } = fake(t, fetcher);
  const pending = makeThreadResponse({ id: "thr_pending", projectId: project.id, status: "pending",
    originPluginId: "bb-plugin-context-runner" });
  const active = makeThreadResponse({ id: "thr_new", projectId: project.id, status: "active" });
  let storedMetadata: Parameters<Sdk["threads"]["spawn"]>[0]["pluginMetadata"];
  harness.sdk.stub("threads.spawn", async (input: Parameters<Sdk["threads"]["spawn"]>[0]) => {
    storedMetadata = input.pluginMetadata;
    threads.set(pending.id, pending);
    throw new Error("BB persisted the pending row, then stopped before admission.");
  });
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  assert.equal((await run("sync-now")).exitCode, 1);
  assert.equal(observed.attempts.length, 0);

  const restarted = await reload();
  restarted.sdk.stub("threads.experimental_listPluginMetadata", () =>
    ({ threads: [{ threadId: pending.id, metadata: storedMetadata }] }));
  restarted.sdk.stub("threads.childSummary", () => ({ nonDeletedChildCount: 0, unarchivedDescendantCount: 0 }));
  restarted.sdk.stub("threads.archive", ({ threadId }: Parameters<Sdk["threads"]["archive"]>[0]) => {
    assert.equal(threadId, pending.id);
    threads.set(pending.id, { ...pending, archivedAt: Date.now() });
    return { archivedCount: 1 };
  });
  const queuedBriefs: string[] = [];
  restarted.sdk.stub("threads.spawn", async (input: Parameters<Sdk["threads"]["spawn"]>[0]) => {
    assert.match(input.prompt ?? "", /Context Huddle: https:\/\/staging\.context\.build\/work\/example/);
    assert.match(input.prompt ?? "", /Requested by: Test Author/);
    const hook = restarted.registrations.hooks["message.dispatch"];
    assert.ok(hook);
    const result = await hook(makeMessageDispatchHookContext({ thread: active, experimental_submission: input.pluginSubmission }));
    assert.equal(result.action, "proceed");
    queuedBriefs.push(input.prompt ?? "");
    threads.set(active.id, active);
    return active;
  });
  await cli("sync-now");
  assert.deepEqual(queuedBriefs.map(brief => brief.split("\n").slice(-3)), [
    ["Update the parser.", "", "End your final reply with what you checked, where, and what you did not check."],
  ]);
  assert.ok(threads.get(pending.id)?.archivedAt);
  assert.equal(restarted.inspection.sdk.callsTo("threads.spawn").length, 1);
  assert.deepEqual(observed.reports[0], fixture.report);
});

test("acknowledges a replay of a delivered follow-up without reading BB's event history", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish } = fake(t, fetcher);
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const message = { ...start, outboxId: "sent", idempotencyKey: "sent", kind: "message", externalThreadId: "thr_new" };
  observed.commands = [message];
  await cli("sync-now");
  harness.sdk.stub("threads.events.list", () => { throw new Error("BB event history is unavailable."); });
  observed.commands = [{ ...message, outboxId: "receipt-alias" }];
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 1);
  assert.equal(observed.reports.at(-1)?.outboxId, "receipt-alias");
});

test("upgrades the saved staging grant and shares idle threads by project ID without reauthorizing", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.strictLegacy = true;
  const other = { ...project, id: "proj_other" };
  const host = fake(t, fetcher, { extraProjects: [other] });
  for (let i = 0; i < 210; i++) {
    const id = `thr_filler_${i}`;
    host.threads.set(id, makeThreadResponse({ id, projectId: project.id, status: "idle", title: `Thread ${i}` }));
  }
  const visible = makeThreadResponse({ id: "thr_context_mobile", projectId: project.id, status: "idle", title: "Context Mobile" });
  const disabled = makeThreadResponse({ ...visible, id: "thr_do_not_share", projectId: other.id, title: "Private Context Mobile" });
  host.threads.set(visible.id, visible);
  host.threads.set(disabled.id, disabled);
  await connect(host);
  await host.cli("sync-now");
  const secrets = new Secrets(host.dataDir, "bb-plugin-context-runner");
  const saved = await secrets.read("credentials");
  assert.equal((observed.syncs[0].openThreads as object[]).length, 50);
  assert.equal(observed.grants.length, 1);
  observed.strictLegacy = false;
  observed.disabledTargetIds = [other.id];
  observed.directoryRequest = { id: "search-1", query: "context MOBILE" };
  await host.reload();
  await host.cli("sync-now"); // Learn the server's upgraded wire and target policy.
  await host.reload();        // The policy and queued directory request survive unloading.
  await host.cli("sync-now");
  const sync = observed.syncs.at(-1)!;
  assert.equal((sync.openThreads as object[]).length, 200);
  assert.deepEqual((sync.openThreads as { targetId: string; status: string }[])[150],
    { externalThreadId: "thr_filler_149", title: "Thread 149", targetId: project.id, targetName: project.name,
      url: "https://example.getbb.app/?thread=thr_filler_149", status: "idle", updatedAt: 0 });
  assert.doesNotMatch(JSON.stringify(sync), /Private Context Mobile|thr_do_not_share/);
  assert.deepEqual(sync.threadDirectoryPage, { id: "search-1", threads: [
    { externalThreadId: visible.id, title: visible.title, targetId: project.id, targetName: project.name,
      url: "https://example.getbb.app/?thread=thr_context_mobile", status: "idle", updatedAt: visible.updatedAt },
  ] });
  assert.equal((await host.cli("status")).includes(runnerUrl), true);
  assert.equal(await secrets.read("credentials"), saved);
  assert.equal(observed.grants.length, 1);
  assert.equal(observed.revoked.length, 0);
  observed.directoryRequest = undefined;
  const start = fixture.commands.commands[0];
  observed.commands = [{ ...start, kind: "message", externalThreadId: visible.id, outboxId: "mobile", idempotencyKey: "mobile" }];
  await host.reload();
  await host.cli("sync-now");
  assert.equal(observed.reports.at(-1)?.externalThreadId, visible.id);

  // Rollback to a strict v1 server keeps the saved grant and known title exclusions.
  observed.commands = [];
  observed.strictLegacy = true;
  observed.disabledTargetIds = undefined;
  await host.cli("sync-now");
  assert.equal((observed.syncs.at(-1)?.openThreads as object[]).length, 50);
  assert.doesNotMatch(JSON.stringify(observed.syncs.at(-1)), /thr_do_not_share|targetId/);
  assert.equal(await secrets.read("credentials"), saved);
});

test("replies to a paged approved follow-up with the task and command from its conversation", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  observed.directoryRequest = { id: "browse" };
  const { harness, cli, finish, threads, lastRequest, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  await cli("sync-now");
  for (let i = 0; i < 120; i++) {
    const id = `thr_directory_${i}`;
    threads.set(id, makeThreadResponse({ id, projectId: project.id, status: "idle", title: id }));
  }
  await cli("sync-now");
  const page = observed.syncs.at(-1)?.threadDirectoryPage as { id: string; threads: { externalThreadId: string }[]; nextOffset: number };
  assert.equal(page.id, "browse");
  assert.equal(page.threads.length, 50);
  assert.equal(page.nextOffset, 50);
  observed.directoryRequest = { id: "browse-next", offset: page.nextOffset };
  await cli("sync-now");
  await cli("sync-now");
  const next = observed.syncs.at(-1)?.threadDirectoryPage as typeof page;
  assert.equal(next.threads[0].externalThreadId, "thr_directory_49");
  assert.equal(next.nextOffset, 100);
  const thread = threads.get(next.threads[0].externalThreadId)!;
  const start = fixture.commands.commands[0];
  const followUp = { ...start, kind: "message", externalThreadId: thread.id, outboxId: "conversation-1", idempotencyKey: "conversation-1" };
  const emit = harness.behavior.emitThreadEvent;
  observed.directoryRequest = undefined;
  observed.commands = [followUp];
  await cli("sync-now");
  finishTurn(thread.id, lastRequest(), "The first Context conversation's answer.");
  await emit("thread.idle", { thread, lastAssistantText: "Later unrelated text" });
  assert.equal(observed.posts.at(-1)?.summary, "The first Context conversation's answer.");
  assert.equal(observed.posts.at(-1)?.outboxId, followUp.outboxId);
  const nextCommand = { ...followUp, taskId: "other-task", outboxId: "conversation-2", idempotencyKey: "conversation-2" };
  observed.commands = [nextCommand];
  await cli("sync-now");
  finishTurn(thread.id, lastRequest(), "The second Context conversation's answer.");
  await emit("thread.idle", { thread, lastAssistantText: "Later unrelated text" });
  assert.equal(observed.posts.at(-1)?.summary, "The second Context conversation's answer.");
  assert.equal(observed.posts.at(-1)?.taskId, nextCommand.taskId);
  assert.equal(observed.posts.at(-1)?.outboxId, nextCommand.outboxId);
});

test("reports idle prose as idle and uses only real BB interaction text as a question", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, cli, finish, threads } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const emit = harness.behavior.emitThreadEvent;
  await emit("interaction.pending", {
    thread,
    interaction: {
      id: "question", threadId: thread.id, turnId: "start", createdAt: 0, resolvedAt: null,
      statusReason: null, resolution: null, status: "pending", providerId: "provider", providerRequestId: "real-request",
      providerThreadId: "provider-thread", payload: { kind: "user_question", questions: [
        { id: "branch", prompt: "Which branch should I use", allowFreeText: true, multiSelect: false },
      ] },
    },
  });
  assert.equal(observed.posts.at(-1)?.status, "waiting_for_input");
  assert.equal(observed.posts.at(-1)?.question, "Which branch should I use");
  await emit("thread.idle", { thread, lastAssistantText: "Could this be simpler?" });
  assert.equal(observed.posts.at(-1)?.status, "idle");
  assert.equal(observed.posts.at(-1)?.question, undefined);
  assert.equal(observed.posts.at(-1)?.summary, "Could this be simpler?");
  await emit("thread.failed", { thread, error: "Checkout failed: No space left on device" });
  assert.equal(observed.posts.at(-1)?.status, "failed");
  assert.equal(observed.posts.at(-1)?.summary, "No space left on device.");
});

test("pauses queued reports and subsequent title uploads for a server-disabled project", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, cli, finish, run, threads } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  observed.invalidReport = true;
  assert.equal((await run("sync-now")).exitCode, 1);
  const firstAttempt = observed.attempts.length;
  observed.commands = [];
  observed.invalidReport = false;
  observed.disabledTargetIds = [project.id];
  const policyChecks = observed.policyChecks.length;
  await cli("sync-now");
  assert.equal(observed.policyChecks.length, policyChecks + 1);
  assert.equal(observed.policyChecks.at(-1)?.claimLimit, 0);
  assert.equal(observed.policyChecks.at(-1)?.openThreads, undefined);
  const thread = threads.get("thr_new")!;
  await harness.behavior.emitThreadEvent("thread.failed", { thread, error: "Do not share this error." });
  assert.equal(observed.attempts.length, firstAttempt);
  assert.deepEqual(observed.syncs.at(-1)?.openThreads, []);
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, [{ id: project.id, name: project.name }]);
  observed.disabledTargetIds = [];
  await cli("sync-now");
  assert.equal(observed.reports[0]?.externalThreadId, thread.id);
});

test("reads the original PR on its BB host when the environment switches branches", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const url = "https://github.com/example/test/pull/195";
  let linked = { url, state: "open" };
  const { harness, cli, finish, threads, lastRequest, finishTurn } = fake(t, fetcher, {
    hostRpc: call => {
      assert.equal(call.method, "pullRequestState");
      assert.equal(call.hostId, "host_pr");
      assert.deepEqual(call.input, { url });
      return { kind: "available", state: "closed" };
    },
  });
  harness.sdk.stub("plugins.callRpc", () => ({ env_shared: { outcome: "available", pullRequest: linked } }));
  harness.sdk.stub("environments.get", async () => ({ hostId: "host_pr" }));
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const thread = { ...threads.get("thr_new")!, environmentId: "env_shared", status: "idle" as const };
  threads.set(thread.id, thread);
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "The PR is open." });
  assert.equal(observed.posts.at(-1)?.status, "pr_opened");
  const other = { ...start, kind: "message", taskId: "other-pr-conversation", externalThreadId: thread.id,
    outboxId: "other-command", idempotencyKey: "other-command" };
  observed.commands = [other];
  await cli("sync-now");
  finishTurn(thread.id, lastRequest(), `The second request uses the same PR ${url}`);
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: null });
  assert.equal(observed.posts.at(-1)?.taskId, other.taskId);
  linked = { ...linked, url: "https://github.com/example/test/pull/196" };
  observed.commands = [];
  await cli("sync-now");
  const closed = observed.posts.filter(report => report.prState === "closed");
  assert.deepEqual(new Set(closed.map(report => report.outboxId)), new Set([start.outboxId, other.outboxId]));
  assert.equal(harness.inspection.experimental_hostRpcCalls.length, 1);
  assert.equal(JSON.parse(await cli("status")).trackedThreads, 1);
});

test("keeps the newer linked PR state when its environment changes branches again", async t => {
  const { observed, fetcher } = await contextMock(t);
  const original = "https://github.com/example/test/pull/195";
  const other = "https://github.com/example/test/pull/196";
  const { harness, cli, finish, threads } = fake(t, fetcher, {
    hostRpc: () => ({ kind: "available", state: "draft" }),
  });
  let linked = { url: original, state: "draft" };
  harness.sdk.stub("plugins.callRpc", () => ({ env_pr: { outcome: "available", pullRequest: linked } }));
  harness.sdk.stub("environments.get", async () => ({ hostId: "host_pr" }));
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = { ...threads.get("thr_new")!, environmentId: "env_pr", status: "idle" as const };
  threads.set(thread.id, thread);
  observed.commands = [];
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "PR drafted." });
  linked = { url: other, state: "open" };
  await cli("sync-now");
  linked = { url: original, state: "open" };
  await cli("sync-now");
  linked = { url: other, state: "open" };
  await cli("sync-now");
  assert.equal(harness.inspection.experimental_hostRpcCalls.length, 1);
  assert.deepEqual(observed.posts.map(report => report.prState), ["draft", "open"]);
});

test("reports a host lookup timeout before GitHub CLI starts", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, run, finish, threads } = fake(t, fetcher);
  const original = "https://github.com/example/test/pull/195";
  let url = original;
  harness.sdk.stub("plugins.callRpc", () => ({ env_pr: { outcome: "available", pullRequest: { url, state: "open" } } }));
  harness.sdk.stub("environments.get", async () => { throw new DOMException("Host did not respond", "TimeoutError"); });
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = { ...threads.get("thr_new")!, environmentId: "env_pr", status: "idle" as const };
  threads.set(thread.id, thread);
  observed.commands = [];
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "PR opened." });
  url = "https://github.com/example/test/pull/196";
  assert.match((await run("sync-now")).stderr ?? "", /BB timed out checking the original pull request/);
  assert.equal(harness.inspection.experimental_hostRpcCalls.length, 0);
  assert.match((await run("sync-now")).stderr ?? "", /BB timed out checking the original pull request/);
  assert.equal(harness.inspection.sdk.callsTo("environments.get").length, 1);
});

test("redacts credentials from a definitive BB dispatch refusal after admission", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, cli, finish } = fake(t, fetcher);
  const hook = harness.registrations.hooks["message.dispatch"];
  assert.ok(hook);
  harness.sdk.stub("threads.spawn", async (input: Parameters<Sdk["threads"]["spawn"]>[0]) => {
    const context = makeMessageDispatchHookContext({ thread: { id: "thr_pending" }, experimental_submission: input.pluginSubmission });
    assert.equal((await hook(context)).action, "proceed");
    throw Object.assign(new Error("This project blocks new tasks.\nCookie: sid=private-cookie\nclient_id=private-client"), { code: "dispatch_rejected" });
  });
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "failed");
  assert.equal(observed.reports.at(-1)?.externalThreadId, undefined);
  assert.match(String(observed.reports.at(-1)?.summary), /A BB dispatch policy rejected this command/);
  assert.doesNotMatch(JSON.stringify(observed.reports), /private-cookie|private-client/);
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.spawn").length, 1);
});

test("allows strict v1 to retry a refused start and retains the original grant", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { cli, run, finish, fixtureState } = fake(t, fetcher);
  await connect({ cli, finish });
  fixtureState.providerUnavailable = true;
  observed.commands = fixture.commands.commands;
  assert.match((await run("sync-now")).stderr ?? "", /provider is unavailable/);
  assert.equal(observed.reports.length, 0);
  fixtureState.providerUnavailable = false;
  await cli("sync-now");
  assert.deepEqual(observed.reports[0], fixture.report);
  assert.equal(observed.grants.length, 1);
});

test("answers a directory request from a server that does not send target policy", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.directoryRequest = { id: "independent-directory", query: "Existing work" };
  const host = fake(t, fetcher);
  await connect(host);
  await host.cli("sync-now");
  const sent = observed.syncs.at(-1)!;
  assert.deepEqual(sent.openThreads, fixture.sync.openThreads);
  const page = sent.threadDirectoryPage as { threads: { targetId: string }[] };
  assert.equal(page.threads[0].targetId, project.id);
});

test("checks the latest target policy before reporting a BB event between polls", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, cli, finish, threads } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const attempts = observed.attempts.length;
  observed.disabledTargetIds = [project.id];
  await harness.behavior.emitThreadEvent("thread.failed", {
    thread: threads.get("thr_new")!, error: "Connection refused while accessing a private client workspace.",
  });
  assert.equal(observed.attempts.length, attempts);
});

test("reports a later BB completion after an earlier idle event", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const emit = harness.behavior.emitThreadEvent;
  await emit("thread.idle", { thread, lastAssistantText: "Waiting for the provider." });
  finishTurn(thread.id, "resumed-turn", "The checks passed.");
  await emit("thread.idle", { thread, lastAssistantText: "The checks passed." });
  assert.deepEqual(observed.posts.map(report => [report.status, report.summary]), [
    ["idle", "Waiting for the provider."], ["done", "The checks passed."],
  ]);
});

test("keeps an uncompleted idle task bound to its conversation", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, cli, run, finish, threads, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const thread = { ...threads.get("thr_new")!, status: "idle" as const };
  threads.set(thread.id, thread);
  const emit = harness.behavior.emitThreadEvent;
  await emit("thread.idle", { thread, lastAssistantText: null });
  observed.commands = [{ ...start, kind: "message", taskId: "another-task", externalThreadId: thread.id,
    outboxId: "another-command", idempotencyKey: "another-command" }];
  assert.match((await run("sync-now")).stderr ?? "", /another conversation still needs this BB thread/);
  assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 0);
  finishTurn(thread.id, "original", "The original work is finished.");
  await emit("thread.idle", { thread, lastAssistantText: "The original work is finished." });
  assert.equal(observed.posts.at(-1)?.taskId, start.taskId);
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 1);
});

test("preserves queued terminal reports across an endpoint rollback", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  observed.invalidReport = true;
  finishTurn(thread.id, "start", "Tests passed.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Tests passed." });
  const queued = observed.attempts.at(-1)!;
  assert.equal(queued.outboxId, fixture.commands.commands[0].outboxId);
  observed.strictLegacy = true;
  observed.disabledTargetIds = undefined;
  observed.invalidReport = false;
  observed.commands = [];
  await cli("sync-now");
  const { outboxId: _unsupported, ...expected } = queued;
  assert.deepEqual(observed.reports.at(-1), expected);
  assert.equal(observed.policyChecks.at(-1)?.openThreads, undefined);
});

test("retains the live terminal category over a prior error in the same BB turn", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  const { harness, cli, threads, failTurn, lastRequest } = host;
  await connect(host);
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id,
    outboxId: "conflicting-categories", idempotencyKey: "conflicting-categories" }];
  await cli("sync-now");
  failTurn(thread.id, lastRequest());
  await harness.behavior.emitThreadEvent("turn.failed", makeTurnFailedEvent({
    threadId: thread.id, requestId: lastRequest(), errorInfo: { category: "unauthorized", httpStatusCode: null, providerCode: null },
  }));
  assert.equal(observed.posts.at(-1)?.summary, "The coding provider needs you to sign in again in BB.");
});

test("negotiates target policy from the next MCP tools page before uploading any titles", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.paginateTools = true;
  observed.disabledTargetIds = [project.id];
  const host = fake(t, fetcher);
  await connect(host);
  await host.cli("sync-now");
  assert.equal(observed.policyChecks.length, 1);
  assert.deepEqual(observed.syncs[0]?.openThreads, []);
});

test("uses the originating command when a legacy report retries after an endpoint upgrade", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  observed.invalidReport = true;
  finishTurn(thread.id, "start", "Tests passed.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Tests passed." });
  const queued = observed.attempts.at(-1)!;
  assert.equal(queued.outboxId, undefined);
  observed.disabledTargetIds = [];
  observed.invalidReport = false;
  observed.commands = [];
  await cli("sync-now");
  assert.deepEqual(observed.reports.at(-1), { ...queued, outboxId: fixture.commands.commands[0].outboxId });
});

test("a queued legacy report keeps its fallback after a new command takes over the task", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, run, finish, threads, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  observed.invalidReport = true;
  finishTurn(thread.id, "start", "The original checks passed.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "The original checks passed." });
  const pending = observed.attempts.at(-1)!;
  observed.disabledTargetIds = [];
  observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, outboxId: "reopen", idempotencyKey: "reopen" }];
  assert.notEqual((await run("sync-now")).exitCode, 0);
  assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 1);
  observed.invalidReport = false;
  observed.commands = [];
  observed.reportRefusal = { isError: true, structuredContent: { code: "runner_task_unavailable" } };
  await cli("sync-now");
  assert.ok(observed.reports.some(report => report.reportId === pending.reportId && report.outboxId === undefined));
  assert.ok(observed.reports.some(report => report.outboxId === "reopen"));
});

test("host entry reads the exact PR and distinguishes unavailable GitHub CLI", async t => {
  const directory = mkdtempSync(join(tmpdir(), "context-pr-host-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await mkdir(join(directory, "empty"));
  const signedOut = join(directory, "signed-out");
  await mkdir(signedOut);
  await writeFile(join(signedOut, "gh"), "#!/bin/sh\nexit 4\n", { mode: 0o700 });
  const url = "https://github.com/example/test/pull/195";
  await writeFile(join(directory, "gh"), `#!/bin/sh
test "$*" = "pr view ${url} --json state,isDraft" || exit 1
printf '%s' '{"state":"CLOSED","isDraft":false}'
`, { mode: 0o700 });
  const host = new URL("../host.ts", import.meta.url);
  const script = `import host from "${host.href}";
    const result = await host.handlers.pullRequestState({ url: "${url}" }, { signal: new AbortController().signal });
    process.stdout.write(JSON.stringify(result));`;
  const lookup = (path: string) => JSON.parse(execFileSync(process.execPath,
    ["--experimental-transform-types", "--disable-warning=ExperimentalWarning", "--input-type=module", "-e", script],
    { env: { ...process.env, PATH: path }, encoding: "utf8" }));
  assert.deepEqual(lookup(directory), { kind: "available", state: "closed" });
  assert.deepEqual(lookup(join(directory, "empty")), { kind: "missing_cli" });
  assert.deepEqual(lookup(signedOut), { kind: "auth_required" });
});

test("finds an approved follow-up and its reply beyond the first pages of busy BB history", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  const { harness, cli, threads, records, requestTurn, acceptTurn, finishTurn } = host;
  await connect(host);
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const unrelated = [{ type: "text" as const, text: "Private input", mentions: [] }];
  harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
    for (let i = 0; i < 108; i++) requestTurn(threadId, unrelated);
    const request = requestTurn(threadId, input);
    acceptTurn(threadId, request);
    const before = records.length;
    finishTurn(threadId, request, "Only the approved answer goes to Context.");
    const [answer, completed] = records.splice(before);
    records.push(answer);
    for (let i = 0; i < 105; i++) {
      records.push({ ...answer, seq: records.at(-1)!.seq + 1, scope: { kind: "turn", turnId: "unrelated" } });
    }
    records.push({ ...completed, seq: records.at(-1)!.seq + 1 });
    return { ok: true, delivery: "sent" };
  });
  observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, outboxId: "busy", idempotencyKey: "busy" }];
  await cli("sync-now");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Private latest reply" });
  assert.equal(observed.posts.at(-1)?.summary, "Only the approved answer goes to Context.");
  assert.equal(observed.posts.at(-1)?.status, "done");
  const scans = harness.inspection.sdk.callsTo("threads.events.list").map(([input]) => input as Parameters<Sdk["threads"]["events"]["list"]>[0]);
  assert.ok(scans.filter(scan => scan.order === "asc").length >= 2);
  assert.ok(scans.filter(scan => scan.order === "desc" && scan.types?.includes("item/completed")).length >= 2);
});

for (const refusal of ["runner_report_unavailable", "runner_access_withdrawn", "legacy-text", 422, 429] as const) {
  test(`handles report refusal ${refusal} and still sends the next update for the thread`, async t => {
    const { observed, fetcher } = await contextMock(t);
    const { harness, cli, run, finish, threads } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start, { ...start, outboxId: "next-ack" }];
    if (refusal === "legacy-text") {
      observed.reportRefusal = { isError: true, content: [{ type: "text", text: "Only an approved follow-up can reopen a finished coding task." }] };
    } else if (typeof refusal === "string") observed.reportRefusal = { isError: true, structuredContent: { code: refusal } };
    else observed.reportHttpStatus = refusal;
    const outcome = await run("sync-now");
    assert.equal(outcome.exitCode, refusal === 429 ? 0 : 1);
    if (refusal === "legacy-text") assert.match(outcome.stderr ?? "", /Only an approved follow-up can reopen/);
    observed.commands = [];
    await cli("sync-now");
    assert.equal(observed.attempts.filter(report => report.outboxId === start.outboxId).length, refusal === 429 ? 2 : 1);
    assert.equal(observed.reports.some(report => report.outboxId === "next-ack"), true);
    const thread = threads.get("thr_new")!;
    await harness.behavior.emitThreadEvent("thread.failed", { thread, error: "Cannot start the checkout: filesystem is read-only." });
    assert.equal(observed.posts.at(-1)?.summary, "Filesystem is read-only.");
  });
}

test("preserves summary and closing verification section alongside a PR link", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const prUrl = "https://github.com/example/test/pull/7447";
  const report = `### Outcome\nFixed in ${prUrl}.\n\n${"details ".repeat(1400)}\n\n### Staging verification\nWalked push delivery (HTTP 201). Not walked: mobile phone display.\nReady for review on staging.`;
  assert.ok(report.length > 7500);
  finishTurn(thread.id, "start", report);
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: report });
  const posted = observed.posts.at(-1);
  const summary = String(posted?.summary ?? "");
  assert.equal(posted?.status, "pr_opened");
  assert.equal(posted?.prUrl, prUrl);
  assert.ok(summary.length > 0 && summary.length <= 7500);
  assert.ok(summary.includes("### Outcome"));
  assert.ok(summary.includes("Walked push delivery (HTTP 201)"));
  assert.ok(summary.includes("Ready for review on staging."));
});

test("reports automated post-done and pr_opened continuations via client/turn/requested and legacy start, blocks mixed/human turns, preserves merged PR state, and deduplicates replays", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  const start = fixture.commands.commands[0];
  observed.commands = [start];
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const idle = { ...thread, status: "idle" as const };
  threads.set(thread.id, idle);
  const emit = harness.behavior.emitThreadEvent;
  const pushLegacyStart = (initiator: "user" | "system" | "agent") => {
    const seq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${seq}`, threadId: thread.id, seq, createdAt: Date.now(), scope: { kind: "thread" }, type: "client/turn/start",
      data: { direction: "outbound", initiator, source: "tell", request: { method: "turn/start", params: {} } },
    });
  };
  const prUrl = "https://github.com/example/test/pull/7447";
  finishTurn(thread.id, "start", `Opened ${prUrl}`);
  await emit("thread.idle", { thread: idle, lastAssistantText: `Opened ${prUrl}` });
  assert.equal(observed.posts.at(-1)?.status, "pr_opened");

  // F1: Modern BB automated continuation via client/turn/requested while PR is open reports the verification summary.
  const openReq = requestTurn(thread.id, [{ type: "text", text: "child check done", mentions: [] }], { initiator: "agent" });
  acceptTurn(thread.id, openReq, "pr-walk");
  finishTurn(thread.id, "pr-walk", "Checks green while PR is open.");
  await emit("thread.idle", { thread: idle, lastAssistantText: "Checks green while PR is open." });
  assert.equal(observed.posts.at(-1)?.status, "pr_opened");
  assert.equal(observed.posts.at(-1)?.summary, "Checks green while PR is open.");

  // Transition to done via merged PR using modern client/turn/requested.
  const mergeReq = requestTurn(thread.id, [{ type: "text", text: "merged", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, mergeReq, "merge-turn");
  finishTurn(thread.id, "merge-turn", `Merged ${prUrl}`);
  await emit("thread.idle", { thread: idle, lastAssistantText: `Merged ${prUrl}` });
  assert.equal(observed.posts.at(-1)?.status, "done");
  assert.equal(observed.posts.at(-1)?.prState, "merged");

  // F6: Re-delivering the exact same idle event after done must NOT send a duplicate addendum.
  const afterDoneCount = observed.posts.length;
  await emit("thread.idle", { thread: idle, lastAssistantText: `Merged ${prUrl}` });
  assert.equal(observed.posts.length, afterDoneCount);

  // F2: Legacy agent client/turn/start followed by a newer private human client/turn/requested MUST stay blocked.
  pushLegacyStart("agent");
  const humanReq = requestTurn(thread.id, [{ type: "text", text: "private question", mentions: [] }], { initiator: "user" });
  finishTurn(thread.id, "human-turn", "Private human BB side chat.");
  await emit("thread.idle", { thread: idle, lastAssistantText: "Private human BB side chat." });
  assert.equal(observed.posts.length, afterDoneCount);

  // F2 (mixed turn): Automated turn steered by a human request MUST fail closed.
  const sysReq = requestTurn(thread.id, [{ type: "text", text: "auto wake", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, sysReq, "mixed-turn");
  acceptTurn(thread.id, humanReq, "mixed-turn");
  finishTurn(thread.id, "mixed-turn", "Answer containing private steered context.");
  await emit("thread.idle", { thread: idle, lastAssistantText: "Answer containing private steered context." });
  assert.equal(observed.posts.length, afterDoneCount);

  // F1 + F5: Automated system continuation citing the merged PR URL without a merge verb posts addendum without downgrading prState to open.
  const walkReq = requestTurn(thread.id, [{ type: "text", text: "walk done", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, walkReq, "walk-turn");
  finishTurn(thread.id, "walk-turn", `Post-merge staging walk for ${prUrl} passed with zero residue.`);
  await emit("thread.idle", { thread: idle, lastAssistantText: `Post-merge staging walk for ${prUrl} passed with zero residue.` });
  assert.equal(observed.posts.length, afterDoneCount + 1);
  assert.equal(observed.posts.at(-1)?.status, "done");
  assert.equal(observed.posts.at(-1)?.prState, undefined);
  assert.equal(observed.posts.at(-1)?.summary, `Post-merge staging walk for ${prUrl} passed with zero residue.`);
});

test("F3 & F4: finishes done when background agent clears without new text and recovers missed post-done and pr_opened continuations on reload", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, reload, cli, finish, threads, texts, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = threads.get("thr_new")!;

  // F3: Turn finishes with 1 background agent active -> reports idle.
  const waiting = { ...thread, status: "idle" as const, activeBackgroundAgentCount: 1 };
  threads.set(thread.id, waiting);
  finishTurn(thread.id, "start", "Waiting on child verification lane.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread: waiting, lastAssistantText: "Waiting on child verification lane." });
  assert.equal(observed.posts.at(-1)?.status, "idle");

  // Background agent clears WITHOUT a new parent turn or text change -> MUST now report done!
  const cleared = { ...thread, status: "idle" as const, activeBackgroundAgentCount: 0 };
  threads.set(thread.id, cleared);
  await harness.behavior.emitThreadEvent("thread.idle", { thread: cleared, lastAssistantText: "Waiting on child verification lane." });
  assert.equal(observed.posts.at(-1)?.status, "done");
  assert.equal(observed.posts.at(-1)?.summary, "Waiting on child verification lane.");

  // F4: Runner reloads (simulating restart) after a post-done automated continuation completed while offline.
  const beforeReloadCount = observed.posts.length;
  const offlineReq = requestTurn(thread.id, [{ type: "text", text: "staging deploy done", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, offlineReq, "offline-walk");
  const missedText = "Recovered staging walk after runner restart.";
  finishTurn(thread.id, "offline-walk", missedText);
  texts.set(thread.id, missedText);
  observed.commands = [];
  await reload();
  await cli("sync-now");
  assert.equal(observed.posts.length, beforeReloadCount + 1);
  assert.equal(observed.posts.at(-1)?.status, "done");
  assert.equal(observed.posts.at(-1)?.summary, missedText);

  // Subsequent reload without any new turn must NOT re-post the recovered addendum.
  await reload();
  await cli("sync-now");
  assert.equal(observed.posts.length, beforeReloadCount + 1);
});

test("F4: recovers a missed automated continuation on an open-PR task after reload", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, reload, cli, finish, threads, texts, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const idle = { ...thread, status: "idle" as const };
  threads.set(thread.id, idle);
  const prUrl = "https://github.com/example/test/pull/7726";
  finishTurn(thread.id, "start", `Opened ${prUrl}`);
  await harness.behavior.emitThreadEvent("thread.idle", { thread: idle, lastAssistantText: `Opened ${prUrl}` });
  assert.equal(observed.posts.at(-1)?.status, "pr_opened");

  const req = requestTurn(thread.id, [{ type: "text", text: "ci green", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, req, "ci-check");
  const missedOpenPrNote = "All CI checks green while PR is open.";
  finishTurn(thread.id, "ci-check", missedOpenPrNote);
  texts.set(thread.id, missedOpenPrNote);
  observed.commands = [];
  await reload();
  await cli("sync-now");
  assert.equal(observed.posts.at(-1)?.status, "pr_opened");
  assert.equal(observed.posts.at(-1)?.summary, missedOpenPrNote);
});

test("keeps task idle while background agents are active and retries legacy 4000-char servers cleanly", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const waiting = { ...thread, status: "idle" as const, activeBackgroundAgentCount: 1 };
  threads.set(thread.id, waiting);
  finishTurn(thread.id, "start", "Waiting on child verification lane.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread: waiting, lastAssistantText: "Waiting on child verification lane." });
  assert.equal(observed.posts.at(-1)?.status, "idle");

  // Once background agents finish, report completes; if an older server rejects >4000 chars, retry bounded at 4000.
  const longText = `START_${"a".repeat(3000)}_${"b".repeat(3000)}_VERIFIED_TAIL`;
  const ready = { ...thread, status: "idle" as const, activeBackgroundAgentCount: 0 };
  threads.set(thread.id, ready);
  observed.reportRefusal = fixture.refusals.invalid;
  const finalReq = requestTurn(thread.id, [{ type: "text", text: "child done", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, finalReq, "final");
  finishTurn(thread.id, "final", longText);
  await harness.behavior.emitThreadEvent("thread.idle", { thread: ready, lastAssistantText: longText });
  const retriedSummary = String(observed.posts.at(-1)?.summary ?? "");
  assert.equal(observed.posts.at(-1)?.status, "done");
  assert.ok(retriedSummary.length > 0 && retriedSummary.length <= 4000);
  assert.ok(retriedSummary.startsWith("START_"));
  assert.ok(retriedSummary.endsWith("_VERIFIED_TAIL"));
});

test("F11 & F12: blocks thread-wide private text on empty system turn and blocks system retries of human turns", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, reload, cli, finish, threads, texts, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = { ...threads.get("thr_new")!, status: "idle" as const };
  threads.set(thread.id, thread);
  finishTurn(thread.id, "start", "Initial task done.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial task done." });
  assert.equal(observed.posts.at(-1)?.status, "done");
  const basePosts = observed.posts.length;

  // F11: Private human turn writes secret text; later system turn completes with NO assistant message of its own.
  const humanReq = requestTurn(thread.id, [{ type: "text", text: "private question", mentions: [] }], { initiator: "user" });
  acceptTurn(thread.id, humanReq, "human-turn");
  finishTurn(thread.id, "human-turn", "TOP_SECRET_PRIVATE_ANSWER");
  texts.set(thread.id, "TOP_SECRET_PRIVATE_ANSWER");
  const emptySysReq = requestTurn(thread.id, [{ type: "text", text: "empty system tick", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, emptySysReq, "empty-sys-turn");
  finishTurn(thread.id, "empty-sys-turn");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "TOP_SECRET_PRIVATE_ANSWER" });
  assert.equal(observed.posts.length, basePosts);

  // F12: System-initiated retry of a human request MUST also stay blocked.
  const retryReq = requestTurn(thread.id, [{ type: "text", text: "private question", mentions: [] }], {
    initiator: "system", retryOfRequestId: humanReq,
  });
  acceptTurn(thread.id, retryReq, "human-retry-turn");
  finishTurn(thread.id, "human-retry-turn", "TOP_SECRET_RETRIED_ANSWER");
  texts.set(thread.id, "TOP_SECRET_RETRIED_ANSWER");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "TOP_SECRET_RETRIED_ANSWER" });
  assert.equal(observed.posts.length, basePosts);

  // Reload recovery must also refuse both turns.
  observed.commands = [];
  await reload();
  await cli("sync-now");
  assert.equal(observed.posts.length, basePosts);
  assert.equal(records.some(r => r.type === "turn/completed"), true);

  // System retry of a genuine system request IS allowed.
  const rootSysReq = requestTurn(thread.id, [{ type: "text", text: "run staging walk", mentions: [] }], { initiator: "system" });
  const sysRetryReq = requestTurn(thread.id, [{ type: "text", text: "run staging walk", mentions: [] }], {
    initiator: "system", retryOfRequestId: rootSysReq,
  });
  acceptTurn(thread.id, sysRetryReq, "sys-retry-turn");
  finishTurn(thread.id, "sys-retry-turn", "Retried automated staging walk passed.");
  await reload();
  await cli("sync-now");
  assert.equal(observed.posts.length, basePosts + 1);
  assert.equal(observed.posts.at(-1)?.summary, "Retried automated staging walk passed.");
});

test("F13, F14, F15, F16, F17, F18: recovers multiple missed continuations across a human turn, promotes idle on periodic sync, protects legacy snapshot, bounds done recovery, isolates superseded PR tasks, and handles reopened PRs", async t => {
  // F16: Legacy connection must NOT advertise idle thread with active background agents as done.
  {
    const { observed, fetcher } = await contextMock(t);
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Background child still working.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Background child still working." });
    await cli("sync-now");
    const advertised = (observed.syncs.at(-1)?.openThreads as { externalThreadId: string; status: string }[] | undefined)
      ?.find(row => row.externalThreadId === thread.id);
    assert.equal(advertised?.status, "running");
  }

  // F15: Periodic sync (unchanged inventory) promotes idle -> done once activeBackgroundAgentCount clears to 0 without a new idle event.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, texts, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    texts.set(thread.id, "Parent done, waiting on child.");
    finishTurn(thread.id, "start", "Parent done, waiting on child.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Parent done, waiting on child." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    // Child finishes silently without emitting thread.idle. Next ordinary sync-now must promote idle -> done!
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "done");
    assert.equal(observed.posts.at(-1)?.summary, "Parent done, waiting on child.");
  }

  // F14 & F18: Multiple automated continuations offline + a private human turn after them + Reopened PR transition.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    const prUrl = "https://github.com/example/test/pull/7799";
    finishTurn(thread.id, "start", `Closed ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `Closed ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "done");
    assert.equal(observed.posts.at(-1)?.prState, "closed");
    const basePosts = observed.posts.length;

    // Two automated continuations finish while offline, then a private human turn finishes after them.
    const req1 = requestTurn(thread.id, [{ type: "text", text: "check 1", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, req1, "auto-1");
    finishTurn(thread.id, "auto-1", "Offline automated check 1 passed.");
    const req2 = requestTurn(thread.id, [{ type: "text", text: "reopen", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, req2, "auto-2");
    finishTurn(thread.id, "auto-2", `Reopened ${prUrl}`);
    const humanReq = requestTurn(thread.id, [{ type: "text", text: "human side chat", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, humanReq, "human-3");
    finishTurn(thread.id, "human-3", "PRIVATE_AFTER_AUTOMATED_CHECKS");

    observed.commands = [];
    await reload();
    await cli("sync-now");
    const recovered = observed.posts.slice(basePosts);
    assert.equal(recovered.length, 2);
    assert.equal(recovered[0]?.summary, "Offline automated check 1 passed.");
    assert.equal(recovered[1]?.summary, `Reopened ${prUrl}`);
    assert.equal(recovered[1]?.prState, "open");
    assert.equal(recovered.some(p => String(p.summary ?? "").includes("PRIVATE_AFTER_AUTOMATED_CHECKS")), false);
  }

  // F13: Superseded Task A with an open PR does NOT hijack Task B on the same thread during reload recovery.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Opened https://github.com/example/test/pull/7788");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Opened https://github.com/example/test/pull/7788" });
    assert.equal(observed.posts.at(-1)?.taskId, start.taskId);
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");

    // Task B sends a follow-up on the same thread and completes.
    const followUp = { ...start, kind: "message" as const, taskId: "task_b", outboxId: "outbox_b", idempotencyKey: "idem_b",
      externalThreadId: thread.id, text: "Check task B." };
    observed.commands = [followUp];
    await cli("sync-now");
    const bReq = requestTurn(thread.id, [{ type: "text", text: "follow-up done", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, bReq, "b-auto");
    finishTurn(thread.id, "b-auto", "Latest automated note without PR link.");

    observed.commands = [];
    const postsBeforeReload = observed.posts.length;
    await reload();
    await cli("sync-now");
    const newTaskBPrPosts = observed.posts.slice(postsBeforeReload).filter(
      p => p.taskId === "task_b" && (p.prUrl || p.prState || p.status === "pr_opened"),
    );
    assert.equal(newTaskBPrPosts.length, 0);
  }

  // F19: Idle parent waiting on background child must NOT leak a later private human turn when child clears.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, texts, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Parent waiting on background agent.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Parent waiting on background agent." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    // Human gets a private answer while idle event is missed, then child clears.
    const humanReq = requestTurn(thread.id, [{ type: "text", text: "private q", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, humanReq, "private-turn");
    finishTurn(thread.id, "private-turn", "PRIVATE_WHILE_IDLE_SECRET");
    texts.set(thread.id, "PRIVATE_WHILE_IDLE_SECRET");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "done");
    assert.equal(observed.posts.some(p => String(p.summary ?? "").includes("PRIVATE_WHILE_IDLE_SECRET")), false);
  }

  // F23, F24, F26, F31, F34: >20 offline turns, missed check BEFORE a live check still recovered,
  // older missed Close does NOT regress live Reopen even WITHOUT any live PR lookup, and legacy system/manager/user_message.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    const prUrl = "https://github.com/example/test/pull/7801";
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const baseThread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(baseThread.id, baseThread);
    finishTurn(baseThread.id, "start", `Closed ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(baseThread.id)!, lastAssistantText: `Closed ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.prState, "closed");

    // F34 + F24 + F31: Missed earlier automated check + missed older Close (with distinct summary), followed by live Reopen (NO live PR RPC!).
    const missedCheckReq = requestTurn(baseThread.id, [{ type: "text", text: "missed check", mentions: [] }], { initiator: "system" });
    acceptTurn(baseThread.id, missedCheckReq, "missed-check");
    finishTurn(baseThread.id, "missed-check", "Earlier missed check before live reopen.");
    const missedCloseReq = requestTurn(baseThread.id, [{ type: "text", text: "old close", mentions: [] }], { initiator: "system" });
    acceptTurn(baseThread.id, missedCloseReq, "old-close");
    finishTurn(baseThread.id, "old-close", `Closed ${prUrl}\nOld missed close note.`);
    const reopenReq = requestTurn(baseThread.id, [{ type: "text", text: "reopen", mentions: [] }], { initiator: "system" });
    acceptTurn(baseThread.id, reopenReq, "live-reopen");
    finishTurn(baseThread.id, "live-reopen", `Reopened ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(baseThread.id)!, lastAssistantText: `Reopened ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.prState, "open");
    assert.equal(observed.posts.at(-1)?.status, "done");

    // F23 + F26: Automated turn with legacy system/manager/user_message followed by 22 private human turns offline.
    const mgrReq = requestTurn(baseThread.id, [{ type: "text", text: "legacy mgr check", mentions: [] }], { initiator: "system" });
    acceptTurn(baseThread.id, mgrReq, "mgr-turn");
    records.push({
      threadId: baseThread.id, id: `mgr-${records.length + 1}`, seq: records.length + 1, createdAt: 1,
      scope: { kind: "turn", turnId: "mgr-turn" }, type: "system/manager/user_message",
      data: { turnId: "mgr-turn", text: "Legacy manager verification passed." },
    });
    records.push({
      threadId: baseThread.id, id: `mgr-done-${records.length + 1}`, seq: records.length + 1, createdAt: 1,
      scope: { kind: "turn", turnId: "mgr-turn" }, type: "turn/completed",
      data: { providerThreadId: "provider-thread", status: "completed" },
    });
    for (let i = 0; i < 22; i++) {
      const hReq = requestTurn(baseThread.id, [{ type: "text", text: `private ${i}`, mentions: [] }], { initiator: "user" });
      acceptTurn(baseThread.id, hReq, `human-burst-${i}`);
      finishTurn(baseThread.id, `human-burst-${i}`, `PRIVATE_BURST_${i}`);
    }

    observed.commands = [];
    const postsBefore = observed.posts.length;
    await reload();
    await cli("sync-now");
    const afterPosts = observed.posts.slice(postsBefore);
    assert.equal(afterPosts.some(p => p.summary === "Earlier missed check before live reopen."), true);
    assert.equal(afterPosts.some(p => String(p.summary ?? "").includes("Old missed close note.")), false);
    assert.equal(afterPosts.some(p => String(p.summary ?? "").includes(`Closed ${prUrl}`)), false);
    assert.equal(afterPosts.some(p => p.summary === "Legacy manager verification passed."), true);
    assert.equal(afterPosts.some(p => p.prState === "closed"), false);
    assert.deepEqual(afterPosts.filter(p => p.prState !== undefined), []);
    assert.equal(afterPosts.some(p => String(p.summary ?? "").includes("PRIVATE_BURST_")), false);
  }

  // F40 & F41: Older missed PR A does not replace newer live PR B, and live explicit Reopen on already-open PR blocks earlier missed Close.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    const prA = "https://github.com/example/test/pull/7810";
    const prB = "https://github.com/example/test/pull/7811";
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", `Closed ${prA}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Closed ${prA}` });

    // Missed older PR A mention + missed older Close on PR B, followed by live PR B open + live explicit Reopen on PR B (already open!).
    const rOldA = requestTurn(thread.id, [{ type: "text", text: "old A", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rOldA, "old-a");
    finishTurn(thread.id, "old-a", `Opened ${prA}\nOld PR A note.`);
    const rLiveB = requestTurn(thread.id, [{ type: "text", text: "new B", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rLiveB, "live-b");
    finishTurn(thread.id, "live-b", `Opened ${prB}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Opened ${prB}` });
    assert.equal(observed.posts.at(-1)?.prUrl, prB);
    assert.equal(observed.posts.at(-1)?.prState, "open");

    const rMissedCloseB = requestTurn(thread.id, [{ type: "text", text: "close B", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rMissedCloseB, "missed-close-b");
    finishTurn(thread.id, "missed-close-b", `Closed ${prB}\nMissed close B note.`);
    const rLiveReopenB = requestTurn(thread.id, [{ type: "text", text: "reopen B", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rLiveReopenB, "live-reopen-b");
    finishTurn(thread.id, "live-reopen-b", `Reopened ${prB}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Reopened ${prB}` });

    observed.commands = [];
    const postsBefore = observed.posts.length;
    const f51Harness = await reload();
    await cli("sync-now");
    const recovered = observed.posts.slice(postsBefore);
    assert.equal(recovered.some(p => String(p.summary ?? "").includes("Old PR A note.")), true);
    assert.equal(recovered.some(p => String(p.summary ?? "").includes("Missed close B note.")), false);
    assert.equal(recovered.some(p => p.prUrl === prA), false);
    assert.equal(recovered.some(p => p.prState === "closed"), false);

    // F51 & F52: Missed earlier explicit turn whose PR URL and state AGREE with the newer live state still delivers its unique verification text.
    const rMissedMerge = requestTurn(thread.id, [{ type: "text", text: "missed merge", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rMissedMerge, "missed-merge-b");
    finishTurn(thread.id, "missed-merge-b", `Merged ${prB}\nStaging verification failed on step 2.`);
    const rLiveMerge = requestTurn(thread.id, [{ type: "text", text: "live merge", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rLiveMerge, "live-merge-b");
    finishTurn(thread.id, "live-merge-b", `Merged ${prB}`);
    const beforeLiveMerge = observed.posts.length;
    await f51Harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Merged ${prB}` });
    assert.equal(observed.posts.length, beforeLiveMerge + 1);
    assert.equal(observed.posts.at(-1)?.prState, "merged");
    const beforeAgreeRecovery = observed.posts.length;
    await reload();
    await cli("sync-now");
    const agreedRecovered = observed.posts.slice(beforeAgreeRecovery);
    assert.equal(agreedRecovered.some(p => String(p.summary ?? "").includes("Staging verification failed on step 2.")), true);
  }

  // F42: Open-PR task with missed verification paused behind an active background agent retries on ordinary periodic sync once child clears.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    const prUrl = "https://github.com/example/test/pull/7812";
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", `Opened ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Opened ${prUrl}` });

    const rCheck = requestTurn(thread.id, [{ type: "text", text: "bg check", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rCheck, "open-pr-bg");
    finishTurn(thread.id, "open-pr-bg", "Verification while PR open after child clears.");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    observed.commands = [];
    await reload();
    await cli("sync-now");
    assert.equal(observed.posts.some(p => p.summary === "Verification while PR open after child clears."), false);
    // Child clears without another idle event; next ordinary unchanged-inventory sync-now MUST deliver it!
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.posts.some(p => p.summary === "Verification while PR open after child clears."), true);

    // F42, F47, F48, F49, F50: Open-PR thread enters pending set while child active, enters error (deletes pending ID without delivering),
    // and when it later returns to idle with updatedAt > reconcileUpdatedAt, ordinary poll recovers the deferred verification once.
    const reconciledUpdatedAt = threads.get(thread.id)!.updatedAt;
    const rCheck2 = requestTurn(thread.id, [{ type: "text", text: "bg check 2", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rCheck2, "open-pr-bg-2");
    finishTurn(thread.id, "open-pr-bg-2", "Paused open-PR check that then errors.");
    const deferredUpdatedAt = threads.get(thread.id)!.updatedAt;
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    const f47Reloaded = await reload();
    await cli("sync-now");
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "error", activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.posts.some(p => p.summary === "Paused open-PR check that then errors."), false);
    const f47EventsWhileErrored = f47Reloaded.inspection.sdk.callsTo("threads.events.list").length;
    await cli("sync-now");
    assert.equal(f47Reloaded.inspection.sdk.callsTo("threads.events.list").length, f47EventsWhileErrored);
    assert.equal(observed.posts.some(p => p.summary === "Paused open-PR check that then errors."), false);
    // F49: Prove error cleared pendingDoneThreads: at updatedAt === reconciledUpdatedAt, idle poll makes 0 event calls.
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "idle", updatedAt: reconciledUpdatedAt });
    await cli("sync-now");
    assert.equal(f47Reloaded.inspection.sdk.callsTo("threads.events.list").length, f47EventsWhileErrored);
    assert.equal(observed.posts.some(p => p.summary === "Paused open-PR check that then errors."), false);
    // F48 & F50: With the actual deferredUpdatedAt > reconciledUpdatedAt, ordinary poll delivers once then stops re-scanning!
    const postsBeforeIdleRecovery = observed.posts.length;
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "idle", updatedAt: deferredUpdatedAt });
    await cli("sync-now");
    assert.equal(observed.posts.length, postsBeforeIdleRecovery + 1);
    assert.equal(observed.posts.at(-1)?.summary, "Paused open-PR check that then errors.");
    const f48EventsAfterDelivered = f47Reloaded.inspection.sdk.callsTo("threads.events.list").length;
    await cli("sync-now");
    assert.equal(f47Reloaded.inspection.sdk.callsTo("threads.events.list").length, f48EventsAfterDelivered);
  }

  // F25 + F32 (isolated): Reopened PR on done task refreshes to merged on periodic sync with ZERO new assistant messages!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    const prUrl = "https://github.com/example/test/pull/7802";
    let prState = "closed";
    harness.sdk.stub("plugins.callRpc", () => ({ env_only_pr: { outcome: "available", pullRequest: { url: prUrl, state: prState } } }));
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, environmentId: "env_only_pr", status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", `Closed ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Closed ${prUrl}` });
    prState = "open";
    const reopenReq = requestTurn(thread.id, [{ type: "text", text: "reopen", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, reopenReq, "reopen-only");
    finishTurn(thread.id, "reopen-only", `Reopened ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Reopened ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.prState, "open");

    // GitHub PR merges with NO new turns/messages; ordinary periodic sync must report merged!
    observed.commands = [];
    const postsBefore = observed.posts.length;
    prState = "merged";
    await cli("sync-now");
    const mergedPosts = observed.posts.slice(postsBefore);
    assert.equal(mergedPosts.length, 1);
    assert.equal(mergedPosts[0]?.status, "done");
    assert.equal(mergedPosts[0]?.prState, "merged");
  }

  // F30: Idle row with idleSeq=0 after upgrade + earlier private human output + empty system turn MUST NOT leak private output!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, texts, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Waiting (idleSeq=0)." });
    const hReq = requestTurn(thread.id, [{ type: "text", text: "private", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, hReq, "priv-0");
    finishTurn(thread.id, "priv-0", "SECRET_IDLE_SEQ_ZERO_ANSWER");
    texts.set(thread.id, "SECRET_IDLE_SEQ_ZERO_ANSWER");
    const sysReq = requestTurn(thread.id, [{ type: "text", text: "empty sys", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, sysReq, "empty-sys-0");
    finishTurn(thread.id, "empty-sys-0");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "done");
    assert.equal(observed.posts.some(p => String(p.summary ?? "").includes("SECRET_IDLE_SEQ_ZERO_ANSWER")), false);
  }

  // F35: Idle tracked parent with missed pending interaction reports waiting_for_input during recovery.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Paused." });
    const reloaded = await reload();
    reloaded.sdk.stub("threads.list", async () => [{
      ...thread, hasPendingInteraction: true,
      activity: { activeBackgroundAgentCount: 1, activeBackgroundCommandCount: 0, activeGoalCount: 0, activePlanModeCount: 0, activeWorkflowCount: 0 },
    }]);
    reloaded.sdk.stub("threads.interactions.list", async () => [{
      id: "int-idle-1", threadId: thread.id, status: "pending", createdAt: 1, updatedAt: 1,
      payload: { kind: "user_question", questions: [{ id: "q1", prompt: "Should I proceed with the migration?" }] },
    }]);
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "waiting_for_input");
    assert.equal(observed.posts.at(-1)?.question, "Should I proceed with the migration?");
  }

  // F33, F36, F37, F38: Mid-recovery failure preserves cursor so remaining addendum resumes on restart;
  // off-page running done continuation stays tracked across periodic syncs; upgrade from intermediate updatedAt schema works.
  {
    const { bb, harness } = createFakePluginHost();
    t.after(() => harness.lifecycle.dispose());
    const journal = new Journal(bb.storage);
    const db = bb.storage.database();
    for (let i = 0; i < 30; i++) {
      db.prepare("INSERT INTO tracking (scope, threadId, taskId, status, turn, reconcileSeq, reconcileUpdatedAt) VALUES (?, ?, ?, 'done', 1, 5, 1000)")
        .run("scope", `thr_done_${i}`, `task_${i}`);
    }
    db.prepare("INSERT INTO tracking (scope, threadId, taskId, status, turn) VALUES (?, ?, ?, 'idle', 1)")
      .run("scope", "thr_superseded", "task_old");
    db.prepare("INSERT INTO tracking (scope, threadId, taskId, status, turn) VALUES (?, ?, ?, 'done', 2)")
      .run("scope", "thr_superseded", "task_new");
    assert.equal(journal.doneContinuationCandidates("scope").length, 31);
    assert.equal(journal.hasRunning("scope"), false);
    journal.advanceReconcileCursor("scope", "thr_done_29", "task_29", 12, 2000);
    assert.equal(journal.tracked("scope", "thr_done_29")?.reconcileSeq, 12);
    assert.equal(journal.tracked("scope", "thr_done_29")?.reconcileUpdatedAt, 2000);
    // F38 & F39: Build an actual intermediate-schema DB (migrations 0..9 + updatedAt, WITHOUT the 4 new columns) before opening Journal!
    const intermediateHost = createFakePluginHost();
    t.after(() => intermediateHost.harness.lifecycle.dispose());
    const intStorage = intermediateHost.bb.storage;
    const intDb = intStorage.database();
    new Journal({
      ...intStorage,
      database: () => intDb,
      migrate: (database, migrations) => {
        intStorage.migrate(database, [...migrations, "ALTER TABLE tracking ADD COLUMN updatedAt INTEGER NOT NULL DEFAULT 0;"]);
        // Drop the 4 columns by recreating tracking with ONLY the intermediate schema (no reconcileSeq/reconcileUpdatedAt/idleSeq/prSeq).
      },
    });
    // Explicitly recreate tracking with the exact intermediate schema (updatedAt, none of the 4 new columns) and reopen Journal!
    intDb.exec(`
      DROP TABLE tracking;
      CREATE TABLE tracking (
        scope TEXT NOT NULL, threadId TEXT NOT NULL, taskId TEXT NOT NULL, status TEXT NOT NULL,
        projectId TEXT, turn INTEGER NOT NULL, prUrl TEXT, prState TEXT, prRevision INTEGER NOT NULL DEFAULT 0,
        followUpClaimId INTEGER REFERENCES claims(id), commandId TEXT, legacyCommand INTEGER NOT NULL DEFAULT 0,
        updatedAt INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (scope, threadId, taskId)
      );
      INSERT INTO tracking (scope, threadId, taskId, status, turn, updatedAt) VALUES ('scope', 'thr_mid', 'task_mid', 'done', 1, 999);
    `);
    const upgradedFromIntermediate = new Journal(intStorage);
    const midRow = upgradedFromIntermediate.tracked("scope", "thr_mid");
    assert.equal(midRow?.reconcileSeq, 0);
    assert.equal(midRow?.reconcileUpdatedAt, 0);
    assert.equal(midRow?.idleSeq, 0);
    assert.equal(midRow?.prSeq, 0);
  }
  // F33 & F36 & F37: Mid-recovery failure resumes second check on unchanged updatedAt;
  // off-page running done continuation stays tracked across periodic syncs; unavailable remote target does not advance cursor.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, run, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial work complete.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial work complete." });
    const basePosts = observed.posts.length;

    // Queue 2 offline automated checks; first succeeds, second hits transient 503 during reload recovery (F33).
    const r1 = requestTurn(thread.id, [{ type: "text", text: "check 1", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, r1, "f33-1");
    finishTurn(thread.id, "f33-1", "Offline check 1 of 2.");
    const r2 = requestTurn(thread.id, [{ type: "text", text: "check 2", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, r2, "f33-2");
    finishTurn(thread.id, "f33-2", "Offline check 2 of 2.");
    observed.commands = [];
    const flaky = await reload();
    // F37: Target is enabled when reconcile starts, then disabled on the sharing recheck inside observe() -> cursor MUST NOT advance!
    let disableInsideObserve = true;
    flaky.sdk.stub("threads.get", async ({ threadId }) => {
      if (disableInsideObserve) {
        disableInsideObserve = false;
        observed.disabledTargetIds = [project.id];
      }
      return threads.get(threadId);
    });
    await cli("sync-now");
    assert.equal(observed.posts.length, basePosts);
    // Re-enable target and abort mid-recovery AFTER check 1 is journaled/posted and BEFORE check 2 is read (F33)!
    observed.disabledTargetIds = [];
    const midCrash = await reload();
    let crashedAfterCheck1 = false;
    midCrash.sdk.stub("threads.events.list", async (input: Parameters<Sdk["threads"]["events"]["list"]>[0]) => {
      if (!crashedAfterCheck1 && observed.posts.some(p => p.summary === "Offline check 1 of 2.")) {
        crashedAfterCheck1 = true;
        throw new Error("Simulated mid-recovery runner restart");
      }
      const matching = records.filter(record => record.threadId === input.threadId &&
        (input.afterSeq === undefined || record.seq > Number(input.afterSeq)) &&
        (input.beforeSeq === undefined || record.seq < Number(input.beforeSeq)) &&
        (!input.types || input.types.includes(record.type)));
      if (input.order === "desc") matching.reverse();
      return matching.slice(0, Number(input.limit ?? 100));
    });
    const failedSync = await run("sync-now");
    assert.notEqual(failedSync.exitCode, 0);
    assert.equal(observed.posts.some(p => p.summary === "Offline check 1 of 2."), true);
    assert.equal(observed.posts.some(p => p.summary === "Offline check 2 of 2."), false);
    // Restart with unchanged thread.updatedAt -> check 2 MUST still be recovered!
    await reload();
    await cli("sync-now");
    assert.equal(observed.posts.some(p => p.summary === "Offline check 2 of 2."), true);

    // F36: Off-page (archived/hidden) done thread is still active on full recovery, then becomes idle on next periodic sync.
    const r3 = requestTurn(thread.id, [{ type: "text", text: "off-page check", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, r3, "f36-1");
    threads.set(thread.id, { ...threads.get(thread.id)!, archivedAt: 1796150000100, status: "active", updatedAt: threads.get(thread.id)!.updatedAt + 10 });
    await reload();
    await cli("sync-now");
    finishTurn(thread.id, "f36-1", "Off-page continuation completed after periodic sync.");
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "idle" });
    await cli("sync-now");
    assert.equal(observed.posts.some(p => p.summary === "Off-page continuation completed after periodic sync."), true);

    // F43, F44, F45, F46: Error state on a done continuation advances reconcileUpdatedAt and stops re-fetching;
    // disabling target prunes pendingDoneThreads so re-enabling without newer updatedAt makes 0 threadIds fetches.
    const latestHarness = await reload();
    const listByIdCount = () => latestHarness.inspection.sdk.callsTo("threads.list")
      .filter(([arg]) => Array.isArray((arg as { threadIds?: string[] } | undefined)?.threadIds) &&
        (arg as { threadIds: string[] }).threadIds.includes(thread.id)).length;
    threads.set(thread.id, { ...threads.get(thread.id)!, archivedAt: null, status: "error", updatedAt: threads.get(thread.id)!.updatedAt + 10 });
    await cli("sync-now");
    const errUpdatedAt = threads.get(thread.id)!.updatedAt;
    const listCallsAfterError = listByIdCount();
    await cli("sync-now");
    assert.equal(listByIdCount(), listCallsAfterError);

    // Active continuation adds thread.id to pendingDoneThreads; disabling target prunes it.
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "active", updatedAt: errUpdatedAt + 10 });
    await cli("sync-now");
    observed.disabledTargetIds = [project.id];
    await cli("sync-now");
    // Revert updatedAt back to errUpdatedAt (already reconciled) and re-enable target:
    // if pendingDoneThreads still contained thread.id, reconcile would re-fetch threads.list({ threadIds: [thread.id] })!
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "idle", updatedAt: errUpdatedAt });
    observed.disabledTargetIds = [];
    const listCallsBeforeReenable = listByIdCount();
    await cli("sync-now");
    assert.equal(listByIdCount(), listCallsBeforeReenable);
  }
});

test("uses only the public BB plugin SDK", () => {
  const packageRoot = new URL("..", import.meta.url).pathname;
  /* The panel (app.tsx) uses React, which BB provides to every plugin app. */
  const result = experimental_scanPublicSdkOnly(packageRoot, { allow: [/^react$/u] });
  assert.deepEqual(result.violations, []);
  assert.deepEqual(result.privateDependencies, []);
});

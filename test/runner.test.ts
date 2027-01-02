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
import { boundSummary, fingerprint } from "../src/policy.ts";
import type { Fetch } from "../src/oauth.ts";
import { FULL_REPORT_LIMIT, reportInput, SUMMARY_LIMIT, syncInput } from "../src/protocol.ts";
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

function assertArchived(report?: Record<string, unknown>) {
  assert.equal(report?.status, "idle");
  assert.equal(report?.archived, true);
}

function assertStart(report: Record<string, unknown>) {
  const { turnStartedAt, ...fields } = report;
  if (turnStartedAt !== undefined) assert.ok(Number.isSafeInteger(turnStartedAt));
  assert.deepEqual(fields, fixture.report);
}

async function contextMock(t: TestContext, origin = staging) {
  const resource = `${origin}/mcp/runner`;
  const observed = {
    commands: [] as object[],
    readRequests: [] as object[],
    policyReads: [] as object[],
    reads: [] as Array<{ requestId: string; ok: boolean; result?: Record<string, unknown>; errorCode?: string }>,
    wave1: false,
    rejectWave1: false,
    reportFields: [] as string[],
    rejectExtensions: false,
    // A Context server from before recovery: it rejects the field and keeps failed tasks closed.
    closedFailures: false,
    clientVersion: "",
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
    rejectFullReport: undefined as "unrecognized" | "unrecognized-rpc" | 413 | undefined,
    legacySummaryServer: false,
    strictLegacy: false,
    supportsRunOptions: false,
    completeness: false,
    workspace: false,
    startFailure: false,
    rejectWorkspace: false,
    rejectStartFailure: false,
    replaceSession: false,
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
        json({ resource, authorization_servers: [origin], scopes_supported: ["offline_access"] });
        return;
      case "/.well-known/oauth-authorization-server":
        json({
          issuer: origin, authorization_endpoint: origin + "/mcp/authorize", token_endpoint: origin + "/mcp/token",
          registration_endpoint: origin + "/mcp/register", code_challenge_methods_supported: ["S256"],
          ...(observed.advertiseRevoke ? { revocation_endpoint: origin + "/mcp/revoke" } : {}),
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
      if (observed.replaceSession) res.setHeader("mcp-session-id", "test-session");
      observed.clientVersion = rpc.params.clientInfo.version;
      reply({ protocolVersion: "2025-11-25" });
    } else if (rpc.method === "notifications/initialized") {
      res.writeHead(202).end();
    } else if (rpc.method === "tools/list") {
      if (observed.paginateTools && !rpc.params.cursor) {
        reply({ tools: [], nextCursor: "runner-tools" });
        return;
      }
      const reportTool = { name: "coding_runner_report", inputSchema: { properties: {
        ...(observed.startFailure ? { startFailureCode: { type: "string" } } : {}),
        ...Object.fromEntries(observed.reportFields.map(name => [name, { type: "string" }])),
      } } };
      if (rpc.params.cursor === "report") {
        reply({ tools: [reportTool] });
        return;
      }
      const properties = {
        workspaces: { items: { properties: observed.workspace ? { workspace: { type: "object" } } : {} } },
        ...(observed.disabledTargetIds !== undefined ? { openThreads: { items: { properties: { targetId: { type: "string" } } } } } : {}),
        ...(observed.directoryRequest ? { threadDirectoryPage: { type: "object" } } : {}),
        ...(observed.completeness ? { uncertainTargetIds: { type: "array" } } : {}),
        ...(observed.supportsRunOptions ? { runOptions: { type: "object",
          properties: observed.completeness ? { hostsTruncated: { type: "boolean" } } : {} } } : {}),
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
        reply({ tools: [{ name: "coding_runner_sync", inputSchema: { properties } },
          ...(observed.wave1 ? [{ name: "coding_runner_read_result" }] : []),
          ...(observed.paginateTools ? [] : [reportTool])], nextCursor: observed.paginateTools ? "report" : undefined });
      }
    } else if (rpc.method === "tools/call" && rpc.params.name === "coding_runner_sync") {
      const policyOnly = rpc.params.arguments.openThreads === undefined && rpc.params.arguments.claimLimit === 0;
      (policyOnly ? observed.policyChecks : observed.syncs).push(rpc.params.arguments);
      if (observed.replaceSession && rpc.params.arguments.workspaces?.some((row: object) => "workspace" in row)) {
        observed.replaceSession = observed.workspace = observed.startFailure = false;
        res.writeHead(404).end();
        return;
      }
      if ((!observed.workspace || observed.rejectWorkspace) &&
          rpc.params.arguments.workspaces?.some((target: object) => "workspace" in target)) {
        reply(fixture.refusals.invalid);
        return;
      }
      if (observed.rejectWave1 && (rpc.params.arguments.runnerVersion || rpc.params.arguments.abilities)) {
        reply(fixture.refusals.invalid);
        return;
      }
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
      const payload = { ...fixture.commands, commands: observed.commands.slice(0, claimLimit), readRequests: claimLimit ? observed.readRequests : observed.policyReads.splice(0),
        disabledTargetIds: observed.disabledTargetIds, threadDirectoryRequest: observed.directoryRequest };
      reply(observed.fallback ? { content: [{ type: "text", text: JSON.stringify(payload) }] } : { structuredContent: payload });
    } else if (rpc.method === "tools/call" && rpc.params.name === "coding_runner_read_result") {
      observed.reads.push(rpc.params.arguments);
      reply({ structuredContent: { contractVersion: 1, requestId: rpc.params.arguments.requestId } });
    } else if (rpc.method === "tools/call" && rpc.params.name === "coding_runner_report") {
      const input = rpc.params.arguments;
      observed.attempts.push(input);
      if ((!observed.startFailure || observed.rejectStartFailure) && "startFailureCode" in input) {
        reply(fixture.refusals.invalid);
        return;
      }
      if (observed.rejectWave1 && (input.turnId || input.pendingInteraction)) {
        reply(fixture.refusals.invalid);
        return;
      }
      if (observed.closedFailures && "recoveredFromFailed" in input) {
        reply(fixture.refusals.invalid);
        return;
      }
      if (observed.closedFailures && observed.reports.at(-1)?.status === "failed") {
        reply({ isError: true, content: [{ type: "text", text: "Closed." }], structuredContent: { code: "runner_report_unavailable" } });
        return;
      }
      if (input.fullReport && observed.rejectFullReport === 413) {
        json({ error: "payload too large" }, 413);
        return;
      }
      if (input.fullReport && observed.rejectFullReport === "unrecognized-rpc") {
        json({ jsonrpc: "2.0", id: rpc.id, error: { code: -32602, message: "Unrecognized key: fullReport" } });
        return;
      }
      if (input.fullReport && observed.rejectFullReport === "unrecognized") {
        reply({
          isError: true,
          content: [{ type: "text", text: 'Unrecognized key: "fullReport"' }],
          structuredContent: { code: "runner_input_invalid" },
        });
        return;
      }
      if (observed.legacySummaryServer && typeof input.summary === "string" && input.summary.length > 4000) {
        reply(fixture.refusals.invalid);
        return;
      }
      if (observed.reportHttpStatus) {
        json({ arbitrary: "private HTTP details" }, observed.reportHttpStatus);
        observed.reportHttpStatus = undefined;
        return;
      }
      if (observed.reportRefusal) {
        reply(observed.reportRefusal);
        // Validation of a required field also fails after optional report fields are stripped.
        if (!input.pendingInteraction || !("structuredContent" in observed.reportRefusal) ||
            (observed.reportRefusal.structuredContent as { code: string }).code !== "runner_input_invalid") {
          observed.reportRefusal = null;
        }
        return;
      }
      if (["eventKind", "reportMode", "softwareTargetId", "commitSha"].some(field =>
          field in input && (observed.rejectExtensions || !observed.reportFields.includes(field))) ||
          !reportInput.safeParse(input).success) {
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
    assert.equal(url.origin, origin);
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
const hostTest = { id: "host_test", name: "Test", status: "connected" };
const wireHost = { id: hostTest.id, name: hostTest.name, online: true };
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
  function requestTurn(threadId: string, input: SendInput, routing?: Partial<Pick<RequestData, "target" | "inputGroups" | "initiator" | "retryOfRequestId" | "source">>) {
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
      hosts: { list: async () => [hostTest] },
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
  return { harness, reload, run, cli, finish, threads, texts, fixtureState, dataDir, get storage() { return bb.storage; }, kv: bb.storage.kv, records,
    requestTurn, acceptTurn, finishTurn, rejectTurn, exitTurn, failTurn, lastRequest };
}

function linkPr(harness: ReturnType<typeof fake>["harness"], thread: { environmentId: string | null },
  url: string, state: "open" | "draft" | "merged" | "closed" = "open") {
  thread.environmentId ??= "env_linked";
  harness.sdk.stub("plugins.callRpc", () => ({ [thread.environmentId!]: { outcome: "available", pullRequest: { url, state } } }));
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
  assert.deepEqual(observed.syncs[0], { ...fixture.sync, runnerVersion: "1.6.12", abilities: ["live_read", "steer", "interactions", "lifecycle", "queue_control", "settings_update"] });
  assert.equal(observed.clientVersion, "1.6.12");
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
  assert.equal(JSON.parse(status).runnerVersion, "1.6.12");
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

for (const [origin, base] of [
  ["https://app.context.build", "https://bb.team.ts.net"],
  [staging, "https://BB.Local:8443"],
]) {
  test(`${origin} omits private BB links from inventory, directory pages, live reads and reports`, async t => {
    const { observed, fetcher } = await contextMock(t, origin);
    observed.wave1 = true;
    observed.disabledTargetIds = [];
    observed.directoryRequest = { id: "page", offset: 0 };
    observed.policyReads = [{ requestId: "policy", kind: "search", targetIds: [project.id] }];
    const { harness, cli, threads, finishTurn } = fake(t, fetcher, browserOptions);
    const { callRpc: rpc, fetchHttp: http } = harness.behavior;
    await cli("config", "--base-url", base);
    const auth = authorizeResult(await rpc("startConnect", { runnerUrl: origin + "/mcp/runner" }));
    const reply = await http("GET", browserCallback({ code, state: callbackState(auth) }));
    assert.equal(reply.headers.get("location"), pluginPage + "?connected=1");
    const inventory = syncInput.parse(observed.syncs[0]);
    assert.equal(inventory.openThreads?.[0].externalThreadId, "thr_existing");
    assert.equal(inventory.openThreads[0].url, undefined);
    assert.equal(inventory.threadDirectoryPage?.threads[0].externalThreadId, "thr_existing");
    assert.equal(inventory.threadDirectoryPage.threads[0].url, undefined);

    observed.commands = [fixture.commands.commands[0]];
    observed.readRequests = [{ requestId: "inspect", kind: "inspect", externalThreadId: "thr_existing", sections: ["summary"] }];
    await cli("sync-now");
    assert.deepEqual(observed.reads.map(r => [r.requestId, r.ok]), [["policy", true], ["inspect", true]]);
    for (const read of observed.reads) assert.match(JSON.stringify(read.result), /thr_existing/);
    assert.doesNotMatch(JSON.stringify(observed.reads), /\.ts\.net|\.local/i);
    const report = reportInput.parse(observed.reports[0]);
    assert.equal(report.externalThreadId, "thr_new");
    assert.equal(report.externalThreadUrl, undefined);

    const thread = threads.get("thr_new")!;
    const text = "Result at " + base + "/build";
    finishTurn(thread.id, "start", text);
    observed.reportHttpStatus = 503;
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: text });
    const failed = observed.attempts.at(-1)!;
    assert.equal(failed.summary, "Result at [private link]");
    assert.equal(failed.externalThreadUrl, undefined);
    observed.commands = [];
    observed.readRequests = [];
    await cli("sync-now");
    assert.deepEqual(observed.posts.at(-1), failed);
  });
}

test("self-hosted Context receives configured tailnet BB links in inventory and task reports", async t => {
  const context = "https://context.team.ts.net";
  const base = "https://bb.team.ts.net";
  const { observed, fetcher } = await contextMock(t, context);
  const { cli, run, harness } = fake(t, fetcher, { ...browserOptions, appUrl: null });
  const { callRpc: rpc, fetchHttp: http } = harness.behavior;
  await cli("config", "--base-url", base);
  for (const unsafe of ["http://bb.team.ts.net", "https://name@bb.team.ts.net", "https://name:pass@bb.team.ts.net"]) {
    assert.notEqual((await run("config", "--base-url", unsafe)).exitCode, 0);
  }
  assert.equal(JSON.parse(await cli("config")).baseUrl, base);
  const endpoint = context + "/mcp/runner";
  const auth = authorizeResult(await rpc("startConnect", { runnerUrl: endpoint, callbackOrigin: base }));
  assert.equal(auth.origin, context);
  assert.equal(auth.searchParams.get("redirect_uri"), base + callbackApiPath);
  const reply = await http("GET", browserCallback({ code, state: callbackState(auth) }));
  assert.equal(reply.headers.get("location"), pluginPage + "?connected=1");
  const inventory = syncInput.parse(observed.syncs[0]);
  assert.equal(inventory.contractVersion, 1);
  assert.equal(inventory.openThreads?.[0].url, base + "/?thread=thr_existing");

  observed.commands = [{ ...fixture.commands.commands[0], workUrl: context + "/work/example" }];
  const status = await rpc("syncNow", {}) as RunnerStatus;
  assert.equal(status.runnerUrl, endpoint);
  assert.equal(status.threadLinkBaseUrl, base + "/");
  assert.equal(status.trackedThreads[0].url, base + "/?thread=thr_new");
  assert.equal(reportInput.parse(observed.reports[0]).externalThreadUrl, base + "/?thread=thr_new");

  assert.notEqual((await run("config", "--base-url", base + "/bb?old=1#old")).exitCode, 0);
  await cli("config", "--base-url", base + "/bb?old=1");
  const updated = await rpc("status", {}) as RunnerStatus;
  assert.equal(updated.threadLinkBaseUrl, base + "/bb");
  assert.equal(updated.trackedThreads[0].url, base + "/bb?thread=thr_new");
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
    advertisedTargets: [], trackedThreads: [], priorityChain: [], resolvedDefault: {},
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
  assert.equal((await rpc("status", {}) as RunnerStatus).lastSync, null);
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
    advertisedTargets: [], trackedThreads: [], priorityChain: [], resolvedDefault: {},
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
  assert.equal(observed.reports.length, 1);
  assertStart(observed.reports[0]);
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
    provider: "", model: "", reasoningLevel: "", serviceTier: "", priorityChain: [], baseUrl: "", allowedRepos: "",
  });
  await host.cli("config", "--base-url", "https://runner.getbb.app", "--allowed-repos", project.id);
  await host.cli("config", "--provider", "codex", "--model", "test-model", "--reasoning-level", "high");
  assert.notEqual((await host.run("config", "--base-url", "http://runner.getbb.app")).exitCode, 0);
  await host.reload();
  assert.deepEqual(JSON.parse(await host.cli("config")), {
    provider: "codex", model: "test-model", reasoningLevel: "high", serviceTier: "", priorityChain: [],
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
    advertisedTargets: [], trackedThreads: [], priorityChain: [], resolvedDefault: {},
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
  observed.completeness = true;
  const { harness, cli, finish } = fake(t, fetcher, { extraProjects: [all, mixed, offline, timedOut] });
  harness.sdk.stub("hosts.list", () => [hostTest, { ...hostTest, id: "host_other" }]);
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
  harness.sdk.stub("projects.branches", notGit);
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
    supportsPlan: true, supportsFork: true, supportsWorkspaceMode: true, supportsServiceTier: true,
    hosts: [wireHost], priorityChain: [], resolvedDefault: { providerId: "default-provider", model: "default-model", reasoningLevel: "low" },
    models: [
      { id: "default-model", providerId: "default-provider", defaultReasoningLevel: "low", reasoningLevels: ["low"] },
      { id: "acme/model-v1", providerId: "acp-custom", name: "Acme model", reasoningLevels: ["high", "xhigh", "max"], defaultReasoningLevel: "high" },
    ],
  });
  assert.deepEqual(observed.policyChecks.at(-1)?.runOptions, runOptions);
  const queriedProviders = harness.inspection.sdk.callsTo("providers.models").map(([query]) =>
    (query as { providerId: string }).providerId);
  assert.deepEqual([...new Set(queriedProviders)], ["default-provider", "acp-custom"]);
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
  assert.deepEqual(observed.syncs.at(-1)?.runOptions, { supportsModel: true, supportsProviderId: true, supportsReasoningLevel: true, supportsBaseBranch: true,
    supportsFork: true, supportsPlan: true, supportsServiceTier: true, supportsWorkspaceMode: true, priorityChain: [], hosts: [wireHost],
    resolvedDefault: {} });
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
      idempotencyKey: "bad-message", options: { model: "bad model" } },
    { ...start, outboxId: "valid-start", idempotencyKey: "valid-start" },
  ];
  await host.cli("sync-now");
  assert.equal(host.harness.inspection.sdk.callsTo("threads.send").length, 0);
  assert.equal(host.harness.inspection.sdk.callsTo("threads.spawn").length, 1);
  assert.equal(observed.reports.find(report => report.outboxId === "valid-start")?.status, "running");
  const followUpRefusal = observed.reports.find(report => report.outboxId === "bad-message");
  assert.equal(followUpRefusal?.externalThreadId, "thr_existing");
  assert.equal(followUpRefusal?.status, "failed");
  assert.match(String(followUpRefusal?.summary), /invalid options for this thread command/);
  const existingThread = host.threads.get("thr_existing")!;
  host.threads.set(existingThread.id, { ...existingThread, archivedAt: Date.now() });
  observed.commands = [{ ...start, kind: "message", externalThreadId: "thr_existing",
    outboxId: "bad-message-replay", idempotencyKey: "bad-message", options: { model: "bad model" } }];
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
  assert.deepEqual(observed.syncs.at(-1)?.runOptions, { supportsModel: true, supportsProviderId: true, supportsReasoningLevel: true, supportsBaseBranch: true,
    supportsFork: true, supportsPlan: true, supportsServiceTier: true, supportsWorkspaceMode: true, priorityChain: [], hosts: [wireHost],
    resolvedDefault: { providerId: "offline", model: "offline-model" } });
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
  host.harness.sdk.stub("projects.branches", notGit);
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
  assertStart(observed.reports[0]);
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
  assert.equal(spawn.pluginMetadata?.authority, "runner");
  assert.equal(Object.hasOwn(spawn.pluginMetadata!, "initiatorUserId"), false);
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
      linkPr(harness, thread, "https://github.com/example/test/pull/14");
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
  assertStart(observed.reports[0]);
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
  assert.equal(firstCompletion?.archived, true);
  const { archived, ...original } = firstCompletion!;
  assert.deepEqual(nextCompletion, { ...original, reportId: nextCompletion?.reportId });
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
  const { prUrl, prState, ...withoutPr } = progress;
  assert.deepEqual(after.pending("scope", 0).map(item => item.report), [
    { ...withoutPr, status: "idle", reportId: key }, fixture.report,
  ]);
  assert.deepEqual(new Journal(storage).pending("scope", 0), after.pending("scope", 0));
  assert.ok(after.claim("scope", fixture.commands.commands[0], null).first);
});

test("keeps a pending fullReport when an older SQLite journal opens and restarts", async t => {
  const { bb, harness } = createFakePluginHost();
  t.after(() => harness.lifecycle.dispose());
  const storage = bb.storage;
  new Journal({
    ...storage,
    database: () => storage.database(),
    migrate: (database, migrations) => storage.migrate(database, migrations.slice(0, 5)),
  });
  const fullReport = "n".repeat(9_000);
  const legacy = { contractVersion: 1, taskId: "task-1", externalThreadId: "thr_new", status: "idle", summary: "short" };
  const carried = {
    contractVersion: 1, taskId: "task-1", reportId: "kept-report", externalThreadId: "thr_new",
    status: "idle", summary: "clipped", fullReport,
  };
  const insert = storage.database().prepare("INSERT INTO reports (scope, key, payload) VALUES (?, ?, ?)");
  insert.run("scope", "legacy-key", JSON.stringify(legacy));
  insert.run("scope", "full-key", JSON.stringify(carried));
  const opened = new Journal(storage);
  const pending = opened.pending("scope", 0).map(item => item.report);
  assert.deepEqual(pending, [{ ...legacy, reportId: "legacy-key" }, carried]);
  assert.equal(pending[1].fullReport, fullReport);
  assert.deepEqual(new Journal(storage).pending("scope", 0), opened.pending("scope", 0));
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
  assertStart(observed.reports[0]);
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
  assert.match(result.stderr ?? "", /could not confirm whether the checkout uses Git/);
  assert.equal(fixtureState.spawnCount, 0);
  ready = true;
  await cli("sync-now");
  assert.equal(fixtureState.spawnCount, 1);
  assertStart(observed.reports[0]);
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
    [{ seq: request.types?.includes("turn/started") ? startedAt : requestedAt,
      type: "turn/started", scope: { kind: "turn", turnId: `turn-${startedAt}` }, createdAt: startedAt }];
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
  assert.equal(observed.reports.at(-1)?.status, "running");
  assert.equal(observed.reports.at(-1)?.turnId, "turn-20");
});

test("admission rejects a delayed first spawn once a retry claims the command", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, run, finish } = fake(t, fetcher);
  let delayed: Parameters<Sdk["threads"]["spawn"]>[0]["pluginSubmission"];
  let attempts = 0;
  const hostThread = makeThreadResponse({ id: "thr_new", projectId: project.id, status: "active", originPluginId: "bb-plugin-context-runner" });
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
  assertStart(observed.reports[0]);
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
  const active = makeThreadResponse({ id: "thr_new", projectId: project.id, status: "active", originPluginId: "bb-plugin-context-runner" });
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
    [
      "Update the parser.",
      "",
      "Open your final reply with the verdict, recommendations, and any decisions needed. End your final reply with what you checked, where, and what you did not check.",
    ],
  ]);
  assert.ok(threads.get(pending.id)?.archivedAt);
  assert.equal(restarted.inspection.sdk.callsTo("threads.spawn").length, 1);
  assertStart(observed.reports[0]);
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
    { externalThreadId: "thr_filler_149", title: "Thread 149", targetId: project.id, targetName: project.name, archived: false,
      url: "https://example.getbb.app/?thread=thr_filler_149", status: "idle", updatedAt: 0 });
  assert.doesNotMatch(JSON.stringify(sync), /Private Context Mobile|thr_do_not_share/);
  assert.deepEqual(sync.threadDirectoryPage, { id: "search-1", threads: [
    { externalThreadId: visible.id, title: visible.title, targetId: project.id, targetName: project.name, archived: false,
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
      if (call.method === "gitSupport") return { git: true };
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
  assert.equal(harness.inspection.experimental_hostRpcCalls.filter(call => call.method === "pullRequestState").length, 1);
  assert.equal(JSON.parse(await cli("status")).trackedThreads, 1);
});

test("keeps the newer linked PR state when its environment changes branches again", async t => {
  const { observed, fetcher } = await contextMock(t);
  const original = "https://github.com/example/test/pull/195";
  const other = "https://github.com/example/test/pull/196";
  const { harness, cli, finish, threads } = fake(t, fetcher, {
    hostRpc: call => call.method === "gitSupport" ? { git: true } : { kind: "available", state: "draft" },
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
  assert.equal(harness.inspection.experimental_hostRpcCalls.filter(call => call.method === "pullRequestState").length, 1);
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
  assert.equal(harness.inspection.experimental_hostRpcCalls.filter(call => call.method === "pullRequestState").length, 0);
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
    const context = makeMessageDispatchHookContext({ thread: { id: "thr_pending", originPluginId: "bb-plugin-context-runner" }, experimental_submission: input.pluginSubmission });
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
  assertStart(observed.reports[0]);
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
    ["idle", "Waiting for the provider."], ["idle", "The checks passed."],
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
  assert.equal(queued.status, "idle");
  observed.strictLegacy = true;
  observed.disabledTargetIds = undefined;
  observed.invalidReport = false;
  observed.commands = [];
  await cli("sync-now");
  const { outboxId: _unsupported, ...expected } = queued;
  assert.deepEqual(observed.reports.at(-1), { ...expected, status: "done" });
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
  assert.equal(queued.status, "done");
  observed.disabledTargetIds = [];
  observed.invalidReport = false;
  observed.commands = [];
  await cli("sync-now");
  assert.deepEqual(observed.reports.at(-1), { ...queued, status: "idle", outboxId: fixture.commands.commands[0].outboxId });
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
test "$*" = "pr view ${url} --json state,isDraft,headRefOid" || exit 1
printf '%s' '{"state":"CLOSED","isDraft":false,"headRefOid":"${"d".repeat(40)}"}'
`, { mode: 0o700 });
  const host = new URL("../host.ts", import.meta.url);
  const script = `import host from "${host.href}";
    const result = await host.handlers.pullRequestState({ url: "${url}" }, { signal: new AbortController().signal });
    process.stdout.write(JSON.stringify(result));`;
  const lookup = (path: string) => JSON.parse(execFileSync(process.execPath,
    ["--experimental-transform-types", "--disable-warning=ExperimentalWarning", "--input-type=module", "-e", script],
    { env: { ...process.env, PATH: path }, encoding: "utf8" }));
  assert.deepEqual(lookup(directory), { kind: "available", state: "closed", commitSha: "d".repeat(40) });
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
  linkPr(harness, thread, prUrl);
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
  linkPr(harness, idle, prUrl);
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
  linkPr(harness, idle, prUrl, "merged");
  finishTurn(thread.id, "merge-turn", `Merged ${prUrl}`);
  await emit("thread.idle", { thread: idle, lastAssistantText: `Merged ${prUrl}` });
  assert.equal(observed.posts.at(-1)?.status, "done");
  assert.equal(observed.posts.findLast(post => post.prUrl === prUrl)?.prState, "merged");

  // F6: Re-delivering the exact same idle event after done must NOT send a duplicate addendum.
  const afterDoneCount = observed.posts.length;
  await emit("thread.idle", { thread: idle, lastAssistantText: `Merged ${prUrl}` });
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
  const afterWalkCount = observed.posts.length;

  // F2: Legacy agent client/turn/start followed by a newer private human client/turn/requested MUST stay blocked.
  pushLegacyStart("agent");
  const humanReq = requestTurn(thread.id, [{ type: "text", text: "private question", mentions: [] }], { initiator: "user" });
  finishTurn(thread.id, "human-turn", "Private human BB side chat.");
  await emit("thread.idle", { thread: idle, lastAssistantText: "Private human BB side chat." });
  assert.equal(observed.posts.length, afterWalkCount);

  // F2 (mixed turn): Automated turn steered by a human request MUST fail closed.
  const sysReq = requestTurn(thread.id, [{ type: "text", text: "auto wake", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, sysReq, "mixed-turn");
  acceptTurn(thread.id, humanReq, "mixed-turn");
  finishTurn(thread.id, "mixed-turn", "Answer containing private steered context.");
  await emit("thread.idle", { thread: idle, lastAssistantText: "Answer containing private steered context." });
  assert.equal(observed.posts.length, afterWalkCount);
});

test("F3 & F4: finishes done when background agent clears without new text and recovers missed post-done and pr_opened continuations on reload", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const { harness, reload, cli, finish, threads, texts, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = threads.get("thr_new")!;

  // F3: Turn finishes with 1 background agent active -> stays running.
  const waiting = { ...thread, status: "idle" as const, activeBackgroundAgentCount: 1 };
  threads.set(thread.id, waiting);
  finishTurn(thread.id, "start", "Waiting on child verification lane.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread: waiting, lastAssistantText: "Waiting on child verification lane." });
  assert.equal(observed.posts.at(-1)?.status, "running");

  // Background agent clears WITHOUT a new parent turn or text change -> settles to idle (unarchived)!
  const cleared = { ...thread, status: "idle" as const, activeBackgroundAgentCount: 0 };
  threads.set(thread.id, cleared);
  await harness.behavior.emitThreadEvent("thread.idle", { thread: cleared, lastAssistantText: "Waiting on child verification lane." });
  assert.equal(observed.posts.at(-1)?.status, "idle");
  assert.equal(observed.posts.at(-1)?.summary, "Waiting on child verification lane.");

  // F4: Runner reloads (simulating restart) after a post-idle automated continuation completed while offline.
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
  assert.equal(observed.posts.at(-1)?.status, "idle");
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
  linkPr(harness, idle, prUrl);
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
  assert.equal(observed.posts.at(-1)?.status, "running");

  // Once background agents finish, report settles to idle; if an older server rejects >4000 chars, retry bounded at 4000.
  const longText = `START_${"a".repeat(3000)}_${"b".repeat(3000)}_VERIFIED_TAIL`;
  const ready = { ...thread, status: "idle" as const, activeBackgroundAgentCount: 0 };
  threads.set(thread.id, ready);
  observed.reportRefusal = fixture.refusals.invalid;
  const finalReq = requestTurn(thread.id, [{ type: "text", text: "child done", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, finalReq, "final");
  finishTurn(thread.id, "final", longText);
  await harness.behavior.emitThreadEvent("thread.idle", { thread: ready, lastAssistantText: longText });
  const retriedSummary = String(observed.posts.at(-1)?.summary ?? "");
  assert.equal(observed.posts.at(-1)?.status, "idle");
  assert.ok(retriedSummary.length > 0 && retriedSummary.length <= 4000);
  assert.ok(retriedSummary.startsWith("START_"));
  assert.ok(retriedSummary.endsWith("_VERIFIED_TAIL"));
});

async function emitIdleReply(t: TestContext, text: string, prepare?: (observed: Awaited<ReturnType<typeof contextMock>>["observed"]) => void) {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const host = fake(t, fetcher);
  await connect(host);
  observed.commands = fixture.commands.commands;
  await host.cli("sync-now");
  prepare?.(observed);
  const thread = host.threads.get("thr_new")!;
  await host.harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: text });
  return { observed, host, post: observed.posts.at(-1) };
}

const webhookUrls = [
  "https://hooks.slack.com/services/T123/B456/fixtureSecret",
  "https://discord.com/api/webhooks/123/discordSecret",
  "https://discordapp.com/api/webhooks/456/legacySecret",
  "https://tenant.webhook.office.com/webhookb2/teamsSecret/IncomingWebhook/key/id",
  "https://prod-01.westus.logic.azure.com/workflows/flowId/triggers/manual/paths/invoke?sig=flowSecret",
  "https://hooks.zapier.com/hooks/catch/123/zapierSecret/",
];
const webhookText = webhookUrls.join(" ");
const safeWebhookText = webhookUrls.map(() => "[redacted webhook]").join(" ");

test("live read output reaches MCP with webhook credentials removed", async t => {
  const { observed, texts, cli } = await waveHost(t);
  texts.set("thr_existing", webhookText);
  observed.readRequests = [{ requestId: "hooks", kind: "inspect", externalThreadId: "thr_existing", sections: ["output"] }];
  await cli("sync-now");
  assert.deepEqual(observed.reads[0].result?.output, { text: safeWebhookText, truncated: false });
});

test("redacts webhooks before clipping, queuing and sending summaries and full reports", async t => {
  const reply = `${webhookText} ${"x".repeat(SUMMARY_LIMIT)} ${webhookText}`;
  const { observed, host } = await emitIdleReply(t, reply, current => { current.reportHttpStatus = 503; });
  const attempt = observed.attempts.at(-1)!;
  const queued = host.storage.database().prepare("SELECT payload FROM reports WHERE payload IS NOT NULL").pluck().get() as string;
  const safe = reply.replaceAll(webhookText, safeWebhookText);
  for (const report of [JSON.parse(queued), attempt]) {
    assert.equal(report.summary, boundSummary(safe));
    assert.equal(report.fullReport, safe);
    assert.doesNotMatch(JSON.stringify(report), /Secret|T123|B456|flowId/);
  }
  observed.commands = [];
  await host.cli("sync-now");
  assert.deepEqual(observed.posts.at(-1), attempt);
});

test("scrubs webhook URLs from pre-upgrade queued reports before the first retry", async t => {
  const { observed, host } = await emitIdleReply(t, "Offline", current => { current.reportHttpStatus = 503; });
  const previous = observed.attempts.at(-1)!;
  // Start the clipped tail at the secret itself, with no hostname left to match.
  const tailLength = boundSummary("y".repeat(SUMMARY_LIMIT + 1)).split("\n").at(-1)!.length;
  const padding = "y".repeat(tailLength - "fixtureSecret ".length);
  const fullReport = `${webhookText} ${"x".repeat(SUMMARY_LIMIT)} ${webhookUrls[0]} ${padding}`;
  const summary = boundSummary(fullReport);
  assert.ok(summary.endsWith("\n\nfixtureSecret " + padding));
  const safe = fullReport.replaceAll(webhookText, safeWebhookText).replace(webhookUrls[0], "[redacted webhook]");
  host.storage.database().prepare("UPDATE reports SET payload = ? WHERE payload IS NOT NULL")
    .run(JSON.stringify({ ...previous, summary, fullReport }));
  observed.commands = [];
  await host.cli("sync-now");
  assert.deepEqual(observed.posts.at(-1), { ...previous, summary: boundSummary(safe), fullReport: safe });
});

test("omits fullReport when the redacted reply fits in the summary", async t => {
  const { post } = await emitIdleReply(t, "Parser updated.");
  assert.equal(post?.status, "idle");
  assert.equal(post?.summary, "Parser updated.");
  assert.equal(Object.hasOwn(post ?? {}, "fullReport"), false);
});

test("sends the clipped summary and the redacted full reply when it exceeds 7500 characters", async t => {
  const reply = `Bearer ${refreshValue} OUTCOME ${"a".repeat(20_000)} ${firstAccess} ${"b".repeat(1_500)} checked on staging.`;
  assert.ok(reply.length > SUMMARY_LIMIT && reply.length < FULL_REPORT_LIMIT);
  const { post } = await emitIdleReply(t, reply);
  const summary = String(post?.summary ?? "");
  const fullReport = String(post?.fullReport ?? "");
  assert.equal(post?.status, "idle");
  assert.ok(summary.length > 0 && summary.length <= SUMMARY_LIMIT);
  assert.ok(summary.includes("[… earlier detail omitted …]"));
  assert.ok(summary.startsWith("Bearer [redacted]"));
  assert.ok(summary.endsWith("checked on staging."));
  assert.equal(fullReport.includes(firstAccess), false);
  assert.equal(fullReport.includes(refreshValue), false);
  assert.ok(fullReport.includes("[redacted]"));
  assert.ok(fullReport.includes("OUTCOME"));
  assert.ok(fullReport.endsWith("checked on staging."));
  assert.ok(fullReport.length > SUMMARY_LIMIT && fullReport.length <= FULL_REPORT_LIMIT);
});

test("bounds fullReport when the redacted reply exceeds 200000 characters", async t => {
  const reply = `BEGIN ${"q".repeat(FULL_REPORT_LIMIT)} END_MARK`;
  const { post } = await emitIdleReply(t, reply);
  const fullReport = String(post?.fullReport ?? "");
  assert.ok(fullReport.length <= FULL_REPORT_LIMIT);
  assert.ok(fullReport.startsWith("BEGIN "));
  assert.ok(fullReport.endsWith("END_MARK"));
  assert.ok(fullReport.includes("[… earlier detail omitted …]"));
  assert.ok(String(post?.summary ?? "").length <= SUMMARY_LIMIT);
});

test("retries the same report without fullReport when an older server rejects the field", async t => {
  const reply = `LEGACY ${"r".repeat(8_000)} DONE`;
  for (const rejection of ["unrecognized", "unrecognized-rpc", 413] as const) {
    const { observed, post } = await emitIdleReply(t, reply, current => { current.rejectFullReport = rejection; });
    const attempts = observed.attempts.filter(attempt => attempt.summary === post?.summary || attempt.fullReport);
    const rejected = attempts.find(attempt => attempt.fullReport);
    assert.ok(rejected?.reportId);
    assert.equal(post?.reportId, rejected.reportId);
    assert.equal(Object.hasOwn(post ?? {}, "fullReport"), false);
    assert.ok(String(post?.summary ?? "").length > 4000 && String(post?.summary ?? "").length <= SUMMARY_LIMIT);
    assert.equal(attempts.filter(attempt => attempt.reportId === rejected.reportId).length, 2);
  }
});

test("retries a rejected fullReport on a 4000-character server without looping", async t => {
  const reply = `BOTH ${"r".repeat(8_000)} DONE`;
  const { observed, post } = await emitIdleReply(t, reply, current => {
    current.rejectFullReport = "unrecognized";
    current.legacySummaryServer = true;
  });
  const attempts = observed.attempts.filter(attempt => String(attempt.summary ?? "").includes("BOTH") || attempt.fullReport);
  const reportId = attempts[0]?.reportId;
  assert.equal(attempts.length, 3);
  assert.ok(attempts.every(attempt => attempt.reportId === reportId));
  assert.equal(Object.hasOwn(attempts[0], "fullReport"), true);
  assert.equal(Object.hasOwn(attempts[1], "fullReport"), false);
  assert.ok(String(attempts[1].summary).length > 4000);
  assert.equal(Object.hasOwn(post ?? {}, "fullReport"), false);
  assert.ok(String(post?.summary ?? "").length <= 4000);
  assert.ok(String(post?.summary ?? "").startsWith("BOTH"));
  assert.ok(String(post?.summary ?? "").endsWith("DONE"));
});

test("replays a stored fullReport with the same report id after restart", async t => {
  const reply = `PERSIST ${"p".repeat(8_000)} END`;
  const { observed, host } = await emitIdleReply(t, reply, current => { current.reportHttpStatus = 503; });
  const failed = observed.attempts.at(-1);
  assert.equal(typeof failed?.fullReport, "string");
  assert.equal(String(failed?.fullReport).includes("PERSIST"), true);
  assert.match(JSON.parse(await host.cli("status")).lastError, /failed/i);
  await host.reload();
  await host.cli("sync-now");
  assert.deepEqual(observed.attempts.at(-1), failed);
  assert.equal(observed.attempts.at(-1)?.reportId, failed?.reportId);
  assert.equal(JSON.parse(await host.cli("status")).lastError, null);
});

test("sends fullReport on a done-task addendum", async t => {
  const { observed, fetcher } = await contextMock(t);
  const { harness, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
  await connect({ cli, finish });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const thread = { ...threads.get("thr_new")!, status: "idle" as const };
  threads.set(thread.id, thread);
  const prUrl = "https://github.com/example/test/pull/7447";
  linkPr(harness, thread, prUrl, "merged");
  finishTurn(thread.id, "start", `Merged ${prUrl}`);
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `Merged ${prUrl}` });
  assert.equal(observed.posts.at(-1)?.status, "done");
  assert.equal(Object.hasOwn(observed.posts.at(-1) ?? {}, "fullReport"), false);
  const addendum = `ADDENDUM ${"m".repeat(8_000)} CHECKED`;
  const requestId = requestTurn(thread.id, [{ type: "text", text: "verify the merge", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, requestId, "addendum-turn");
  finishTurn(thread.id, "addendum-turn", addendum);
  assert.ok(records.some(record => record.type === "turn/completed"));
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: addendum });
  const post = observed.posts.at(-1);
  assert.equal(post?.status, "done");
  assert.equal(post?.fullReport, addendum);
  assert.ok(String(post?.summary ?? "").length <= SUMMARY_LIMIT);
  assert.ok(String(post?.summary ?? "").startsWith("ADDENDUM"));
  assert.ok(String(post?.summary ?? "").endsWith("CHECKED"));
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
  assert.equal(observed.posts.at(-1)?.status, "idle");
  const basePosts = observed.posts.length;

  // System retry of a genuine system request IS allowed.
  const rootSysReq = requestTurn(thread.id, [{ type: "text", text: "run staging walk", mentions: [] }], { initiator: "system" });
  const sysRetryReq = requestTurn(thread.id, [{ type: "text", text: "run staging walk", mentions: [] }], {
    initiator: "system", retryOfRequestId: rootSysReq,
  });
  acceptTurn(thread.id, sysRetryReq, "sys-retry-turn");
  finishTurn(thread.id, "sys-retry-turn", "Retried automated staging walk passed.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Retried automated staging walk passed." });
  assert.equal(observed.posts.length, basePosts + 1);
  assert.equal(observed.posts.at(-1)?.summary, "Retried automated staging walk passed.");
  const afterRetry = observed.posts.length;

  // F11: Private human turn writes secret text; later system turn completes with NO assistant message of its own.
  const humanReq = requestTurn(thread.id, [{ type: "text", text: "private question", mentions: [] }], { initiator: "user" });
  acceptTurn(thread.id, humanReq, "human-turn");
  finishTurn(thread.id, "human-turn", "TOP_SECRET_PRIVATE_ANSWER");
  texts.set(thread.id, "TOP_SECRET_PRIVATE_ANSWER");
  const emptySysReq = requestTurn(thread.id, [{ type: "text", text: "empty system tick", mentions: [] }], { initiator: "system" });
  acceptTurn(thread.id, emptySysReq, "empty-sys-turn");
  finishTurn(thread.id, "empty-sys-turn");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "TOP_SECRET_PRIVATE_ANSWER" });
  assert.equal(observed.posts.length, afterRetry);

  // F12: System-initiated retry of a human request MUST also stay blocked.
  const retryReq = requestTurn(thread.id, [{ type: "text", text: "private question", mentions: [] }], {
    initiator: "system", retryOfRequestId: humanReq,
  });
  acceptTurn(thread.id, retryReq, "human-retry-turn");
  finishTurn(thread.id, "human-retry-turn", "TOP_SECRET_RETRIED_ANSWER");
  texts.set(thread.id, "TOP_SECRET_RETRIED_ANSWER");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "TOP_SECRET_RETRIED_ANSWER" });
  assert.equal(observed.posts.length, afterRetry);

  // Reload recovery must also refuse both turns.
  observed.commands = [];
  await reload();
  await cli("sync-now");
  assert.equal(observed.posts.length, afterRetry);
  assert.equal(records.some(r => r.type === "turn/completed"), true);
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
    assert.equal(observed.posts.at(-1)?.status, "running");

    // Child finishes silently without emitting thread.idle. Next ordinary sync-now must settle running -> idle!
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "idle");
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
    linkPr(harness, thread, prUrl, "closed");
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
    linkPr(await reload(), thread, prUrl);
    await cli("sync-now");
    const recovered = observed.posts.slice(basePosts);
    assert.equal(recovered.length, 3);
    assert.deepEqual([recovered[0]?.prUrl, recovered[0]?.prState], [prUrl, "open"]);
    assert.equal(recovered[1]?.summary, "Offline automated check 1 passed.");
    assert.equal(recovered[2]?.summary, `Reopened ${prUrl}`);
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
    linkPr(harness, thread, "https://github.com/example/test/pull/7788");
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
    linkPr(await reload(), thread, "https://github.com/example/test/pull/7788");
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
    assert.equal(observed.posts.at(-1)?.status, "running");

    // Human gets a private answer while idle event is missed, then child clears.
    const humanReq = requestTurn(thread.id, [{ type: "text", text: "private q", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, humanReq, "private-turn");
    finishTurn(thread.id, "private-turn", "PRIVATE_WHILE_IDLE_SECRET");
    texts.set(thread.id, "PRIVATE_WHILE_IDLE_SECRET");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "idle");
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
    linkPr(harness, baseThread, prUrl, "closed");
    finishTurn(baseThread.id, "start", `Closed ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(baseThread.id)!, lastAssistantText: `Closed ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.prState, "closed");

    // F34 + F24 + F31: Missed earlier automated check + missed older Close (with distinct summary), followed by a provider-confirmed reopen.
    const missedCheckReq = requestTurn(baseThread.id, [{ type: "text", text: "missed check", mentions: [] }], { initiator: "system" });
    acceptTurn(baseThread.id, missedCheckReq, "missed-check");
    finishTurn(baseThread.id, "missed-check", "Earlier missed check before live reopen.");
    const missedCloseReq = requestTurn(baseThread.id, [{ type: "text", text: "old close", mentions: [] }], { initiator: "system" });
    acceptTurn(baseThread.id, missedCloseReq, "old-close");
    finishTurn(baseThread.id, "old-close", `Closed ${prUrl}\nOld missed close note.`);
    const reopenReq = requestTurn(baseThread.id, [{ type: "text", text: "reopen", mentions: [] }], { initiator: "system" });
    acceptTurn(baseThread.id, reopenReq, "live-reopen");
    finishTurn(baseThread.id, "live-reopen", `Reopened ${prUrl}`);
    linkPr(harness, baseThread, prUrl);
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
    linkPr(await reload(), baseThread, prUrl);
    await cli("sync-now");
    const afterPosts = observed.posts.slice(postsBefore);
    assert.equal(afterPosts.some(p => p.summary === "Earlier missed check before live reopen."), true);
    assert.equal(afterPosts.some(p => String(p.summary ?? "").includes("Old missed close note.")), true);
    assert.equal(afterPosts.some(p => String(p.summary ?? "").includes(`Closed ${prUrl}`)), true);
    assert.equal(afterPosts.some(p => p.summary === "Legacy manager verification passed."), true);
    assert.equal(afterPosts.some(p => p.prState === "closed"), false);
    assert.ok(afterPosts.every(p => p.prState === undefined || p.prState === "open"));
    assert.equal(afterPosts.some(p => String(p.summary ?? "").includes("PRIVATE_BURST_")), false);
  }

  // F40 & F41: Older missed PR A does not replace newer live PR B, and an earlier mention cannot override provider state.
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
    linkPr(harness, thread, prA, "closed");
    finishTurn(thread.id, "start", `Closed ${prA}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Closed ${prA}` });

    // Missed older PR A mention + missed older Close on PR B, followed by live PR B open + live explicit Reopen on PR B (already open!).
    const rOldA = requestTurn(thread.id, [{ type: "text", text: "old A", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rOldA, "old-a");
    finishTurn(thread.id, "old-a", `Opened ${prA}\nOld PR A note.`);
    const rLiveB = requestTurn(thread.id, [{ type: "text", text: "new B", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rLiveB, "live-b");
    linkPr(harness, thread, prB);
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
    linkPr(f51Harness, thread, prB);
    await cli("sync-now");
    const recovered = observed.posts.slice(postsBefore);
    assert.equal(recovered.some(p => String(p.summary ?? "").includes("Old PR A note.")), true);
    assert.equal(recovered.some(p => String(p.summary ?? "").includes("Missed close B note.")), true);
    assert.equal(recovered.some(p => p.prUrl === prA), false);
    assert.equal(recovered.some(p => p.prState === "closed"), false);

    // F51 & F52: Missed earlier explicit turn whose PR URL and state AGREE with the newer live state still delivers its unique verification text.
    const rMissedMerge = requestTurn(thread.id, [{ type: "text", text: "missed merge", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rMissedMerge, "missed-merge-b");
    finishTurn(thread.id, "missed-merge-b", `Merged ${prB}\nStaging verification failed on step 2.`);
    const rLiveMerge = requestTurn(thread.id, [{ type: "text", text: "live merge", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rLiveMerge, "live-merge-b");
    linkPr(f51Harness, thread, prB, "merged");
    finishTurn(thread.id, "live-merge-b", `Merged ${prB}`);
    const beforeLiveMerge = observed.posts.length;
    await f51Harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Merged ${prB}` });
    assert.deepEqual(observed.posts.slice(beforeLiveMerge).map(p => [p.status, p.prState, p.summary]), [["done", "merged", `Merged ${prB}`]]);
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
    linkPr(harness, thread, prUrl);
    finishTurn(thread.id, "start", `Opened ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Opened ${prUrl}` });

    const rCheck = requestTurn(thread.id, [{ type: "text", text: "bg check", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rCheck, "open-pr-bg");
    finishTurn(thread.id, "open-pr-bg", "Verification while PR open after child clears.");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    observed.commands = [];
    linkPr(await reload(), thread, prUrl);
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "running");
    assert.equal(observed.posts.at(-1)?.summary, "Verification while PR open after child clears.");
    // Child clears without another idle event; next ordinary unchanged-inventory sync-now MUST settle back to pr_opened!
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "pr_opened");

    // F42, F47, F48, F49, F50: Open-PR thread reports running while child active, enters error (clears back to pr_opened and deletes pending ID),
    // and when it later returns to idle with updatedAt > reconcileUpdatedAt, ordinary poll settles once then stops re-scanning.
    const reconciledUpdatedAt = threads.get(thread.id)!.updatedAt;
    const rCheck2 = requestTurn(thread.id, [{ type: "text", text: "bg check 2", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, rCheck2, "open-pr-bg-2");
    finishTurn(thread.id, "open-pr-bg-2", "Paused open-PR check that then errors.");
    const deferredUpdatedAt = threads.get(thread.id)!.updatedAt;
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    const f47Reloaded = await reload();
    linkPr(f47Reloaded, thread, prUrl);
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "running");
    assert.equal(observed.posts.at(-1)?.summary, "Paused open-PR check that then errors.");
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "error", activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "pr_opened");
    const f47EventsWhileErrored = f47Reloaded.inspection.sdk.callsTo("threads.events.list").length;
    await cli("sync-now");
    assert.equal(f47Reloaded.inspection.sdk.callsTo("threads.events.list").length, f47EventsWhileErrored);
    // F49: Prove error cleared pendingDoneThreads: at updatedAt === reconciledUpdatedAt, idle poll makes 0 event calls.
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "idle", updatedAt: reconciledUpdatedAt });
    await cli("sync-now");
    assert.equal(f47Reloaded.inspection.sdk.callsTo("threads.events.list").length, f47EventsWhileErrored);
    // F48 & F50: With the actual deferredUpdatedAt > reconciledUpdatedAt, ordinary poll finishes once then stops re-scanning!
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "idle", updatedAt: deferredUpdatedAt });
    await cli("sync-now");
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
    assert.equal(observed.reports.at(-1)?.status, "idle");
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
    threads.set(thread.id, { ...threads.get(thread.id)!, archivedAt: null, status: "idle", updatedAt: threads.get(thread.id)!.updatedAt + 5 });
    await cli("sync-now");
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "error", updatedAt: threads.get(thread.id)!.updatedAt + 10 });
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

test("keeps quiet resumable turns idle across archives until a PR is terminal, stays loop-safe, preserves privacy fences, blocks casual PR citations, and avoids duplicating reply guidance", async t => {
  // 1. Quiet resumable turn -> idle (not done), no loop, no fast-polling, automated continuation stays idle, private turns/interactions/errors blocked, follow-up resumes, archive -> idle without duplicate summary.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn, lastRequest } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    const longReply = `VERDICT: Ready.\n${"x".repeat(4500)}\n${"y".repeat(4500)}\nChecked: unit tests. Not checked: mobile.`;
    finishTurn(thread.id, "start", longReply);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: longReply });
    const firstPost = observed.posts.at(-1)!;
    assert.equal(firstPost.status, "idle");
    assert.equal(firstPost.prUrl, undefined);
    assert.ok(String(firstPost.summary).startsWith("VERDICT: Ready."));
    assert.ok(String(firstPost.summary).endsWith("Checked: unit tests. Not checked: mobile."));
    assert.ok(String(firstPost.summary).length <= 7500);

    // Repeated thread.idle and periodic sync-now must NOT convert idle -> done or spin events.list!
    const countAfterFirst = observed.reports.length;
    observed.commands = [];
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: longReply });
    await cli("sync-now");
    const eventsAfterSettle = harness.inspection.sdk.callsTo("threads.events.list").length;
    await cli("sync-now");
    await cli("sync-now");
    assert.equal(observed.reports.length, countAfterFirst);
    assert.equal(harness.inspection.sdk.callsTo("threads.events.list").length, eventsAfterSettle);

    // Automated continuation delivers new summary still as idle (unarchived, no PR).
    const sysReq = requestTurn(thread.id, [{ type: "text", text: "child verification complete", mentions: [] }], { initiator: "agent" });
    acceptTurn(thread.id, sysReq, "auto-cont");
    finishTurn(thread.id, "auto-cont", "Automated verification note.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Automated verification note." });
    assert.equal(observed.posts.at(-1)?.status, "idle");
    assert.equal(observed.posts.at(-1)?.summary, "Automated verification note.");
    const countAfterAuto = observed.reports.length;

    // Private human turn, private interaction, and private failure on settled idle thread MUST NOT leak or clobber idle.
    const humanReq = requestTurn(thread.id, [{ type: "text", text: "private side chat", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, humanReq, "human-side");
    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread: threads.get(thread.id)!,
      interaction: {
        id: "int-private-idle", threadId: thread.id, turnId: "human-side", createdAt: 0, resolvedAt: null,
        statusReason: null, resolution: null, status: "pending", providerId: "provider", providerRequestId: "req",
        providerThreadId: "provider-thread", payload: { kind: "user_question", questions: [
          { id: "q1", prompt: "PRIVATE_IDLE_QUESTION", allowFreeText: true, multiSelect: false },
        ] },
      },
    });
    finishTurn(thread.id, "human-side", "PRIVATE_IDLE_ANSWER");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "PRIVATE_IDLE_ANSWER" });
    await harness.behavior.emitThreadEvent("thread.failed", { thread: { ...threads.get(thread.id)!, status: "error", latestAttentionAt: 99 }, error: "PRIVATE_IDLE_ERROR" });
    assert.equal(observed.reports.length, countAfterAuto);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_IDLE_/);

    // Approved Context follow-up resumes running -> idle, then archiving reports idle WITHOUT re-sending the summary.
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Follow up on edge case.",
      outboxId: "msg-idle-1", idempotencyKey: "msg-idle-1" }];
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "running");
    finishTurn(thread.id, lastRequest(), "Follow-up answer ready.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Follow-up answer ready." });
    assert.equal(observed.posts.at(-1)?.status, "idle");
    assert.equal(observed.posts.at(-1)?.summary, "Follow-up answer ready.");

    // Archiving a message-resumed settled idle thread (observed via periodic sync) -> archived with NO duplicate summary.
    const postsBeforeArchive = observed.posts.length;
    threads.set(thread.id, { ...threads.get(thread.id)!, archivedAt: 1796150009000 });
    observed.commands = [];
    await cli("sync-now");
    assertArchived(observed.reports.at(-1));
    assert.equal(observed.reports.at(-1)?.summary, undefined);
    assert.equal(observed.posts.length, postsBeforeArchive);
  }

  // 2. Live thread.archived event on settled idle & pr_opened threads, plus offline missed continuation + archive in one archive report.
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
    finishTurn(thread.id, "start", "Initial research summary.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial research summary." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    // Offline automated continuation completes, then thread is archived while offline -> delivered as one archive report with summary!
    const req = requestTurn(thread.id, [{ type: "text", text: "final check", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, req, "final-auto");
    finishTurn(thread.id, "final-auto", "Final automated check before archive.");
    threads.set(thread.id, { ...threads.get(thread.id)!, archivedAt: 1796150010000 });
    observed.commands = [];
    const reportsBefore = observed.reports.length;
    await reload();
    await cli("sync-now");
    const afterArchiveReports = observed.reports.slice(reportsBefore);
    assert.equal(afterArchiveReports.length, 1);
    assertArchived(afterArchiveReports[0]);
    assert.equal(afterArchiveReports[0]?.summary, "Final automated check before archive.");
  }

  // 3. Live thread.archived on settled idle without missed turns -> reports the archive with no duplicate summary; hasRunning is false on settled idle.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled quiet summary.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Settled quiet summary." });
    assert.equal(observed.posts.at(-1)?.status, "idle");
    const archivedThread = { ...threads.get(thread.id)!, archivedAt: 1796150011000 };
    threads.set(thread.id, archivedThread);
    const postsBefore = observed.posts.length;
    await harness.behavior.emitThreadEvent("thread.archived", { thread: archivedThread });
    assertArchived(observed.reports.at(-1));
    assert.equal(observed.reports.at(-1)?.summary, undefined);
    assert.equal(observed.posts.length, postsBefore);
  }

  // 4. Casual PR citations in research prose do NOT hijack prUrl or flip to pr_opened/done; open-PR thread ignores casual older PR citations.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    const researchReply = "Delayed notice for PR #7657 (see https://github.com/example/test/pull/7657). Recommend keeping the current guard.";
    finishTurn(thread.id, "start", researchReply);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: researchReply });
    assert.equal(observed.posts.at(-1)?.status, "idle");
    assert.equal(observed.posts.at(-1)?.prUrl, undefined);
    assert.equal(observed.posts.at(-1)?.prState, undefined);

    // Now an automated continuation opens its own PR, and a subsequent continuation casually cites PR #7657 -> tracked PR stays #8001!
    const ownPr = "https://github.com/example/test/pull/8001";
    linkPr(harness, threads.get(thread.id)!, ownPr);
    const openReq = requestTurn(thread.id, [{ type: "text", text: "open pr", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, openReq, "open-own");
    finishTurn(thread.id, "open-own", `Opened ${ownPr}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Opened ${ownPr}` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prUrl, ownPr);

    const citeReq = requestTurn(thread.id, [{ type: "text", text: "compare pr", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, citeReq, "cite-old");
    finishTurn(thread.id, "cite-old", "Compared against https://github.com/example/test/pull/7657 — all checks green.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Compared against https://github.com/example/test/pull/7657 — all checks green." });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prUrl, undefined);
    assert.equal(observed.posts.at(-1)?.summary, "Compared against https://github.com/example/test/pull/7657 — all checks green.");
  }

  // 5. Prompt guidance avoids duplicating closing sentence when Context's server already includes it.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    const closingOnly = "End your final reply with what you checked, where, and what you did not check.";
    const both = `Open your final reply with the verdict, recommendations, and any decisions needed. ${closingOnly}`;
    observed.commands = [
      { ...start, outboxId: "dedup-1", idempotencyKey: "dedup-1", taskId: "task-d1", text: `Review the parser.\n\n${closingOnly}` },
      { ...start, outboxId: "dedup-2", idempotencyKey: "dedup-2", taskId: "task-d2", text: `Review the lexer.\n\n${both}` },
    ];
    await cli("sync-now");
    const spawns = harness.inspection.sdk.callsTo("threads.spawn").map(call => String((call[0] as Parameters<Sdk["threads"]["spawn"]>[0]).prompt ?? ""));
    assert.equal(spawns.length, 2);
    assert.equal(spawns[0].split(closingOnly).length - 1, 1);
    assert.ok(spawns[0].includes("Open your final reply with the verdict, recommendations, and any decisions needed."));
    assert.equal(spawns[1].split(closingOnly).length - 1, 1);
    assert.equal(spawns[1].split("Open your final reply with").length - 1, 1);
  }

  // 6. Journal.hasRunning returns false for settled idle rows (no 5s fast-poll spin).
  {
    const { bb, harness } = createFakePluginHost();
    t.after(() => harness.lifecycle.dispose());
    const journal = new Journal(bb.storage);
    const db = bb.storage.database();
    db.prepare("INSERT INTO tracking (scope, threadId, taskId, status, turn, idleSeq) VALUES (?, ?, ?, 'idle', 1, 4)")
      .run("scope", "thr_settled_idle", "task_idle");
    assert.equal(journal.hasRunning("scope"), false);
    assert.equal(journal.settledIdleCandidates("scope").length, 1);
    assert.equal(journal.recoverableThreads("scope", true).length, 0);
  }
});

test("v1.2.2 Astra findings F1-F10: restart privacy, periodic idle=0 recovery, v1.2.1 upgrade takeover guard, bg-active continuations/follow-ups, archiving running follow-ups & superseded tasks, and negated PR verbs", async t => {
  // F1: Parent goes idle with bg agent before turn/completed (idleSeq=0), runner restarts, private human turn finishes, child clears -> ZERO private leak!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, texts, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Waiting before completion." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    await reload();
    const hReq = requestTurn(thread.id, [{ type: "text", text: "private question", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, hReq, "priv-f1");
    finishTurn(thread.id, "priv-f1", "TOP_SECRET_F1_AFTER_RESTART");
    texts.set(thread.id, "TOP_SECRET_F1_AFTER_RESTART");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    observed.commands = [];
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.doesNotMatch(JSON.stringify(observed.reports), /TOP_SECRET_F1_AFTER_RESTART/);
  }

  // F2: Unarchived start emits idle before turn/completed (idleSeq=0), later completion recorded without another idle event -> periodic sync recovers it!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Preliminary pause." });
    assert.equal(observed.posts.at(-1)?.status, "idle");
    finishTurn(thread.id, "start", "Final answer recorded later.");
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "idle");
    assert.equal(observed.posts.at(-1)?.summary, "Final answer recorded later.");
  }

  // F3: Direct upgrade from v1.2.1 (idle row with idleSeq > 0 while child is still active) blocks takeover by another conversation!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, run, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled before simulated 1.2.1 active child.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Settled before simulated 1.2.1 active child." });
    // Simulate a v1.2.1 upgraded row where status='idle', idleSeq>0, and BB still has activeBackgroundAgentCount: 1.
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    observed.commands = [{ ...start, kind: "message", taskId: "task-takeover-f3", externalThreadId: thread.id,
      outboxId: "outbox-f3", idempotencyKey: "idem-f3", text: "Take over." }];
    assert.match((await run("sync-now")).stderr ?? "", /another conversation still needs this BB thread/);
    assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 0);
  }

  // F4: Settled start receives automated continuation whose parent finishes with active child -> reports running, blocks takeover, then settles to idle!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, run, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial settled reply.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial settled reply." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    const contReq = requestTurn(thread.id, [{ type: "text", text: "auto wake", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, contReq, "auto-bg-f4");
    finishTurn(thread.id, "auto-bg-f4", "Started child verifier.");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Started child verifier." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    observed.commands = [{ ...start, kind: "message", taskId: "task-takeover-f4", externalThreadId: thread.id,
      outboxId: "outbox-f4", idempotencyKey: "idem-f4", text: "Hijack during child." }];
    assert.match((await run("sync-now")).stderr ?? "", /another conversation still needs this BB thread/);
    assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 0);

    observed.commands = [];
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "idle");
    assert.equal(observed.posts.at(-1)?.summary, "Started child verifier.");
  }

  // F5: Message-resumed follow-up finishes with active child -> reports running, blocks takeover, settles to idle when child clears!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, run, finish, threads, finishTurn, lastRequest } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial reply.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial reply." });

    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Run check with child.",
      outboxId: "msg-f5", idempotencyKey: "msg-f5" }];
    await cli("sync-now");
    finishTurn(thread.id, lastRequest(), "Follow-up waiting on child.");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Follow-up waiting on child." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    observed.commands = [{ ...start, kind: "message", taskId: "task-takeover-f5", externalThreadId: thread.id,
      outboxId: "outbox-f5-takeover", idempotencyKey: "idem-f5-takeover", text: "Hijack follow-up." }];
    assert.match((await run("sync-now")).stderr ?? "", /another conversation still needs this BB thread/);

    observed.commands = [];
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "idle");
    assert.equal(observed.posts.at(-1)?.summary, "Follow-up waiting on child.");
  }

  // F6: Archiving a message-resumed thread while follow-up is queued (not yet accepted) reports the archive immediately.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial reply.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial reply." });

    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => ({
      ok: true, delivery: "queued",
      queuedMessage: makeQueueEntry({ threadId, originPluginId: "bb-plugin-context-runner", content: input }),
    }));
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Queued follow-up.",
      outboxId: "msg-f6", idempotencyKey: "msg-f6" }];
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "running");
    const archivedThread = { ...threads.get(thread.id)!, status: "active" as const, archivedAt: 1796150099000 };
    threads.set(thread.id, archivedThread);
    await harness.behavior.emitThreadEvent("thread.archived", { thread: archivedThread });
    assertArchived(observed.reports.at(-1));
  }

  // F108: Live thread.archived arrives while accepted follow-up foreground turn is still active with 0 children ->
  // MUST defer settlement and deliver the final answer once the foreground turn finishes!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial reply.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial reply." });

    let followUpReq = "";
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      followUpReq = requestTurn(threadId, input);
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Accepted follow-up.",
      outboxId: "msg-f108", idempotencyKey: "msg-f108" }];
    await cli("sync-now");
    observed.commands = [];
    acceptTurn(thread.id, followUpReq, "fu-f108");
    const archivedThread = { ...threads.get(thread.id)!, status: "active" as const, archivedAt: 1796150099108, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, archivedThread);
    await harness.behavior.emitThreadEvent("thread.archived", { thread: archivedThread });
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    finishTurn(thread.id, "fu-f108", "F108 archived follow-up final answer.");
    threads.set(thread.id, { ...archivedThread, status: "idle" });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "F108 archived follow-up final answer." });
    assertArchived(observed.reports.at(-1));
    assert.equal(observed.reports.at(-1)?.summary, "F108 archived follow-up final answer.");
  }

  // F7: Task A settles idle, Task B takes over thread, user archives thread -> BOTH Task A and Task B receive the archive!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn, lastRequest } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Task A settled.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Task A settled." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    observed.commands = [{ ...start, kind: "message", taskId: "task-b-f7", externalThreadId: thread.id,
      outboxId: "msg-b-f7", idempotencyKey: "msg-b-f7", text: "Task B question." }];
    await cli("sync-now");
    finishTurn(thread.id, lastRequest(), "Task B settled.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Task B settled." });
    assert.equal(observed.posts.at(-1)?.taskId, "task-b-f7");
    assert.equal(observed.posts.at(-1)?.status, "idle");

    const beforeArchive = observed.reports.length;
    const archivedThread = { ...threads.get(thread.id)!, archivedAt: 1796150100000 };
    threads.set(thread.id, archivedThread);
    observed.commands = [];
    await cli("sync-now");
    const archiveReports = observed.reports.slice(beforeArchive).filter(r => r.status === "idle" && r.archived === true);
    assert.deepEqual(new Set(archiveReports.map(r => r.taskId)), new Set([start.taskId, "task-b-f7"]));
  }

  // F8: A negated merge phrase cannot change the linked PR state.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    const prUrl = "https://github.com/example/test/pull/12";
    linkPr(harness, thread, prUrl);
    finishTurn(thread.id, "start", `Opened ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Opened ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");

    const negReq = requestTurn(thread.id, [{ type: "text", text: "status check", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, negReq, "neg-f8");
    finishTurn(thread.id, "neg-f8", `I have not yet merged ${prUrl} because CI is running.`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `I have not yet merged ${prUrl} because CI is running.` });
    const qReq2 = requestTurn(thread.id, [{ type: "text", text: "ask markdown", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, qReq2, "q-f22-md");
    finishTurn(thread.id, "q-f22-md", `Merged [the PR](${prUrl})?`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Merged [the PR](${prUrl})?` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prState, "open");
  }

  // F13 & F14: Settled start reused privately with active background agent must NOT flip to running, leak private question, or leak private answer when child clears.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial settled start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial settled start." });
    const reportsAfterSettle = observed.reports.length;

    const humanReq = requestTurn(thread.id, [{ type: "text", text: "private side task", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, humanReq, "priv-bg-f13");
    finishTurn(thread.id, "priv-bg-f13", "PRIVATE_F13_BG_ANSWER");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "PRIVATE_F13_BG_ANSWER" });
    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread: threads.get(thread.id)!,
      interaction: {
        id: "int-f14-private", threadId: thread.id, turnId: "priv-bg-f13", createdAt: 0, resolvedAt: null,
        statusReason: null, resolution: null, status: "pending", providerId: "provider", providerRequestId: "req",
        providerThreadId: "provider-thread", payload: { kind: "user_question", questions: [
          { id: "q1", prompt: "PRIVATE_F14_BG_QUESTION", allowFreeText: true, multiSelect: false },
        ] },
      },
    });
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "PRIVATE_F13_BG_ANSWER" });
    observed.commands = [];
    await cli("sync-now");
    assert.equal(observed.reports.length, reportsAfterSettle);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F13_BG_ANSWER|PRIVATE_F14_BG_QUESTION/);
  }

  // F17 & F36: Live thread.archived failure uses safe archive fallback for unrecognized Error (never leaking private paths)
  // while preserving safe named causes (bbError / RunnerError).
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, fixtureState, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled before archive error.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Settled before archive error." });
    harness.sdk.stub("projects.list", async () => { throw new Error("ENOENT: /clients/acme-secret/repo"); });
    await harness.behavior.emitThreadEvent("thread.archived", { thread: { ...threads.get(thread.id)!, archivedAt: 1796150200000 } });
    const status = JSON.parse(await cli("status"));
    assert.equal(status.lastError, "A BB thread archive could not be processed. BB will reconcile it during sync.");
    assert.doesNotMatch(String(status.lastError), /acme-secret/);

    harness.sdk.stub("projects.list", async () => { throw Object.assign(new Error("private"), { code: "provider_unavailable" }); });
    await harness.behavior.emitThreadEvent("thread.archived", { thread: { ...threads.get(thread.id)!, archivedAt: 1796150200001 } });
    const namedStatus = JSON.parse(await cli("status"));
    assert.match(String(namedStatus.lastError), /configured provider is unavailable/);
    fixtureState.unavailableProjects = false;
  }

  // F18: Archived idle start thread with a stale pending BB interaction during offline recovery reports the archive (not waiting_for_input).
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { reload, cli, finish, threads } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, archivedAt: 1796150300000 };
    threads.set(thread.id, thread);
    observed.commands = [];
    const reloaded = await reload();
    reloaded.sdk.stub("threads.list", async ({ archived }: Parameters<Sdk["threads"]["list"]>[0] = {}) =>
      archived === true ? [{
        ...thread, hasPendingInteraction: true,
        activity: { activeBackgroundAgentCount: 0, activeBackgroundCommandCount: 0, activeGoalCount: 0, activePlanModeCount: 0, activeWorkflowCount: 0 },
      }] : []);
    await cli("sync-now");
    assertArchived(observed.reports.at(-1));
  }

  // F19: Mixed-input follow-up that reported waiting_for_input transitions to running when parent completes with active child, then settles idle when child clears!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial reply.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial reply." });

    const ordinaryInput = [{ type: "text" as const, text: "Private input", mentions: [] }];
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      const req = requestTurn(threadId, [...ordinaryInput, ...input]);
      acceptTurn(threadId, req, "mixed-bg-turn");
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Follow up.",
      outboxId: "msg-f19", idempotencyKey: "msg-f19" }];
    await cli("sync-now");
    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread: threads.get(thread.id)!,
      interaction: {
        id: "int-f19", threadId: thread.id, turnId: "mixed-bg-turn", createdAt: 0, resolvedAt: null,
        statusReason: null, resolution: null, status: "pending", providerId: "provider", providerRequestId: "req",
        providerThreadId: "provider-thread", payload: { kind: "user_question", questions: [
          { id: "q1", prompt: "Mixed question?", allowFreeText: true, multiSelect: false },
        ] },
      },
    });
    assert.equal(observed.reports.at(-1)?.status, "waiting_for_input");

    finishTurn(thread.id, "mixed-bg-turn", "PRIVATE_MIXED_BG_ANSWER");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "PRIVATE_MIXED_BG_ANSWER" });
    assert.equal(observed.reports.at(-1)?.status, "running");

    observed.commands = [];
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.reports.at(-1)?.summary, undefined);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_MIXED_BG_ANSWER/);
  }

  // F20: settledIdleCandidatesForThreads bounds SQLite scans to the active live thread window without scanning unrelated retained idle history.
  {
    const { bb, harness } = createFakePluginHost();
    t.after(() => harness.lifecycle.dispose());
    const journal = new Journal(bb.storage);
    const db = bb.storage.database();
    db.prepare("INSERT INTO tracking (scope, threadId, taskId, status, turn, idleSeq) VALUES (?, ?, ?, 'idle', 1, 2)")
      .run("scope", "thr_shared", "task_a");
    db.prepare("INSERT INTO tracking (scope, threadId, taskId, status, turn, idleSeq) VALUES (?, ?, ?, 'idle', 2, 5)")
      .run("scope", "thr_shared", "task_b");
    db.prepare("INSERT INTO tracking (scope, threadId, taskId, status, turn, idleSeq) VALUES (?, ?, ?, 'idle', 1, 3)")
      .run("scope", "thr_old_offpage", "task_old");
    const rows = journal.settledIdleCandidatesForThreads("scope", ["thr_shared"]);
    assert.equal(rows.length, 2);
    assert.equal(rows.find(r => r.taskId === "task_a")?.isLatest, 0);
    assert.equal(rows.find(r => r.taskId === "task_b")?.isLatest, 1);
    assert.equal(journal.settledIdleCandidatesForThreads("scope", []).length, 0);
  }

  // F21: Private user-question interaction while settled start is temporarily running for an automated continuation with a child is blocked!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial settled start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial settled start." });

    const autoReq = requestTurn(thread.id, [{ type: "text", text: "auto wake", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "auto-f21");
    finishTurn(thread.id, "auto-f21", "Launched child check.");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Launched child check." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    const humanReq = requestTurn(thread.id, [{ type: "text", text: "private side prompt", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, humanReq, "priv-f21");
    const beforeInteraction = observed.reports.length;
    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread: threads.get(thread.id)!,
      interaction: {
        id: "int-f21-priv", threadId: thread.id, turnId: "priv-f21", createdAt: 0, resolvedAt: null,
        statusReason: null, resolution: null, status: "pending", providerId: "provider", providerRequestId: "req",
        providerThreadId: "provider-thread", payload: { kind: "user_question", questions: [
          { id: "q1", prompt: "PRIVATE_F21_QUESTION", allowFreeText: true, multiSelect: false },
        ] },
      },
    });
    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread: threads.get(thread.id)!,
      interaction: {
        id: "int-f21-priv-no-turn", threadId: thread.id, turnId: null, createdAt: 0, resolvedAt: null,
        statusReason: null, resolution: null, status: "pending", providerId: "provider", providerRequestId: "req2",
        providerThreadId: "provider-thread", payload: { kind: "user_question", questions: [
          { id: "q2", prompt: "PRIVATE_F21_NO_TURN_QUESTION", allowFreeText: true, multiSelect: false },
        ] },
      } as unknown as Parameters<typeof harness.behavior.emitThreadEvent<"interaction.pending">>[1]["interaction"],
    });
    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread: threads.get(thread.id)!,
      interaction: {
        id: "int-f21-priv-unaccepted", threadId: thread.id, turnId: "unaccepted-turn", createdAt: 0, resolvedAt: null,
        statusReason: null, resolution: null, status: "pending", providerId: "provider", providerRequestId: "req3",
        providerThreadId: "provider-thread", payload: { kind: "user_question", questions: [
          { id: "q3", prompt: "PRIVATE_F21_UNACCEPTED_QUESTION", allowFreeText: true, multiSelect: false },
        ] },
      },
    });
    assert.equal(observed.reports.length, beforeInteraction);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F21/);
  }

  // F22 & F23: Questions and Markdown links cannot override the linked PR.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    const prUrl = "https://github.com/example/test/pull/12";
    linkPr(harness, thread, prUrl);
    finishTurn(thread.id, "start", `Opened [#12](${prUrl}).`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Opened [#12](${prUrl}).` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prUrl, prUrl);

    const qReq = requestTurn(thread.id, [{ type: "text", text: "ask", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, qReq, "q-f22");
    finishTurn(thread.id, "q-f22", `Have you merged ${prUrl}?`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Have you merged ${prUrl}?` });
    const qReq2 = requestTurn(thread.id, [{ type: "text", text: "ask markdown", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, qReq2, "q-f22-md");
    finishTurn(thread.id, "q-f22-md", `Merged [the PR](${prUrl})?`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: `Merged [the PR](${prUrl})?` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prState, "open");
  }

  // F24: Task A settled idle, offline automated continuation completes, reconnect sync leases Task B message -> Task A receives its missed answer before Task B takes over!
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
    finishTurn(thread.id, "start", "Task A initial settled.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Task A initial settled." });

    // Offline automated continuation for Task A completes.
    const aReq = requestTurn(thread.id, [{ type: "text", text: "auto finish", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, aReq, "auto-f24");
    finishTurn(thread.id, "auto-f24", "Task A missed automated answer.");

    await reload();
    observed.commands = [{ ...start, kind: "message", taskId: "task-b-f24", externalThreadId: thread.id,
      outboxId: "msg-b-f24", idempotencyKey: "msg-b-f24", text: "Task B takeover." }];
    await cli("sync-now");
    assert.equal(observed.posts.some(p => p.taskId === start.taskId && p.summary === "Task A missed automated answer."), true);
    assert.equal(observed.reports.some(r => r.taskId === "task-b-f24" && r.status === "running"), true);
  }

  // F25 & F28: Preliminary empty or nonempty idle recovers newly available output without turn/completed,
  // deduplicates unchanged output, and NEVER leaks private human output even if a later system request has no output yet!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, texts } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Preliminary summary." });
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.reports.at(-1)?.summary, "Preliminary summary.");
    texts.set(thread.id, "Available final output without turn/completed.");
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "idle");
    assert.equal(observed.posts.at(-1)?.summary, "Available final output without turn/completed.");
    const countAfterOutput = observed.posts.length;
    await cli("sync-now");
    assert.equal(observed.posts.length, countAfterOutput);
  }
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, texts, requestTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: null });
    assert.equal(observed.reports.at(-1)?.status, "idle");
    requestTurn(thread.id, [{ type: "text", text: "private human turn", mentions: [] }], { initiator: "user" });
    texts.set(thread.id, "PRIVATE_F28_HUMAN_ANSWER");
    requestTurn(thread.id, [{ type: "text", text: "empty system wake", mentions: [] }], { initiator: "system" });
    const countBefore = observed.posts.length;
    await cli("sync-now");
    assert.equal(observed.posts.length, countBefore);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F28_HUMAN_ANSWER/);
  }

  // F26 & F36: Unrecognized SDK failure during thread.idle reports safe "thread update" message (NOT "thread archive", NOT raw error path).
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    harness.sdk.stub("projects.list", async () => { throw new Error("ENOENT: /clients/private-client-id/repo"); });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: { ...threads.get("thr_new")!, status: "idle" }, lastAssistantText: "Done." });
    const status = JSON.parse(await cli("status"));
    assert.equal(status.lastError, "A BB thread update could not be processed. BB will reconcile it during sync.");
    assert.doesNotMatch(String(status.lastError), /archive|private-client-id/);
  }

  // F27: Unarchived off-page settled idle thread is NOT repeatedly queried via threads.list({ archived: true }) on ordinary periodic syncs!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled before going off-page.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Settled before going off-page." });
    // Push thr_new off the 200-thread openThreads page by adding 205 filler threads ahead of it.
    const existingEntries = [...threads.entries()];
    threads.clear();
    for (let i = 0; i < 205; i++) {
      const id = `thr_f27_filler_${i}`;
      threads.set(id, makeThreadResponse({ id, projectId: project.id, status: "idle", title: id }));
    }
    for (const [id, item] of existingEntries) threads.set(id, item);
    observed.commands = [];
    const reloaded = await reload();
    await cli("sync-now"); // Full sync once
    const archiveLookupsBefore = reloaded.inspection.sdk.callsTo("threads.list")
      .filter(([arg]) => (arg as { archived?: boolean; threadIds?: string[] } | undefined)?.archived === true &&
        Boolean((arg as { threadIds?: string[] }).threadIds?.includes(thread.id))).length;
    await cli("sync-now"); // Ordinary periodic sync 1
    await cli("sync-now"); // Ordinary periodic sync 2
    const archiveLookupsAfter = reloaded.inspection.sdk.callsTo("threads.list")
      .filter(([arg]) => (arg as { archived?: boolean; threadIds?: string[] } | undefined)?.archived === true &&
        Boolean((arg as { threadIds?: string[] }).threadIds?.includes(thread.id))).length;
    assert.equal(archiveLookupsAfter, archiveLookupsBefore);

    // F34: When the off-page thread is later archived with a missed live event and unchanged inventory,
    // the periodic bounded off-page archive sweep discovers the archive!
    threads.set(thread.id, { ...threads.get(thread.id)!, archivedAt: 1796150900000 });
    const realNow = Date.now;
    try {
      Date.now = () => realNow() + 10 * 60_000 + 1;
      await cli("sync-now");
    } finally {
      Date.now = realNow;
    }
    assertArchived(observed.reports.at(-1));
  }

  // F29: Private human turn failure while an automated continuation has an active background child does NOT fail the Context task!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial settled start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial settled start." });

    const autoReq = requestTurn(thread.id, [{ type: "text", text: "auto wake", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "auto-f29");
    finishTurn(thread.id, "auto-f29", "Running verifier child.");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Running verifier child." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    const humanReq = requestTurn(thread.id, [{ type: "text", text: "private turn", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, humanReq, "priv-f29");
    const seq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${seq}`, threadId: thread.id, seq, createdAt: Date.now(), scope: { kind: "turn", turnId: "priv-f29" },
      type: "system/error", data: { code: "unknown", message: "Permission denied on private command" },
    });
    const countBeforeFail = observed.reports.length;
    await harness.behavior.emitThreadEvent("thread.failed", {
      thread: { ...threads.get(thread.id)!, status: "error", latestAttentionAt: 99 }, error: "Permission denied",
    });
    assert.equal(observed.reports.length, countBeforeFail);
  }

  // F30: Parent emits idle before turn/completed while child is active; child clears without turn/completed -> sync clears running to idle!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, texts } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    texts.set(thread.id, "Waiting for child without turn/completed.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Waiting for child without turn/completed." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "idle");
  }

  // F31: Merged PR announcement while a background verifier is still active stays running until verifier clears, then emits done!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const prUrl = "https://github.com/example/test/pull/31";
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    linkPr(harness, thread, prUrl, "merged");
    finishTurn(thread.id, "start", `Merged ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `Merged ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "running");
    assert.equal(observed.posts.at(-1)?.prState, "merged");

    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "done");
    assert.equal(observed.posts.at(-1)?.prState, "merged");
  }

  // F32: An environment-linked PR is reported alongside the summary.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const prUrl = "https://github.com/example/test/pull/32";
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    linkPr(harness, thread, prUrl);
    finishTurn(thread.id, "start", `I opened a PR: ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `I opened a PR: ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prUrl, prUrl);
  }

  // F33: Legacy v1.2.1 unarchived done start transitions to idle when a new automated continuation finishes without a PR!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, storage, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Legacy v1.2.1 completed turn.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Legacy v1.2.1 completed turn." });
    // Simulate a pre-upgrade v1.2.1 row stored as status='done' with no PR and unarchived thread.
    storage.database().prepare("UPDATE tracking SET status = 'done' WHERE threadId = ?").run(thread.id);
    const reloaded = await reload();
    const autoReq = requestTurn(thread.id, [{ type: "text", text: "post-upgrade auto", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "auto-f33");
    finishTurn(thread.id, "auto-f33", "Post-upgrade automated continuation answer.");
    await reloaded.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Post-upgrade automated continuation answer." });
    assert.equal(observed.posts.at(-1)?.status, "idle");
    assert.equal(observed.posts.at(-1)?.summary, "Post-upgrade automated continuation answer.");
  }

  // F29 (stale automated error): Older automated error before idleSeq or superseded by a private human turn does NOT authorize a live private failure!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Settled start." });

    const autoReq = requestTurn(thread.id, [{ type: "text", text: "auto wake", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "auto-f29-stale");
    const errSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${errSeq}`, threadId: thread.id, seq: errSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "auto-f29-stale" },
      type: "provider/error", data: { providerThreadId: "provider-thread", message: "Transient rate limit", errorInfo: { category: "rate-limit", httpStatusCode: null, providerCode: null } },
    });
    finishTurn(thread.id, "auto-f29-stale", "Recovered and launched child.");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Recovered and launched child." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    // Private human turn fails without storing a new error record -> old automated error MUST NOT authorize failing the Context task!
    requestTurn(thread.id, [{ type: "text", text: "private failing turn", mentions: [] }], { initiator: "user" });
    const reportsBefore = observed.reports.length;
    await harness.behavior.emitThreadEvent("thread.failed", {
      thread: { ...threads.get(thread.id)!, status: "error", latestAttentionAt: 123 }, error: "Permission denied",
    });
    assert.equal(observed.reports.length, reportsBefore);
  }

  // F33 (no-text continuation): Legacy v1.2.1 unarchived PR-less done start upgrades to idle even when automated continuation has no assistant text (live & reconcile)!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, storage, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Legacy v1.2.1 done.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Legacy v1.2.1 done." });
    storage.database().prepare("UPDATE tracking SET status = 'done' WHERE threadId = ?").run(thread.id);
    const reloaded = await reload();
    const autoReq = requestTurn(thread.id, [{ type: "text", text: "silent auto", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "silent-f33");
    const doneSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${doneSeq}`, threadId: thread.id, seq: doneSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "silent-f33" },
      type: "turn/completed", data: { providerThreadId: "provider-thread", status: "completed" },
    });
    threads.set(thread.id, { ...threads.get(thread.id)!, updatedAt: 500 });
    observed.commands = [];
    const reportsBefore = observed.reports.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, reportsBefore + 1);
    assert.equal(observed.reports.at(-1)?.status, "idle");
    // Archiving now reports idle, proving the persisted row truly transitioned from 'done' back to 'idle'.
    await reloaded.behavior.emitThreadEvent("thread.archived", { thread: { ...threads.get(thread.id)!, archivedAt: 1796150999000 } });
    assert.equal(observed.reports.length, reportsBefore + 2);
    assertArchived(observed.reports.at(-1));
  }

  // F35 (TOCTOU): Private human turn arriving between history check and threads.output is discarded and NEVER posted to Context!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: null });
    const countBefore = observed.reports.length;
    harness.sdk.stub("threads.output", async () => {
      // Simulate private human turn arriving right as threads.output is read!
      requestTurn(thread.id, [{ type: "text", text: "private race turn", mentions: [] }], { initiator: "user" });
      return { output: "PRIVATE_F35_RACE_ANSWER" };
    });
    await cli("sync-now");
    assert.equal(observed.reports.length, countBefore);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F35_RACE_ANSWER/);
  }

  // F37: Open PR announced while verifier runs + private human turn finishes + verifier clears -> returns to pr_opened (NOT idle) without leaking private text!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const prUrl = "https://github.com/example/test/pull/37";
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    linkPr(harness, thread, prUrl);
    finishTurn(thread.id, "start", `- Opened PR #37: ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `- Opened PR #37: ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "running");
    assert.equal(observed.posts.at(-1)?.prUrl, prUrl);

    // Private human turn completes on parent, then verifier clears.
    const hReq = requestTurn(thread.id, [{ type: "text", text: "private check", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, hReq, "priv-f37");
    finishTurn(thread.id, "priv-f37", "PRIVATE_F37_ANSWER");
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "pr_opened");
    assert.equal(observed.reports.at(-1)?.prState, "open");
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F37_ANSWER/);
  }

  // F38: Background-waiting start reports legitimate waiting_for_input; question resolves & child finishes with missed live idle -> ordinary sync recovers settled idle!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Waiting with child." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread,
      interaction: {
        id: "int-f38", threadId: thread.id, turnId: null, createdAt: 0, resolvedAt: null,
        statusReason: null, resolution: null, status: "pending", providerId: "provider", providerRequestId: "req-f38",
        providerThreadId: "provider-thread", payload: { kind: "user_question", questions: [
          { id: "q1", prompt: "Approve F38 migration?", allowFreeText: true, multiSelect: false },
        ] },
      } as unknown as Parameters<typeof harness.behavior.emitThreadEvent<"interaction.pending">>[1]["interaction"],
    });
    assert.equal(observed.posts.at(-1)?.status, "waiting_for_input");

    // Question resolves and child clears with NO live idle event -> ordinary sync (unchanged inventory) must settle idle!
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    finishTurn(thread.id, "start", "F38 finished after approval.");
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "idle");
    assert.equal(observed.posts.at(-1)?.summary, "F38 finished after approval.");
  }

  // F39: Missed automated continuation with no assistant text that leaves a child running transitions settled idle start to running during reconciliation!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled start before silent child launch.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Settled start before silent child launch." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    // Offline automated continuation completes with NO assistant message and leaves a background child running.
    const autoReq = requestTurn(thread.id, [{ type: "text", text: "spawn child silently", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "silent-bg-f39");
    const doneSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${doneSeq}`, threadId: thread.id, seq: doneSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "silent-bg-f39" },
      type: "turn/completed", data: { providerThreadId: "provider-thread", status: "completed" },
    });
    threads.set(thread.id, { ...thread, updatedAt: 600, activeBackgroundAgentCount: 1 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "running");
  }

  // F40 & F41: The provider supplies the merge even with a query string in the reply.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const prUrl = "https://github.com/example/test/pull/40";
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    linkPr(harness, thread, prUrl);
    finishTurn(thread.id, "start", `Done:\n- Opened PR #40: ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `Done:\n- Opened PR #40: ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prUrl, prUrl);

    const mergeReq = requestTurn(thread.id, [{ type: "text", text: "merge check", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, mergeReq, "merge-f41");
    linkPr(harness, thread, prUrl, "merged");
    finishTurn(thread.id, "merge-f41", `Merged ${prUrl}?tab=conversation`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `Merged ${prUrl}?tab=conversation` });
    assert.equal(observed.posts.at(-1)?.status, "done");
    assert.equal(observed.posts.findLast(post => post.prUrl === prUrl)?.prState, "merged");
  }

  // F42 (P0): Private BB turn emitting an assistant message and finishing with status failed MUST NOT leak partial text on idle with null lastAssistantText!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records, requestTurn, acceptTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    const privReq = requestTurn(thread.id, [{ type: "text", text: "private failing turn", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, privReq, "priv-failed-f42");
    const msgSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${msgSeq}`, threadId: thread.id, seq: msgSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "priv-failed-f42" },
      type: "item/completed", data: { providerThreadId: "provider-thread", item: { id: "m1", type: "agentMessage", text: "PRIVATE_F42_PARTIAL_LEAK" } },
    });
    const failSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${failSeq}`, threadId: thread.id, seq: failSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "priv-failed-f42" },
      type: "turn/completed", data: { providerThreadId: "provider-thread", status: "failed" },
    });
    const before = observed.reports.length;
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: null });
    assert.equal(observed.reports.length, before);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F42_PARTIAL_LEAK/);
  }

  // F29 & F43: Automated turn records provider/error followed by failed turn/completed, then a private human turn fails without a new error -> MUST NOT fail Context task!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial settled start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial settled start." });

    const autoReq1 = requestTurn(thread.id, [{ type: "text", text: "auto launch child", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq1, "auto-f43-bg");
    finishTurn(thread.id, "auto-f43-bg", "Child running.");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 1 });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Child running." });

    const autoReq2 = requestTurn(thread.id, [{ type: "text", text: "auto transient fail", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq2, "auto-f43-err");
    const errSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${errSeq}`, threadId: thread.id, seq: errSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "auto-f43-err" },
      type: "provider/error", data: { providerThreadId: "provider-thread", message: "Transient failure", errorInfo: { category: "rate-limit", httpStatusCode: null, providerCode: null } },
    });
    const failDoneSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${failDoneSeq}`, threadId: thread.id, seq: failDoneSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "auto-f43-err" },
      type: "turn/completed", data: { providerThreadId: "provider-thread", status: "failed" },
    });
    // Now a private human turn starts and triggers thread.failed without storing a new error record!
    requestTurn(thread.id, [{ type: "text", text: "private turn after auto fail", mentions: [] }], { initiator: "user" });
    const reportsBefore = observed.reports.length;
    await harness.behavior.emitThreadEvent("thread.failed", {
      thread: { ...threads.get(thread.id)!, status: "error", latestAttentionAt: 430 }, error: "Permission denied",
    });
    assert.equal(observed.reports.length, reportsBefore);
  }

  // F44: Open-PR task with active verifier does NOT transition to done when the PR merges on GitHub until verifier clears!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    const prUrl = "https://github.com/example/test/pull/44";
    let prState: "open" | "merged" = "open";
    harness.sdk.stub("plugins.callRpc", () => ({ env_f44: { outcome: "available", pullRequest: { url: prUrl, state: prState } } }));
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, environmentId: "env_f44", status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", `Opened ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `Opened ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");

    // Verifier is running when GitHub PR merges!
    prState = "merged";
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 1 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "running");
    assert.equal(observed.reports.at(-1)?.prState, "merged");

    // Verifier clears -> settles to done!
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "done");
    assert.equal(observed.reports.at(-1)?.prState, "merged");
  }

  // F45: Upgraded v1.2.1 start with idle + positive idleSeq + waitingBackground=0 + active child reports running, then delivers done to legacy endpoint on clearance!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, storage, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "v1.2.1 parent finished with child.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "v1.2.1 parent finished with child." });
    // Simulate upgraded v1.2.1 row: status='idle', idleSeq>0, waitingBackground=0, while child is still active in BB.
    storage.database().prepare("UPDATE tracking SET status = 'idle', waitingBackground = 0 WHERE threadId = ?").run(thread.id);
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 1 });
    observed.disabledTargetIds = undefined; // Simulate legacy endpoint!
    await reload();
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "running");

    // Child clears without another parent turn -> legacy endpoint receives done!
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "done");
  }

  // F47, F48, F49: Adjacent bullets with "No", inline-code PR URL, and fenced code block example!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const prUrl = "https://github.com/example/test/pull/47";
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    linkPr(harness, thread, prUrl);
    finishTurn(thread.id, "start", `- No blockers\n- Opened \`${prUrl}\``);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `- No blockers\n- Opened \`${prUrl}\`` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prUrl, prUrl);

    const exReq = requestTurn(thread.id, [{ type: "text", text: "review example", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, exReq, "ex-f49");
    finishTurn(thread.id, "ex-f49", `Example:\n\`\`\`\nMerged ${prUrl}\n\`\`\``);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `Example:\n\`\`\`\nMerged ${prUrl}\n\`\`\`` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prState, "open");
  }

  // F50: Off-page unarchived settled idle thread completes an automated continuation while off-page -> periodic off-page sweep discovers and delivers it!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled before going off-page.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Settled before going off-page." });
    const existingEntries = [...threads.entries()];
    threads.clear();
    for (let i = 0; i < 205; i++) {
      const id = `thr_f50_filler_${i}`;
      threads.set(id, makeThreadResponse({ id, projectId: project.id, status: "idle", title: id }));
    }
    for (const [id, item] of existingEntries) threads.set(id, item);
    observed.commands = [];
    await reload();
    await cli("sync-now"); // Full sync once

    // Off-page thread completes an automated continuation while still unarchived and off-page!
    const autoReq = requestTurn(thread.id, [{ type: "text", text: "off-page auto", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "off-page-f50");
    finishTurn(thread.id, "off-page-f50", "Delivered from off-page periodic sweep.");
    threads.set(thread.id, { ...threads.get(thread.id)!, updatedAt: 9999 });

    const realNow = Date.now;
    try {
      Date.now = () => realNow() + 10 * 60_000 + 1;
      await cli("sync-now");
    } finally {
      Date.now = realNow;
    }
    assert.equal(observed.posts.at(-1)?.status, "idle");
    assert.equal(observed.posts.at(-1)?.summary, "Delivered from off-page periodic sweep.");
  }

  // F44 (takeover guard): Open-PR task with active verifier refuses takeover by another Context conversation!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, run, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const prUrl = "https://github.com/example/test/pull/440";
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    linkPr(harness, thread, prUrl, "draft");
    finishTurn(thread.id, "start", `Opened a draft PR: ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `Opened a draft PR: ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prUrl, prUrl);

    // Active verifier starts on the open-PR thread -> another task MUST be refused takeover!
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 1 });
    observed.commands = [{ ...start, kind: "message", taskId: "task-b-f44", externalThreadId: thread.id,
      outboxId: "msg-b-f44", idempotencyKey: "msg-b-f44", text: "Take over open PR with verifier." }];
    assert.match((await run("sync-now")).stderr ?? "", /still needs this BB thread/);
    assert.equal(observed.reports.some(r => r.taskId === "task-b-f44" && r.status === "running"), false);
  }

  // F51 (P0): Private human turn completes while open-PR verifier runs, gets suppressed, PR later changes while another child runs,
  // and next verifier clearance MUST STILL suppress the private answer!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    const prUrl = "https://github.com/example/test/pull/51";
    let prState: "open" | "merged" = "open";
    harness.sdk.stub("plugins.callRpc", () => ({ env_f51: { outcome: "available", pullRequest: { url: prUrl, state: prState } } }));
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, environmentId: "env_f51", status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", `Opened ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `Opened ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "running");

    // Private human turn completes while verifier runs, then verifier clears -> suppressed, returns to pr_opened.
    const hReq = requestTurn(thread.id, [{ type: "text", text: "private f51", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, hReq, "priv-f51");
    finishTurn(thread.id, "priv-f51", "PRIVATE_F51_NEVER_LEAK");
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "pr_opened");
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F51_NEVER_LEAK/);

    // The known PR can merge, but another private child cannot reopen the task.
    prState = "merged";
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 1 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "done");

    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "done");
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F51_NEVER_LEAK/);
  }

  // F52: Task A opens a PR, Task B takes over the thread and runs a verifier -> Task A's PR merge marks Task A done (NOT running)!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    const prUrl = "https://github.com/example/test/pull/52";
    let prState: "open" | "merged" = "open";
    harness.sdk.stub("plugins.callRpc", () => ({ env_f52: { outcome: "available", pullRequest: { url: prUrl, state: prState } } }));
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, environmentId: "env_f52", status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", `Opened ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `Opened ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");

    // Task B takes over the thread and starts a background verifier.
    observed.commands = [{ ...start, kind: "message", taskId: "task-b-f52", externalThreadId: thread.id,
      outboxId: "msg-b-f52", idempotencyKey: "msg-b-f52", text: "Task B takeover." }];
    await cli("sync-now");
    observed.commands = [];
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 1 });

    // Task A's PR merges while Task B's verifier is active -> Task A MUST become done immediately!
    prState = "merged";
    await cli("sync-now");
    const taskAReports = observed.reports.filter(r => r.taskId === start.taskId);
    assert.equal(taskAReports.at(-1)?.status, "done");
    assert.equal(taskAReports.at(-1)?.prState, "merged");
  }

  // F53: Upgraded v1.2.1 runner on legacy endpoint whose child already cleared offline before v1.2.2's first sync delivers done!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, storage, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "v1.2.1 completed with child that cleared offline.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "v1.2.1 completed with child that cleared offline." });
    // Simulate upgraded v1.2.1 row: status='idle', idleSeq>0, waitingBackground=0, legacyDoneSent=0, child ALREADY cleared (count=0).
    storage.database().prepare("UPDATE tracking SET status = 'idle', waitingBackground = 0, legacyDoneSent = 0 WHERE threadId = ?").run(thread.id);
    observed.disabledTargetIds = undefined; // Legacy endpoint!
    await reload();
    const reportsBefore = observed.reports.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, reportsBefore + 1);
    assert.equal(observed.reports.at(-1)?.status, "done");
    // Next sync must NOT re-send done!
    await cli("sync-now");
    assert.equal(observed.reports.length, reportsBefore + 1);
  }

  // F55 (P0): Parent reports running with active child before first completion (idleSeq=0); private human turn completes and child clears ->
  // row settles with idleSeq>0 so subsequent private user_question is NOT forwarded to Context and another conversation can take over!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Waiting before first completion." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    const hReq = requestTurn(thread.id, [{ type: "text", text: "private turn", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, hReq, "priv-f55");
    finishTurn(thread.id, "priv-f55", "PRIVATE_F55_ANSWER");
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F55_ANSWER/);

    const beforeQuestion = observed.reports.length;
    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread: threads.get(thread.id)!,
      interaction: {
        id: "int-f55-priv", threadId: thread.id, turnId: "priv-f55-q", createdAt: 0, resolvedAt: null,
        statusReason: null, resolution: null, status: "pending", providerId: "provider", providerRequestId: "req-f55",
        providerThreadId: "provider-thread", payload: { kind: "user_question", questions: [
          { id: "q1", prompt: "PRIVATE_F55_QUESTION", allowFreeText: true, multiSelect: false },
        ] },
      },
    });
    assert.equal(observed.reports.length, beforeQuestion);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F55_QUESTION/);
  }

  // F56 (P0): Start reported preliminary idle (idleSeq=0, no turn/completed); private human turn emits thread.idle with private lastAssistantText + active child ->
  // MUST NOT leak private text in a running report!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Preliminary start idle." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    requestTurn(thread.id, [{ type: "text", text: "private child turn", mentions: [] }], { initiator: "user" });
    const countBefore = observed.reports.length;
    await harness.behavior.emitThreadEvent("thread.idle", {
      thread: { ...thread, activeBackgroundAgentCount: 1 }, lastAssistantText: "PRIVATE_F56_CHILD_TEXT",
    });
    assert.equal(observed.reports.length, countBefore);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F56_CHILD_TEXT/);
  }

  // F44 & F57: Missed automated continuation on unchanged open PR with active verifier reports running immediately on sync, then delivers summary when verifier clears!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    const prUrl = "https://github.com/example/test/pull/57";
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    linkPr(harness, thread, prUrl);
    finishTurn(thread.id, "start", `No issues\nI opened **the PR**: ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `No issues\nI opened **the PR**: ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");
    assert.equal(observed.posts.at(-1)?.prUrl, prUrl);

    const autoReq = requestTurn(thread.id, [{ type: "text", text: "verify open pr", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "auto-f57");
    finishTurn(thread.id, "auto-f57", "F57 verification passed.");
    threads.set(thread.id, { ...thread, updatedAt: 700, activeBackgroundAgentCount: 1 });
    await reload();
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "running");
    assert.equal(observed.posts.at(-1)?.summary, "F57 verification passed.");

    threads.set(thread.id, { ...thread, updatedAt: 700, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "pr_opened");
  }

  // F59: Legacy idle row needing upgrade-time done receipt + offline automated continuation that opens a PR ->
  // MUST replay PR continuation first (pr_opened) and NEVER send done before pr_opened!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, storage, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "v1.2.1 parent finished.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "v1.2.1 parent finished." });
    storage.database().prepare("UPDATE tracking SET status = 'idle', waitingBackground = 0, legacyDoneSent = 0 WHERE threadId = ?").run(thread.id);

    const prUrl = "https://github.com/example/test/pull/59";
    thread.environmentId = "env_linked";
    const autoReq = requestTurn(thread.id, [{ type: "text", text: "open pr offline", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "auto-f59");
    finishTurn(thread.id, "auto-f59", `Opened ${prUrl}`);
    threads.set(thread.id, { ...thread, updatedAt: 800 });

    observed.disabledTargetIds = undefined; // Legacy endpoint!
    linkPr(await reload(), thread, prUrl);
    const before = observed.reports.length;
    await cli("sync-now");
    const delivered = observed.reports.slice(before);
    assert.equal(delivered.some(r => r.status === "done"), false);
    assert.equal(delivered.at(-1)?.status, "pr_opened");
    assert.equal(delivered.at(-1)?.prUrl, prUrl);
  }

  // F60: Completed quiet turn delivered as idle to extended endpoint; endpoint later rolls back to legacy without another BB turn ->
  // legacy endpoint receives terminal done!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Completed on extended endpoint.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Completed on extended endpoint." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    // Endpoint rolls back to legacy without another BB turn!
    observed.disabledTargetIds = undefined;
    const before = observed.reports.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, before + 1);
    assert.equal(observed.reports.at(-1)?.status, "done");
    // Second legacy sync must NOT duplicate done!
    await cli("sync-now");
    assert.equal(observed.reports.length, before + 1);
  }

  // F63: Two automated continuations complete without live delivery while waiting on a child ->
  // child clearance delivers BOTH summaries in order without skipping the earlier one!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial turn launched child.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial turn launched child." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    const auto1 = requestTurn(thread.id, [{ type: "text", text: "auto 1", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, auto1, "auto-f63-1");
    finishTurn(thread.id, "auto-f63-1", "F63 first missed automated result.");
    const auto2 = requestTurn(thread.id, [{ type: "text", text: "auto 2", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, auto2, "auto-f63-2");
    finishTurn(thread.id, "auto-f63-2", "F63 second missed automated result.");

    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.posts.some(p => p.summary === "F63 first missed automated result."), true);
    assert.equal(observed.posts.some(p => p.summary === "F63 second missed automated result."), true);
    assert.equal(observed.posts.at(-1)?.status, "idle");
  }

  // F64: Open-PR verifier reports running; owned automated turn fails with provider/error while child clears and live failure is missed ->
  // sync reports failed with named provider error (NOT pr_opened)!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    const prUrl = "https://github.com/example/test/pull/64";
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    linkPr(harness, thread, prUrl);
    finishTurn(thread.id, "start", `I’ve opened ${prUrl}`);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: `I’ve opened ${prUrl}` });
    assert.equal(observed.posts.at(-1)?.status, "pr_opened");

    const verReq = requestTurn(thread.id, [{ type: "text", text: "start verifier", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, verReq, "auto-f64-ver");
    finishTurn(thread.id, "auto-f64-ver", "Verifier running.");
    threads.set(thread.id, { ...thread, updatedAt: 900, activeBackgroundAgentCount: 1 });
    await reload();
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "running");

    const failReq = requestTurn(thread.id, [{ type: "text", text: "verifier follow-up", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, failReq, "auto-f64-fail");
    const errSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${errSeq}`, threadId: thread.id, seq: errSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "auto-f64-fail" },
      type: "provider/error", data: { providerThreadId: "provider-thread", message: "Rate limit hit", errorInfo: { category: "rate-limit", httpStatusCode: null, providerCode: null } },
    });
    threads.set(thread.id, { ...thread, status: "error", latestAttentionAt: 640, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.posts.at(-1)?.status, "failed");
    assert.match(String(observed.posts.at(-1)?.summary), /rate limit/i);
  }

  // F65: Approved Context follow-up completes quietly and delivers idle to extended endpoint; endpoint rolls back to legacy ->
  // legacy endpoint receives terminal done for the follow-up!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial start settled.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial start settled." });

    let followUpReq = "";
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      followUpReq = requestTurn(threadId, input);
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id,
      outboxId: "msg-f65", idempotencyKey: "msg-f65", text: "Follow-up task." }];
    await cli("sync-now");
    observed.commands = [];
    acceptTurn(thread.id, followUpReq, "fu-f65");
    finishTurn(thread.id, "fu-f65", "Follow-up completed quietly.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Follow-up completed quietly." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    // Endpoint rolls back to legacy without another BB turn -> follow-up receives terminal done!
    observed.disabledTargetIds = undefined;
    const before = observed.reports.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, before + 1);
    assert.equal(observed.reports.at(-1)?.status, "done");
    await cli("sync-now");
    assert.equal(observed.reports.length, before + 1);

    // F65 (second command after prior legacy done receipt): upgrade back to extended, run a second follow-up, then roll back to legacy -> MUST reset legacyDoneSent and deliver done again!
    observed.disabledTargetIds = [];
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id,
      outboxId: "msg-f65-2", idempotencyKey: "msg-f65-2", text: "Second follow-up task." }];
    await cli("sync-now");
    observed.commands = [];
    acceptTurn(thread.id, followUpReq, "fu-f65-2");
    finishTurn(thread.id, "fu-f65-2", "Second follow-up completed quietly.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Second follow-up completed quietly." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    observed.disabledTargetIds = undefined;
    const before2 = observed.reports.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, before2 + 1);
    assert.equal(observed.reports.at(-1)?.status, "done");
  }

  // F63 (intermediate sync while child still active) & F70 (first missed reply merges PR, second has final verification summary):
  // BOTH replies reach Context when child clears!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const prUrl = "https://github.com/example/test/pull/70";
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Launched child verifier.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Launched child verifier." });

    const auto1 = requestTurn(thread.id, [{ type: "text", text: "merge pr", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, auto1, "auto-f70-1");
    linkPr(harness, threads.get(thread.id)!, prUrl, "merged");
    thread.environmentId = "env_linked";
    finishTurn(thread.id, "auto-f70-1", `Merged ${prUrl}`);
    const auto2 = requestTurn(thread.id, [{ type: "text", text: "final verify", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, auto2, "auto-f70-2");
    finishTurn(thread.id, "auto-f70-2", "F70 final post-merge verification result.");

    // Sync ONCE while child is still active (advances idleSeq to auto-f70-2, NOT reconcileSeq!).
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "running");

    // Child clears -> MUST replay Merged PR (auto-f70-1) AND deliver F70 final verification result (auto-f70-2) via reportAddendum!
    threads.set(thread.id, { ...thread, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.some(r => r.prUrl === prUrl && r.prState === "merged"), true);
    assert.equal(observed.posts.some(p => p.summary === "F70 final post-merge verification result." && p.status === "done"), true);
  }

  // F69: No-PR parent waiting on child -> child clears while BB is in error from unattributable private turn ->
  // clears running to idle AND allows another conversation to take over the error-state thread!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Running verifier without PR.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Running verifier without PR." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    requestTurn(thread.id, [{ type: "text", text: "private failing turn", mentions: [] }], { initiator: "user" });
    threads.set(thread.id, { ...thread, status: "error", latestAttentionAt: 690, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "idle");

    // Task B from another conversation takes over the now-settled thread even though BB status is still "error" (0 children)!
    observed.commands = [{
      ...start,
      kind: "message",
      taskId: "task_f69_other",
      externalThreadId: thread.id,
      outboxId: "msg-f69-takeover",
      idempotencyKey: "msg-f69-takeover",
      text: "Take over after error clear.",
    }];
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.taskId, "task_f69_other");
    assert.equal(observed.reports.at(-1)?.status, "running");
  }

  // F72: Accepted system continuation on a settled idle thread asks a user question (live + offline recovery) ->
  // forwarded to Context as waiting_for_input; private human interaction remains blocked!
  for (const privateFirst of [false, true]) {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled idle before continuation question.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Settled idle before continuation question." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    const beforeHuman = observed.reports.length;
    if (privateFirst) {
      // Private human interaction on settled idle thread MUST remain blocked.
      const humanReq = requestTurn(thread.id, [{ type: "text", text: "private human turn", mentions: [] }], { initiator: "user" });
      acceptTurn(thread.id, humanReq, "turn-f72-human");
      await harness.behavior.emitThreadEvent("interaction.pending", {
        thread,
        interaction: {
          id: "int-f72-human", threadId: thread.id, turnId: "turn-f72-human", status: "pending", createdAt: Date.now(),
          resolvedAt: null, statusReason: null, resolution: null,
          providerId: "provider", providerRequestId: "req-f72-human", providerThreadId: "provider-thread",
          payload: { kind: "user_question", questions: [{ id: "q1", prompt: "PRIVATE_F72_QUESTION", allowFreeText: true, multiSelect: false }] },
        },
      });
      assert.equal(observed.reports.length, beforeHuman);
    }

    // Automated system continuation asks a user question on the same thread.
    const autoReq = requestTurn(thread.id, [{ type: "text", text: "system continuation", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "turn-f72-auto");
    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread,
      interaction: {
        id: "int-f72-auto", threadId: thread.id, turnId: "turn-f72-auto", status: "pending", createdAt: Date.now(),
        resolvedAt: null, statusReason: null, resolution: null,
        providerId: "provider", providerRequestId: "req-f72-auto", providerThreadId: "provider-thread",
        payload: { kind: "user_question", questions: [{ id: "q1", prompt: "Should I proceed with the migration?", allowFreeText: true, multiSelect: false }] },
      },
    });
    if (privateFirst) {
      assert.equal(observed.reports.length, beforeHuman);
      continue;
    }
    assert.equal(observed.reports.at(-1)?.status, "waiting_for_input");
    assert.equal(observed.reports.at(-1)?.question, "Should I proceed with the migration?");
  }

  // F73: Accepted system continuation on a settled idle thread hits a provider rate limit (live AND offline sync) ->
  // reported to Context as failed with named cause; private human failure remains blocked!
  for (const privateFirst of [false, true]) {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0, updatedAt: 100 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled idle before continuation failure.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Settled idle before continuation failure." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    const beforeHuman = observed.reports.length;
    if (privateFirst) {
      // Private human turn error MUST remain blocked.
      const humanReq = requestTurn(thread.id, [{ type: "text", text: "private fail", mentions: [] }], { initiator: "user" });
      acceptTurn(thread.id, humanReq, "turn-f73-human");
      const hErrSeq = (records.at(-1)?.seq ?? 0) + 1;
      records.push({
        id: `ev-${hErrSeq}`, threadId: thread.id, seq: hErrSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "turn-f73-human" },
        type: "provider/error", data: { providerThreadId: "provider-thread", message: "Rate limit", errorInfo: { category: "rate-limit", httpStatusCode: 429, providerCode: null } },
      });
      await harness.behavior.emitThreadEvent("thread.failed", {
        thread: { ...thread, status: "error", latestAttentionAt: 731, updatedAt: 110 }, error: "Rate limit",
      });
      assert.equal(observed.reports.length, beforeHuman);
    }

    // Automated system continuation hits rate limit on the same thread.
    const autoReq = requestTurn(thread.id, [{ type: "text", text: "auto fail", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "turn-f73-auto");
    const aErrSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${aErrSeq}`, threadId: thread.id, seq: aErrSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "turn-f73-auto" },
      type: "provider/error", data: { providerThreadId: "provider-thread", message: "Rate limit", errorInfo: { category: "rate-limit", httpStatusCode: 429, providerCode: null } },
    });
    threads.set(thread.id, { ...thread, status: "error", latestAttentionAt: 732, updatedAt: 120 });
    await cli("sync-now");
    if (privateFirst) {
      assert.equal(observed.reports.length, beforeHuman);
      continue;
    }
    assert.equal(observed.reports.at(-1)?.status, "failed");
    assert.match(String(observed.reports.at(-1)?.summary ?? ""), /rate limit/i);
  }

  // F74: Parent reports running with child BEFORE first completion (idleSeq === 0), then private request arrives and BB enters error ->
  // recovery clears waitingBackground WITHOUT setting idleSeq to the private request seq and WITHOUT sending bogus legacy done!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = undefined; // Legacy endpoint!
    const { harness, cli, finish, threads, storage, requestTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: null });
    assert.equal(observed.reports.at(-1)?.status, "running");

    // Private request (NOT a completed turn) followed by BB error and child clearance!
    requestTurn(thread.id, [{ type: "text", text: "private request before completion", mentions: [] }], { initiator: "user" });
    threads.set(thread.id, { ...thread, status: "error", latestAttentionAt: 740, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.some(r => r.status === "done"), false);
    const row = storage.database().prepare("SELECT status, idleSeq, waitingBackground FROM tracking WHERE threadId = ?")
      .get(thread.id) as { status: string; idleSeq: number; waitingBackground: number };
    assert.equal(row.status, "idle");
    assert.equal(row.idleSeq, 0);
    assert.equal(row.waitingBackground, 0);

    // F81: Upgrade to extended endpoint and let another Context conversation take over this error-state thread with 0 children!
    observed.disabledTargetIds = [];
    await cli("sync-now");
    observed.commands = [{
      ...fixture.commands.commands[0],
      kind: "message",
      taskId: "task_f81_other",
      externalThreadId: thread.id,
      outboxId: "msg-f81-takeover",
      idempotencyKey: "msg-f81-takeover",
      text: "Take over after F74 error clear.",
    }];
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.taskId, "task_f81_other");
    assert.equal(observed.reports.at(-1)?.status, "running");
  }

  // F77 & F84: Pending legacy done retry for command A succeeds AFTER command B is recorded on the same task/thread ->
  // MUST NOT mark command B as legacyDoneSent when B finishes on extended and rolls back to legacy!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = undefined; // Start on legacy endpoint!
    const { harness, cli, finish, threads, storage, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Command A finished.");
    observed.reportHttpStatus = 503; // Fail #1: during Command A's live idle event.
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Command A finished." });
    assert.equal(observed.reportHttpStatus, undefined);
    assert.equal(observed.reports.some(r => r.summary === "Command A finished." && r.status === "done"), false);

    // Inject Fail #2 so syncOnce's pre-dispatch flush STILL fails to deliver A;
    // then dispatch() records Command B first, and dispatch()'s post-complete flush delivers A's stale done AFTER B is recorded!
    let followUpReq = "";
    let aDeliveredBeforeB = true;
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      aDeliveredBeforeB = observed.reports.some(r => r.summary === "Command A finished." && r.status === "done");
      followUpReq = requestTurn(threadId, input);
      return { ok: true, delivery: "sent" };
    });
    observed.reportHttpStatus = 503; // Consumed by syncOnce's initial flush BEFORE dispatch!
    observed.commands = [{
      ...start, kind: "message", externalThreadId: thread.id,
      outboxId: "msg-f77-b", idempotencyKey: "msg-f77-b", text: "Command B on same task.",
    }];
    await cli("sync-now");
    observed.commands = [];
    assert.equal(aDeliveredBeforeB, false);
    assert.equal(observed.reports.some(r => r.summary === "Command A finished." && r.status === "done"), true);
    const afterA = storage.database().prepare("SELECT legacyDoneSent FROM tracking WHERE threadId = ?")
      .get(thread.id) as { legacyDoneSent: number };
    assert.equal(afterA.legacyDoneSent, 0);

    // Upgrade to extended endpoint; Command B finishes quietly and delivers idle!
    observed.disabledTargetIds = [];
    await cli("sync-now");
    acceptTurn(thread.id, followUpReq, "fu-f77-b");
    finishTurn(thread.id, "fu-f77-b", "Command B finished quietly.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Command B finished quietly." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    // Roll back to legacy -> Command B MUST still emit its own legacy done receipt!
    observed.disabledTargetIds = undefined;
    const before = observed.reports.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, before + 1);
    assert.equal(observed.reports.at(-1)?.status, "done");
  }

  // F78: Settled idle thread is archived while its foreground continuation is still active ->
  // offline reconciliation waits for the final result before reporting the archive.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0, updatedAt: 200 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial settled start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial settled start." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    // Foreground automated continuation starts running, and the thread is archived while it is still active!
    const autoReq = requestTurn(thread.id, [{ type: "text", text: "finalizing continuation", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "turn-f78-auto");
    threads.set(thread.id, { ...thread, status: "active", archivedAt: 780, updatedAt: 210 });
    await cli("sync-now");
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    // Continuation finishes -> next sync delivers the archived result!
    finishTurn(thread.id, "turn-f78-auto", "F78 final archived continuation result.");
    threads.set(thread.id, { ...thread, status: "idle", archivedAt: 780, updatedAt: 220 });
    await cli("sync-now");
    assertArchived(observed.reports.at(-1));
    assert.equal(observed.reports.at(-1)?.summary, "F78 final archived continuation result.");
  }

  // F79: Parent running with active verifier is archived -> stays running until the verifier clears.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Verifier running before archive.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Verifier running before archive." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    // Live archive while verifier is still active -> MUST NOT emit done!
    const archivedWithBg = { ...thread, archivedAt: 790 };
    threads.set(thread.id, archivedWithBg);
    await harness.behavior.emitThreadEvent("thread.archived", { thread: archivedWithBg });
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    // Offline sync while verifier is still active -> STILL MUST NOT emit done!
    await cli("sync-now");
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    // Verifier clears -> next sync reports the archive.
    threads.set(thread.id, { ...archivedWithBg, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assertArchived(observed.reports.at(-1));
  }

  // F80: Settled start forwards automated continuation's question (waiting_for_input with waitingBackground=0);
  // live idle after answer is missed -> ordinary sync MUST recover the final answer and settle back to idle!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled before F80 question.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Settled before F80 question." });

    const autoReq = requestTurn(thread.id, [{ type: "text", text: "auto question", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "turn-f80-auto");
    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread,
      interaction: {
        id: "int-f80-auto", threadId: thread.id, turnId: "turn-f80-auto", status: "pending", createdAt: Date.now(),
        resolvedAt: null, statusReason: null, resolution: null,
        providerId: "provider", providerRequestId: "req-f80-auto", providerThreadId: "provider-thread",
        payload: { kind: "user_question", questions: [{ id: "q1", prompt: "F80 proceed?", allowFreeText: true, multiSelect: false }] },
      },
    });
    assert.equal(observed.reports.at(-1)?.status, "waiting_for_input");

    // Question answered & continuation finishes without live thread.idle -> ordinary sync recovers it!
    finishTurn(thread.id, "turn-f80-auto", "F80 final continuation answer.");
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.reports.at(-1)?.summary, "F80 final continuation answer.");
  }

  // F82 & F90: Existing v1.2.1 start stored as done (unarchived, PR-less) upgrades and reconnects to extended endpoint
  // with NO new turn -> emits a NEW correcting idle report without duplicating the old summary, and persists idle!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, storage, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0, updatedAt: 820 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "v1.2.1 quiet done reply.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "v1.2.1 quiet done reply." });
    // Simulate pre-upgrade v1.2.1 row: status='done', idleSeq=0, reconcileUpdatedAt already equal to thread.updatedAt!
    storage.database().prepare("UPDATE tracking SET status = 'done', idleSeq = 0, reconcileUpdatedAt = ? WHERE threadId = ?")
      .run(threads.get(thread.id)!.updatedAt, thread.id);
    const reloaded = await reload();
    const reportsBefore = observed.reports.length;
    const postsBefore = observed.posts.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, reportsBefore + 1);
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.posts.length, postsBefore); // Did not duplicate the old summary text!
    // Archiving now reports idle, proving the persisted row truly transitioned from 'done' to 'idle'.
    await reloaded.behavior.emitThreadEvent("thread.archived", { thread: { ...threads.get(thread.id)!, archivedAt: 825 } });
    assert.equal(observed.reports.length, reportsBefore + 2);
    assertArchived(observed.reports.at(-1));
  }

  // F83 & F88: Quiet start delivers done on legacy -> upgrades to extended (F88 emits correcting idle without new turn!) ->
  // automated continuation finishes directly (idle -> idle, no running report) -> rolls back to legacy -> emits legacy done!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = undefined; // Start on legacy!
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial legacy done.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial legacy done." });
    assert.equal(observed.reports.at(-1)?.status, "done");

    // F88: Upgrade to extended with NO new turn -> emits correcting idle report (no duplicate summary) and stays quiet!
    observed.disabledTargetIds = [];
    const beforeUpgrade = observed.reports.length;
    const postsBeforeUpgrade = observed.posts.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, beforeUpgrade + 1);
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.posts.length, postsBeforeUpgrade);
    await cli("sync-now");
    assert.equal(observed.reports.length, beforeUpgrade + 1);

    // F95: Roll back to legacy, then upgrade to extended a SECOND time with no new turn -> MUST still deliver done and then idle!
    observed.disabledTargetIds = undefined;
    const beforeRollback1 = observed.reports.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, beforeRollback1 + 1);
    assert.equal(observed.reports.at(-1)?.status, "done");
    observed.disabledTargetIds = [];
    const beforeUpgrade2 = observed.reports.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, beforeUpgrade2 + 1);
    assert.equal(observed.reports.at(-1)?.status, "idle");

    // F83: Automated continuation completes directly without an intervening running report!
    const autoReq = requestTurn(thread.id, [{ type: "text", text: "direct continuation", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "turn-f83-auto");
    finishTurn(thread.id, "turn-f83-auto", "F83 direct idle continuation.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "F83 direct idle continuation." });
    assert.equal(observed.posts.at(-1)?.status, "idle");

    // Roll back to legacy -> MUST emit done for the newer completion!
    observed.disabledTargetIds = undefined;
    const before = observed.reports.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, before + 1);
    assert.equal(observed.reports.at(-1)?.status, "done");
  }

  // F86: Message-resumed follow-up finishes foreground turn with active verifier -> archiving (live & offline) MUST NOT emit done until verifier clears!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial start." });

    let followUpReq = "";
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      followUpReq = requestTurn(threadId, input);
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [{
      ...start, kind: "message", externalThreadId: thread.id,
      outboxId: "msg-f86", idempotencyKey: "msg-f86", text: "Follow-up with verifier.",
    }];
    await cli("sync-now");
    observed.commands = [];
    acceptTurn(thread.id, followUpReq, "fu-f86");
    finishTurn(thread.id, "fu-f86", "Follow-up foreground finished with child.");
    const withChild = { ...threads.get(thread.id)!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, withChild);
    await harness.behavior.emitThreadEvent("thread.idle", { thread: withChild, lastAssistantText: "Follow-up foreground finished with child." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    // Archive while verifier is active (live + offline sync) -> MUST NOT emit done!
    const archivedWithChild = { ...withChild, archivedAt: 860 };
    threads.set(thread.id, archivedWithChild);
    await harness.behavior.emitThreadEvent("thread.archived", { thread: archivedWithChild });
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);
    await cli("sync-now");
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    // Verifier clears -> next sync reports the archive.
    threads.set(thread.id, { ...archivedWithChild, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assertArchived(observed.reports.at(-1));
  }

  // F87: Settled start's automated continuation asks a question offline; reconnect sync claims takeover from Task B ->
  // MUST forward Task A's question and block Task B's takeover!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, run, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled before F87 offline question.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Settled before F87 offline question." });

    const autoReq = requestTurn(thread.id, [{ type: "text", text: "auto question offline", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "turn-f87-auto");
    const reloaded = await reload();
    reloaded.sdk.stub("threads.list", async ({ archived }: Parameters<Sdk["threads"]["list"]>[0] = {}) =>
      archived === true ? [] : [{
        ...threads.get(thread.id)!, hasPendingInteraction: true,
        activity: { activeBackgroundAgentCount: 0, activeBackgroundCommandCount: 0, activeGoalCount: 0, activePlanModeCount: 0, activeWorkflowCount: 0 },
      }]);
    reloaded.sdk.stub("threads.interactions.list", async () => [{
      id: "int-f87-auto", threadId: thread.id, turnId: "turn-f87-auto", status: "pending", createdAt: Date.now(),
      resolvedAt: null, statusReason: null, resolution: null,
      providerId: "provider", providerRequestId: "req-f87-auto", providerThreadId: "provider-thread",
      payload: { kind: "user_question", questions: [{ id: "q1", prompt: "F87 unblock continuation?", allowFreeText: true, multiSelect: false }] },
    }]);
    observed.commands = [{
      ...start, kind: "message", taskId: "task_f87_other", externalThreadId: thread.id,
      outboxId: "msg-f87-takeover", idempotencyKey: "msg-f87-takeover", text: "Task B takeover attempt.",
    }];
    await run("sync-now");
    assert.equal(observed.reports.some(r => r.taskId === start.taskId && r.status === "waiting_for_input" && r.question === "F87 unblock continuation?"), true);
    assert.equal(observed.reports.some(r => r.taskId === "task_f87_other"), false);
  }

  // F89: Pre-upgrade v1.2.1 follow-up (non-null followUpClaimId, PR-less, done) upgrades to resumable idle on reconnect!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, storage, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0, updatedAt: 890 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial start." });

    let followUpReq = "";
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      followUpReq = requestTurn(threadId, input);
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [{
      ...start, kind: "message", externalThreadId: thread.id,
      outboxId: "msg-f89", idempotencyKey: "msg-f89", text: "v1.2.1 follow-up.",
    }];
    await cli("sync-now");
    observed.commands = [];
    acceptTurn(thread.id, followUpReq, "fu-f89");
    finishTurn(thread.id, "fu-f89", "v1.2.1 follow-up done reply.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "v1.2.1 follow-up done reply." });
    storage.database().prepare("UPDATE tracking SET status = 'done', idleSeq = 0, reconcileUpdatedAt = ? WHERE threadId = ?")
      .run(threads.get(thread.id)!.updatedAt, thread.id);
    const reloaded = await reload();
    const reportsBefore = observed.reports.length;
    const postsBefore = observed.posts.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, reportsBefore + 1);
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.posts.length, postsBefore);
    await reloaded.behavior.emitThreadEvent("thread.archived", { thread: { ...threads.get(thread.id)!, archivedAt: 895 } });
    assert.equal(observed.reports.length, reportsBefore + 2);
    assertArchived(observed.reports.at(-1));
  }

  // F87 (legacy client/turn/start): Settled start's legacy system turn asks a question without turn/input/accepted ->
  // dispatch forwards the question and blocks Task B's takeover!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, run, finish, threads, records, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled before F87 legacy start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Settled before F87 legacy start." });

    const startSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${startSeq}`, threadId: thread.id, seq: startSeq, createdAt: Date.now(), scope: { kind: "thread" },
      type: "client/turn/start", data: { source: "tell", direction: "outbound", initiator: "system", request: { method: "turn/start", params: {} } },
    });
    const startedSeq = startSeq + 1;
    records.push({
      id: `ev-${startedSeq}`, threadId: thread.id, seq: startedSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "turn-f87-legacy" },
      type: "turn/started", data: { providerThreadId: "provider-thread" },
    });
    const reloaded = await reload();
    reloaded.sdk.stub("threads.list", async ({ archived }: Parameters<Sdk["threads"]["list"]>[0] = {}) =>
      archived === true ? [] : [{
        ...threads.get(thread.id)!, hasPendingInteraction: true,
        activity: { activeBackgroundAgentCount: 0, activeBackgroundCommandCount: 0, activeGoalCount: 0, activePlanModeCount: 0, activeWorkflowCount: 0 },
      }]);
    reloaded.sdk.stub("threads.interactions.list", async () => [{
      id: "int-f87-legacy", threadId: thread.id, turnId: "turn-f87-legacy", status: "pending", createdAt: Date.now(),
      resolvedAt: null, statusReason: null, resolution: null,
      providerId: "provider", providerRequestId: "req-f87-legacy", providerThreadId: "provider-thread",
      payload: { kind: "user_question", questions: [{ id: "q1", prompt: "F87 legacy question?", allowFreeText: true, multiSelect: false }] },
    }]);
    observed.commands = [{
      ...start, kind: "message", taskId: "task_f87_legacy_other", externalThreadId: thread.id,
      outboxId: "msg-f87-legacy-takeover", idempotencyKey: "msg-f87-legacy-takeover", text: "Task B takeover.",
    }];
    await run("sync-now");
    assert.equal(observed.reports.some(r => r.taskId === start.taskId && r.status === "waiting_for_input" && r.question === "F87 legacy question?"), true);
    assert.equal(observed.reports.some(r => r.taskId === "task_f87_legacy_other"), false);
  }

  // F94 (P0): Parent waits on child after completion; private turn with unattributable turn/input/accepted (no request/start) completes ->
  // MUST NOT post private text to Context when child clears!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial parent with child.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial parent with child." });
    assert.equal(observed.posts.at(-1)?.status, "running");

    // Private turn has turn/input/accepted with NO clientRequestId and NO client/turn/requested or client/turn/start!
    const accSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${accSeq}`, threadId: thread.id, seq: accSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "private-f94" },
      type: "turn/input/accepted", data: { clientRequestId: null, input: [{ type: "text", text: "private", mentions: [] }] },
    } as unknown as EventRow);
    finishTurn(thread.id, "private-f94", "PRIVATE_F94_SECRET_LEAK");
    threads.set(thread.id, { ...threads.get(thread.id)!, activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_F94_SECRET_LEAK/);
    assert.equal(observed.reports.at(-1)?.status, "idle");
  }

  // F96: Pre-upgrade PR-less done follow-up is temporarily active during first extended sync, then becomes idle ->
  // next ordinary sync MUST deliver its correcting idle receipt!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, finish, threads, storage, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0, updatedAt: 960 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial start." });

    let followUpReq = "";
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      followUpReq = requestTurn(threadId, input);
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [{
      ...start, kind: "message", externalThreadId: thread.id,
      outboxId: "msg-f96", idempotencyKey: "msg-f96", text: "v1.2.1 follow-up.",
    }];
    await cli("sync-now");
    observed.commands = [];
    acceptTurn(thread.id, followUpReq, "fu-f96");
    finishTurn(thread.id, "fu-f96", "v1.2.1 follow-up done.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "v1.2.1 follow-up done." });
    storage.database().prepare("UPDATE tracking SET status = 'done', idleSeq = 0, reconcileUpdatedAt = ? WHERE threadId = ?")
      .run(threads.get(thread.id)!.updatedAt, thread.id);
    await reload();
    // Temporarily active during first extended sync!
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "active" });
    const reportsBefore = observed.reports.length;
    await cli("sync-now");
    assert.equal(observed.reports.length, reportsBefore);
    // Becomes idle before next ordinary sync -> MUST upgrade to idle!
    threads.set(thread.id, { ...threads.get(thread.id)!, status: "idle" });
    await cli("sync-now");
    assert.equal(observed.reports.length, reportsBefore + 1);
    assert.equal(observed.reports.at(-1)?.status, "idle");
  }

  // F98: Follow-up archived while foreground turn is still running with a child (idleSeq=0, waitingBackground=0 before archive) ->
  // persists waitingBackground=1 so ordinary sync recovers the archive when foreground + child finish without live event!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial start." });

    let followUpReq = "";
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      followUpReq = requestTurn(threadId, input);
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [{
      ...start, kind: "message", externalThreadId: thread.id,
      outboxId: "msg-f98", idempotencyKey: "msg-f98", text: "Active follow-up with child.",
    }];
    await cli("sync-now");
    observed.commands = [];
    acceptTurn(thread.id, followUpReq, "fu-f98");
    // Archived while foreground is STILL active AND child is active (before completion)!
    const archivedActive = { ...threads.get(thread.id)!, status: "active" as const, archivedAt: 980, activeBackgroundAgentCount: 1 };
    threads.set(thread.id, archivedActive);
    await harness.behavior.emitThreadEvent("thread.archived", { thread: archivedActive });
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    // Poll 1: Child clears while accepted foreground turn is STILL active -> MUST stay running (NOT premature done)!
    threads.set(thread.id, { ...archivedActive, status: "active", activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    // Poll 2: Foreground finishes without live thread.idle -> ordinary sync MUST recover the archived answer!
    finishTurn(thread.id, "fu-f98", "F98 archived follow-up final answer.");
    threads.set(thread.id, { ...archivedActive, status: "idle", activeBackgroundAgentCount: 0 });
    await cli("sync-now");
    assertArchived(observed.reports.at(-1));
    assert.equal(observed.reports.at(-1)?.summary, "F98 archived follow-up final answer.");
  }

  // F102 (P0): Private legacy turn has a pending question without acceptance; newer system client/turn/start arrives ->
  // MUST NOT approve the older private turn's question!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, reload, cli, run, finish, threads, records, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Settled before F102.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Settled before F102." });

    const sameTs = Date.now();
    const startSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${startSeq}`, threadId: thread.id, seq: startSeq, createdAt: sameTs, scope: { kind: "thread" },
      type: "client/turn/start", data: { source: "tell", direction: "outbound", initiator: "system", request: { method: "turn/start", params: {} } },
    });
    const reloaded = await reload();
    reloaded.sdk.stub("threads.list", async ({ archived }: Parameters<Sdk["threads"]["list"]>[0] = {}) =>
      archived === true ? [] : [{
        ...threads.get(thread.id)!, hasPendingInteraction: true, updatedAt: threads.get(thread.id)!.updatedAt + 10,
        activity: { activeBackgroundAgentCount: 0, activeBackgroundCommandCount: 0, activeGoalCount: 0, activePlanModeCount: 0, activeWorkflowCount: 0 },
      }]);
    reloaded.sdk.stub("threads.interactions.list", async () => [{
      id: "int-f102-private", threadId: thread.id, turnId: "turn-f102-private", status: "pending", createdAt: sameTs,
      resolvedAt: null, statusReason: null, resolution: null,
      providerId: "provider", providerRequestId: "req-f102-private", providerThreadId: "provider-thread",
      payload: { kind: "user_question", questions: [{ id: "q1", prompt: "PRIVATE_F102_SECRET_QUESTION?", allowFreeText: true, multiSelect: false }] },
    }]);
    await run("sync-now");
    assert.equal(observed.reports.some(r => String(r.question ?? "").includes("PRIVATE_F102_SECRET_QUESTION")), false);
    assert.equal(observed.reports.some(r => r.status === "waiting_for_input"), false);
  }

  // F103: Settled start resumes in an automated foreground turn -> sync sees thread active and reports running;
  // private human active turn on a settled start MUST stay idle, and a previously rejected human request MUST NOT veto an accepted system turn!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0, updatedAt: 100 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial settled start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial settled start." });
    assert.equal(observed.reports.at(-1)?.status, "idle");

    // Previously rejected human request followed by an independently accepted automated foreground turn -> MUST report running!
    const rejectedHumanReq = requestTurn(thread.id, [{ type: "text", text: "rejected private attempt", mentions: [] }], { initiator: "user" });
    const rejSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${rejSeq}`, threadId: thread.id, seq: rejSeq, createdAt: Date.now(), scope: { kind: "thread" },
      type: "client/turn/rejected", data: { requestId: rejectedHumanReq, reason: "busy", message: "Rejected." },
    });
    const autoReq = requestTurn(thread.id, [{ type: "text", text: "automated wake", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, autoReq, "turn-f103-auto");
    threads.set(thread.id, { ...thread, status: "active", updatedAt: 130 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "running");

    finishTurn(thread.id, "turn-f103-auto", "F103 automated continuation finished.");
    threads.set(thread.id, { ...thread, status: "idle", updatedAt: 140 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.reports.at(-1)?.summary, "F103 automated continuation finished.");

    // Private human foreground turn starts -> MUST NOT report running!
    const reportsBeforeHuman = observed.reports.length;
    const humanReq = requestTurn(thread.id, [{ type: "text", text: "private side question", mentions: [] }], { initiator: "user" });
    acceptTurn(thread.id, humanReq, "turn-f103-human");
    threads.set(thread.id, { ...thread, status: "active", updatedAt: 150 });
    await cli("sync-now");
    assert.equal(observed.reports.length, reportsBeforeHuman);
    assert.equal(observed.reports.at(-1)?.status, "idle");
    finishTurn(thread.id, "turn-f103-human", "Private human reply.");
    threads.set(thread.id, { ...thread, status: "idle", updatedAt: 160 });
    await cli("sync-now");
    assert.equal(observed.reports.length, reportsBeforeHuman);
  }

  // F104: Locally idle follow-up with legacyDoneSent=1 is off-page and temporarily active during first extended sync,
  // then becomes quiet -> off-page sweep / ordinary sync MUST deliver the correcting idle receipt!
  {
    const { observed, fetcher } = await contextMock(t);
    const { harness, reload, cli, run, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0, updatedAt: 100 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial start." });

    let followUpReq = "";
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      followUpReq = requestTurn(threadId, input);
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [{
      ...start, kind: "message", externalThreadId: thread.id,
      outboxId: "msg-f104", idempotencyKey: "msg-f104", text: "Follow-up on legacy endpoint.",
    }];
    await cli("sync-now");
    observed.commands = [];
    acceptTurn(thread.id, followUpReq, "fu-f104");
    finishTurn(thread.id, "fu-f104", "F104 follow-up done on legacy.");
    threads.set(thread.id, { ...thread, status: "idle", updatedAt: 110 });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "F104 follow-up done on legacy." });
    assert.equal(observed.reports.at(-1)?.status, "done");

    // Upgrade to extended endpoint while follow-up is off the open-thread page and temporarily active!
    observed.disabledTargetIds = [];
    const reportsBeforeUpgrade = observed.reports.length;
    threads.set(thread.id, { ...thread, status: "active", updatedAt: 120 });
    const reloaded = await reload();
    reloaded.sdk.stub("threads.list", async ({ threadIds, archived }: Parameters<Sdk["threads"]["list"]>[0] = {}) => {
      const current = threads.get(thread.id)!;
      if (!threadIds) return []; // off-page!
      if (archived === true) return [];
      return threadIds.includes(thread.id)
        ? [{ ...current, hasPendingInteraction: false, activity: { activeBackgroundAgentCount: 0, activeBackgroundCommandCount: 0, activeGoalCount: 0, activePlanModeCount: 0, activeWorkflowCount: 0 } }]
        : [];
    });
    await run("sync-now");
    assert.equal(observed.reports.length, reportsBeforeUpgrade);

    // Restart (emptying pendingDoneThreads) and let follow-up become quiet -> off-page sweep MUST deliver idle!
    threads.set(thread.id, { ...thread, status: "idle", updatedAt: 130 });
    const realNow = Date.now;
    let fakeNow = realNow();
    Date.now = () => fakeNow;
    try {
      const reloaded2 = await reload();
      reloaded2.sdk.stub("threads.list", async ({ threadIds, archived }: Parameters<Sdk["threads"]["list"]>[0] = {}) => {
        const current = threads.get(thread.id)!;
        if (!threadIds) return []; // off-page!
        if (archived === true) return [];
        return threadIds.includes(thread.id)
          ? [{ ...current, hasPendingInteraction: false, activity: { activeBackgroundAgentCount: 0, activeBackgroundCommandCount: 0, activeGoalCount: 0, activePlanModeCount: 0, activeWorkflowCount: 0 } }]
          : [];
      });
      // First sync after restart with thread active (sets reconciledInventory), then quiet + advance clock past off-page sweep interval!
      threads.set(thread.id, { ...thread, status: "active", updatedAt: 125 });
      await run("sync-now");
      threads.set(thread.id, { ...thread, status: "idle", updatedAt: 130 });
      fakeNow += 6 * 60_000;
      await run("sync-now");
      assert.equal(observed.reports.length, reportsBeforeUpgrade + 1);
      assert.equal(observed.reports.at(-1)?.status, "idle");
    } finally {
      Date.now = realNow;
    }
  }

  // F111: Newly started Context thread is archived while its first foreground turn is executing (idleSeq=0, 0 children) ->
  // MUST defer settlement and deliver the initial turn's final answer when it finishes!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "active" as const, archivedAt: 1110, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.archived", { thread });
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    finishTurn(thread.id, "start", "F111 first turn final answer.");
    threads.set(thread.id, { ...thread, status: "idle" });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "F111 first turn final answer." });
    assertArchived(observed.reports.at(-1));
    assert.equal(observed.reports.at(-1)?.summary, "F111 first turn final answer.");
  }

  // F114: Settled start resumes in an accepted system turn, then a human request is rejected as busy before first sync ->
  // sync MUST still report running while the system turn executes!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0, updatedAt: 100 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial settled start.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Initial settled start." });
    assert.equal(observed.reports.at(-1)?.status, "idle");

    const sysReq = requestTurn(thread.id, [{ type: "text", text: "automated wake", mentions: [] }], { initiator: "system" });
    acceptTurn(thread.id, sysReq, "turn-f114-sys");
    const busyHumanReq = requestTurn(thread.id, [{ type: "text", text: "busy human attempt", mentions: [] }], { initiator: "user" });
    const rejSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${rejSeq}`, threadId: thread.id, seq: rejSeq, createdAt: Date.now(), scope: { kind: "thread" },
      type: "client/turn/rejected", data: { requestId: busyHumanReq, reason: "busy", message: "Busy." },
    });
    threads.set(thread.id, { ...thread, status: "active", updatedAt: 110 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "running");

    finishTurn(thread.id, "turn-f114-sys", "F114 system turn finished.");
    threads.set(thread.id, { ...thread, status: "idle", updatedAt: 120 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.reports.at(-1)?.summary, "F114 system turn finished.");
  }

  // F117: Archived fresh Context start (idleSeq=0, no continuation request) emits a turn-scoped provider error ->
  // MUST report failed (both live and on sync) rather than suppressing the failure and reporting done!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "active" as const, archivedAt: 1170, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.archived", { thread });
    assert.equal(observed.reports.some(r => r.status === "done"), false);

    const errSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${errSeq}`, threadId: thread.id, seq: errSeq, createdAt: Date.now(), scope: { kind: "turn", turnId: "start-f117" },
      type: "provider/error", data: { providerThreadId: "provider-thread", message: "Rate limit reached", errorInfo: { category: "rate-limit", httpStatusCode: 429, providerCode: null } },
    });
    threads.set(thread.id, { ...thread, status: "error", latestAttentionAt: 1171 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "failed");
    assert.equal(observed.reports.some(r => r.status === "done"), false);
  }

  // F124: Queued follow-up still in BB's queue when thread is archived -> defers settlement until accepted and completed.
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial reply.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial reply." });

    let queuedEntries: ReturnType<typeof makeQueueEntry>[] = [];
    let queuedInput: Parameters<Sdk["threads"]["send"]>[0]["input"] = [];
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      queuedInput = input;
      const entry = makeQueueEntry({ threadId, originPluginId: "bb-plugin-context-runner", content: input });
      queuedEntries = [entry];
      return { ok: true, delivery: "queued", queuedMessage: entry };
    });
    harness.sdk.stub("threads.queuedMessages.list", async () => queuedEntries);
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Queued follow-up.",
      outboxId: "msg-f124", idempotencyKey: "msg-f124" }];
    await cli("sync-now");
    observed.commands = [];

    const archivedThread = { ...threads.get(thread.id)!, status: "active" as const, archivedAt: 1240, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, archivedThread);
    await harness.behavior.emitThreadEvent("thread.archived", { thread: archivedThread });
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    // Queue drains, follow-up runs and finishes -> delivers the archived answer.
    const fuReq = requestTurn(thread.id, queuedInput);
    queuedEntries = [];
    acceptTurn(thread.id, fuReq, "fu-f124");
    finishTurn(thread.id, "fu-f124", "F124 queued follow-up final answer.");
    threads.set(thread.id, { ...archivedThread, status: "idle" });
    await cli("sync-now");
    assertArchived(observed.reports.at(-1));
    assert.equal(observed.reports.at(-1)?.summary, "F124 queued follow-up final answer.");
  }

  // F125: Archived active Context start with a pending interaction -> forwards question (waiting_for_input) and stays in flight!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { reload, cli, run, finish, threads } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "active" as const, archivedAt: 1250, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    const reloaded = await reload();
    reloaded.sdk.stub("threads.list", async ({ archived }: Parameters<Sdk["threads"]["list"]>[0] = {}) =>
      archived === true ? [{
        ...threads.get(thread.id)!, hasPendingInteraction: threads.get(thread.id)!.status === "active",
        activity: { activeBackgroundAgentCount: 0, activeBackgroundCommandCount: 0, activeGoalCount: 0, activePlanModeCount: 0, activeWorkflowCount: 0 },
      }] : []);
    reloaded.sdk.stub("threads.interactions.list", async () => [{
      id: "int-f125", threadId: thread.id, turnId: "start-f125", status: "pending", createdAt: Date.now(),
      resolvedAt: null, statusReason: null, resolution: null,
      providerId: "provider", providerRequestId: "req-f125", providerThreadId: "provider-thread",
      payload: { kind: "user_question", questions: [{ id: "q1", prompt: "F125 archived active question?", allowFreeText: true, multiSelect: false }] },
    }]);
    await run("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "waiting_for_input");
    assert.equal(observed.reports.at(-1)?.question, "F125 archived active question?");
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    // Once thread stops/goes idle -> periodic sync reports the archive.
    threads.set(thread.id, { ...thread, status: "idle" });
    await run("sync-now");
    assertArchived(observed.reports.at(-1));
  }

  // F126: During original Context start (no turn/input/accepted), BB rejects a human request as busy ->
  // original start completion MUST still deliver its answer!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records, requestTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = threads.get("thr_new")!;
    const busyHumanReq = requestTurn(thread.id, [{ type: "text", text: "busy human", mentions: [] }], { initiator: "user" });
    const rejSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${rejSeq}`, threadId: thread.id, seq: rejSeq, createdAt: Date.now(), scope: { kind: "thread" },
      type: "client/turn/rejected", data: { requestId: busyHumanReq, reason: "busy", message: "Busy." },
    });
    finishTurn(thread.id, "start", "F126 original start answer.");
    threads.set(thread.id, { ...thread, status: "idle" });
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "F126 original start answer." });
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.reports.at(-1)?.summary, "F126 original start answer.");
  }

  // F127: Archived active first Context turn records a thread-scoped system/error -> sync MUST report failed (not done)!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, records } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "active" as const, archivedAt: 1270, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.archived", { thread });
    assert.equal(observed.reports.some(r => r.status === "done"), false);

    const errSeq = (records.at(-1)?.seq ?? 0) + 1;
    records.push({
      id: `ev-${errSeq}`, threadId: thread.id, seq: errSeq, createdAt: Date.now(), scope: { kind: "thread" },
      type: "system/error", data: { code: "provider_process_exited", message: "Provider exited unexpectedly." },
    });
    threads.set(thread.id, { ...thread, status: "error", latestAttentionAt: 1271 });
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "failed");
    assert.equal(observed.reports.some(r => r.status === "done"), false);
  }

  // F133: Archived follow-up leaves queue and acquires matching client/turn/requested before turn/input/accepted ->
  // MUST NOT report premature done!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads, requestTurn, acceptTurn, finishTurn } = fake(t, fetcher);
    await connect({ cli, finish });
    const start = fixture.commands.commands[0];
    observed.commands = [start];
    await cli("sync-now");
    const thread = { ...threads.get("thr_new")!, status: "idle" as const, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    finishTurn(thread.id, "start", "Initial reply.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: "Initial reply." });

    let followUpReq = "";
    harness.sdk.stub("threads.send", async ({ threadId, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      followUpReq = requestTurn(threadId, input);
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [{ ...start, kind: "message", externalThreadId: thread.id, text: "Requested but not yet accepted.",
      outboxId: "msg-f133", idempotencyKey: "msg-f133" }];
    await cli("sync-now");
    observed.commands = [];

    const archivedThread = { ...threads.get(thread.id)!, status: "idle" as const, archivedAt: 1330, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, archivedThread);
    await harness.behavior.emitThreadEvent("thread.archived", { thread: archivedThread });
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);
    await cli("sync-now");
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);

    acceptTurn(thread.id, followUpReq, "fu-f133");
    await harness.behavior.emitThreadEvent("thread.archived", { thread: archivedThread });
    assert.equal(observed.reports.some(r => r.status === "done" || (r.archived && r.status === "idle")), false);
    finishTurn(thread.id, "fu-f133", "F133 accepted after archive answer.");
    threads.set(thread.id, { ...archivedThread, status: "idle" });
    await cli("sync-now");
    assertArchived(observed.reports.at(-1));
    assert.equal(observed.reports.at(-1)?.summary, "F133 accepted after archive answer.");
  }

  // F134: Live thread.archived on active first Context turn sets waitingBackground, then first turn posts a turn-scoped
  // pending question with no separate request/acceptance -> live interaction event MUST forward the question!
  {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const { harness, cli, finish, threads } = fake(t, fetcher);
    await connect({ cli, finish });
    observed.commands = fixture.commands.commands;
    await cli("sync-now");
    observed.commands = [];
    const thread = { ...threads.get("thr_new")!, status: "active" as const, archivedAt: 1340, activeBackgroundAgentCount: 0 };
    threads.set(thread.id, thread);
    await harness.behavior.emitThreadEvent("thread.archived", { thread });
    assert.equal(observed.reports.some(r => r.status === "done"), false);

    await harness.behavior.emitThreadEvent("interaction.pending", {
      thread,
      interaction: {
        id: "int-f134", threadId: thread.id, turnId: "start-f134", status: "pending", createdAt: Date.now(),
        resolvedAt: null, statusReason: null, resolution: null,
        providerId: "provider", providerRequestId: "req-f134", providerThreadId: "provider-thread",
        payload: { kind: "user_question", questions: [{ id: "q1", prompt: "F134 live question after archive?", allowFreeText: true, multiSelect: false }] },
      },
    });
    assert.equal(observed.reports.at(-1)?.status, "waiting_for_input");
    assert.equal(observed.reports.at(-1)?.question, "F134 live question after archive?");
  }
});

test("uses only the public BB plugin SDK", () => {
  const packageRoot = new URL("..", import.meta.url).pathname;
  // The app uses React and the disposable admission proof opens its own BB database.
  const result = experimental_scanPublicSdkOnly(packageRoot, { allow: [/^react$/u, /^better-sqlite3$/u, /^jsdom$/u, /^tsx\/esm$/u, /^@testing-library\/react$/u] });
  assert.deepEqual(result.violations, []);
  assert.deepEqual(result.privateDependencies, []);
});

function question(threadId = "thr_new") {
  return {
    id: "iq", threadId, turnId: "turn-1", createdAt: 0, resolvedAt: null, statusReason: null,
    resolution: null, status: "pending" as const, providerId: "provider", providerRequestId: "req", providerThreadId: "provider-thread",
    payload: { kind: "user_question" as const, questions: [{
      id: "branch", shortLabel: "Branch", prompt: "Which branch?", multiSelect: false, allowFreeText: true,
      options: [{ label: "Main", description: "Default branch", value: "main-internal" }],
    }] },
  };
}

async function waveHost(t: TestContext) {
  const { observed, fetcher } = await contextMock(t);
  observed.wave1 = true;
  observed.disabledTargetIds = [];
  const host = fake(t, fetcher);
  await connect(host);
  return { ...host, observed, get storage() { return host.storage; } };
}

test("Wave 1 negotiates a lightweight sync, refreshes inventory on changes and after one minute", async t => {
  const { harness, cli, observed } = await waveHost(t);
  const now = Date.now();
  const clock = t.mock.method(Date, "now", () => now);
  await cli("sync-now");
  const first = observed.syncs.at(-1)!;
  assert.deepEqual(first.abilities, ["live_read", "steer", "interactions", "lifecycle", "queue_control", "settings_update"]);
  assert.equal(first.runnerVersion, "1.6.12");
  assert.ok(first.openThreads);
  const lists = harness.inspection.sdk.callsTo("threads.list").length;
  clock.mock.mockImplementation(() => now + 59_999);
  await cli("sync-now");
  assert.equal(observed.syncs.at(-1)?.openThreads, undefined);
  assert.equal(harness.inspection.sdk.callsTo("threads.list").length, lists);
  clock.mock.mockImplementation(() => now + 60_000);
  await cli("sync-now");
  assert.ok(observed.syncs.at(-1)?.openThreads);
  await cli("config", "--allowed-repos", "proj_other");
  await cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.openThreads, []);
});

test("legacy servers receive full inventory and plain question fallback after input rejection", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  observed.rejectWave1 = true;
  const host = fake(t, fetcher);
  await connect(host);
  observed.commands = fixture.commands.commands;
  await host.cli("sync-now");
  assert.equal(observed.syncs.at(-1)?.runnerVersion, undefined);
  assert.equal(observed.syncs.at(-1)?.abilities, undefined);
  assert.ok(observed.syncs.at(-1)?.openThreads);
  await host.harness.behavior.emitThreadEvent("interaction.pending", { thread: host.threads.get("thr_new")!, interaction: question() });
  assert.deepEqual(observed.attempts.at(-2)?.pendingInteraction, fixture.v14.report.pendingInteraction);
  assert.equal(observed.reports.at(-1)?.question, "Which branch?");
  assert.equal(observed.reports.at(-1)?.pendingInteraction, undefined);
  assert.equal(observed.reports.at(-1)?.turnId, undefined);
});

test("answers resolve live labels to BB values exactly once across replay and reload", async t => {
  const { harness, cli, observed, threads, reload } = await waveHost(t);
  const [answer] = fixture.v14.commands.commands;
  observed.commands = [{ ...answer, outboxId: "future", kind: "unknown" }, ...fixture.commands.commands];
  await cli("sync-now");
  assert.equal(observed.reports.find(r => r.outboxId === "future")?.status, "failed");
  const interaction = question();
  await harness.behavior.emitThreadEvent("interaction.pending", { thread: threads.get("thr_new")!, interaction });
  assert.deepEqual(observed.reports.at(-1)?.pendingInteraction, fixture.v14.report.pendingInteraction);
  assert.equal(observed.reports.at(-1)?.turnId, "turn-1");
  harness.sdk.stub("threads.interactions.list", async () => [interaction]);
  harness.sdk.stub("threads.interactions.resolve", async () => ({ ...interaction, status: "resolved" }));
  observed.commands = [answer, answer];
  await cli("sync-now");
  assert.deepEqual(harness.inspection.sdk.callsTo("threads.interactions.resolve"), [[{
    threadId: "thr_new", interactionId: "iq", resolution: { kind: "user_answer", answers: { branch: { selected: ["main-internal"] } } },
  }]]);
  assert.equal(observed.reports.at(-1)?.status, "running");
  assert.equal(observed.reports.at(-1)?.turnId, "turn-1");
  const next = await reload();
  await cli("sync-now");
  assert.equal(next.inspection.sdk.callsTo("threads.interactions.resolve").length, 0);
  assert.equal(next.inspection.sdk.callsTo("threads.send").length, 0);
});

test("stale answers fail only the control, and only plan subjects allow approval decisions", async t => {
  const { harness, cli, observed, threads } = await waveHost(t);
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const [answer] = fixture.v14.commands.commands;
  let rows: object[] = [];
  harness.sdk.stub("threads.interactions.list", async () => rows);
  harness.sdk.stub("threads.interactions.resolve", async () => ({ status: "resolved" }));
  const send = async (id: string, response = answer.interactionResponse) => {
    observed.commands = [{ ...answer, outboxId: id, idempotencyKey: id, interactionResponse: response }];
    await cli("sync-now");
    return observed.reports.find(r => r.outboxId === id)!;
  };
  assert.equal((await send("missing")).status, "failed");
  rows = [{ ...question(), status: "resolved" }];
  threads.set("thr_new", { ...threads.get("thr_new")!, status: "idle" });
  assert.equal((await send("resolved")).status, "failed");
  rows = [{ ...question(), turnId: "new" }];
  const stale = await send("moved");
  assert.equal(stale.status, "failed");
  assert.equal(stale.pendingInteraction, undefined);
  assert.equal(stale.summary, "That question is no longer open in BB (it may have already been answered or superseded).");
  for (const kind of ["command", "file_change", "permission_grant", "tool_use", "plugin"]) {
    const payload = kind === "plugin" ? { kind, data: "private" } :
      { kind: "approval", subject: { kind, command: "private" }, availableDecisions: ["allow_once", "deny"] };
    rows = [{ ...question(), payload }];
    const report = await send(kind, { kind: "plan_confirmation", decision: "approve" });
    assert.equal(report.status, "failed");
    assert.equal(report.summary, "This BB confirmation must be answered directly in BB.");
  }
  assert.equal(harness.inspection.sdk.callsTo("threads.interactions.resolve").length, 0);
  rows = [{ ...question(), payload: { kind: "approval", subject: { kind: "plan", plan: "private" }, availableDecisions: ["allow_once", "deny"] } }];
  await send("plan", { kind: "plan_confirmation", decision: "approve" });
  assert.deepEqual(harness.inspection.sdk.callsTo("threads.interactions.resolve")[0][0], {
    threadId: "thr_new", interactionId: "iq", resolution: { decision: "allow_once", grantedPermissions: null },
  });
  assert.doesNotMatch(JSON.stringify(observed.reports), /private/);
});

test("steer, auto and queue dispatch modes and turn-bound message and stop guards", async t => {
  const { harness, cli, observed, acceptTurn } = await waveHost(t);
  const [start] = fixture.commands.commands;
  observed.commands = [start];
  await cli("sync-now");
  const command = (id: string, kind: string, delivery?: string, expectedTurnId?: string) => ({
    ...start, kind, outboxId: id, idempotencyKey: id, externalThreadId: "thr_new", delivery, expectedTurnId,
  });
  observed.commands = ["steer", "auto", "queue"].map(mode => command(mode, "message", mode));
  await cli("sync-now");
  assert.deepEqual(harness.inspection.sdk.callsTo("threads.send").map(([input]) => (input as { mode: string }).mode),
    ["steer-if-active", "auto", "queue-if-active"]);
  acceptTurn("thr_new", "manual", "new-turn");
  observed.commands = [command("late", "message", "steer", "earlier"), command("stop", "cancel", undefined, "earlier")];
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 3);
  assert.equal(harness.inspection.sdk.callsTo("threads.stop").length, 0);
  assert.equal(observed.reports.at(-1)?.turnId, "new-turn");
  assert.equal(observed.reports.at(-1)?.status, "running");
  assert.equal(observed.reports.at(-1)?.summary, "Skipped stop because the thread moved on to a newer turn.");
  assert.equal(observed.reports.find(r => r.outboxId === "late")?.status, "failed");
  observed.commands = [command("current", "cancel", undefined, "new-turn")];
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.stop").length, 1);
  assert.equal(observed.reports.at(-1)?.status, "cancelled");
});

test("start acknowledges and journals the initial BB turn as soon as it is visible", async t => {
  const { observed, cli, records, storage } = await waveHost(t);
  records.push({ id: "initial", seq: 1, threadId: "thr_new", createdAt: 10, type: "turn/started",
    scope: { kind: "turn", turnId: "A" }, data: { providerThreadId: "provider-thread" } });
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  assert.equal(observed.reports[0].status, "running");
  assert.equal(observed.reports[0].turnId, "A");
  assert.deepEqual(storage.database().prepare("SELECT turnId, turnStartedAt FROM tracking WHERE threadId = ?").get("thr_new"),
    { turnId: "A", turnStartedAt: 10 });
});

for (const source of ["start event", "timeline", "settled task"] as const) {
  test(`stop without a turn ID skips newer work using the ${source}`, async t => {
    const { observed, cli, harness, threads, records, finishTurn } = await waveHost(t);
    const [start] = fixture.commands.commands;
    observed.commands = [start];
    await cli("sync-now");
    const thread = threads.get("thr_new")!;
    if (source === "settled task") {
      finishTurn(thread.id, "A", "Done.");
      await harness.behavior.emitThreadEvent("thread.idle", { thread: { ...thread, status: "idle" }, lastAssistantText: "Done." });
      assert.equal(observed.reports.at(-1)?.status, "idle");
    }
    if (source === "timeline") {
      harness.sdk.stub("threads.timeline", async () => ({ rows: [
        { threadId: thread.id, turnId: "B", kind: "turn", status: "pending", startedAt: 20 },
      ] }));
    } else {
      records.push({ id: "new", seq: records.length + 1, threadId: thread.id, createdAt: 20, type: "turn/started",
        scope: { kind: "turn", turnId: "B" }, data: { providerThreadId: "provider-thread" } });
    }
    const stop = { ...start, kind: "cancel", externalThreadId: thread.id, outboxId: "stop", idempotencyKey: "stop",
      createdAt: source === "settled task" ? undefined : 19 };
    observed.commands = [stop];
    await cli("sync-now");
    assert.equal(harness.inspection.sdk.callsTo("threads.stop").length, 0);
    const receipt = observed.reports.at(-1)!;
    assert.equal(receipt.status, "running");
    assert.equal(receipt.turnId, "B");
    assert.equal(receipt.summary, "Skipped stop because the thread moved on to a newer turn.");
    observed.commands = [{ ...stop, outboxId: "retry", idempotencyKey: "retry", expectedTurnId: "B" }];
    await cli("sync-now");
    assert.equal(harness.inspection.sdk.callsTo("threads.stop").length, 1);
    assert.equal(observed.reports.at(-1)?.status, "cancelled");
  });
}

test("live search filters project, visibility, deleted and archived results and includes failures in inventory", async t => {
  const { observed, harness, threads, cli } = await waveHost(t);
  const source = threads.get("thr_existing")!;
  const failed = { ...source, id: "thr_failed", title: "Failure " + firstAccess, status: "error" as const };
  const archived = { ...source, id: "thr_archive", archivedAt: 1 };
  const hidden = { ...source, id: "thr_hidden", visibility: "hidden" as const };
  const disabled = { ...source, id: "thr_disabled", projectId: "proj_disabled" };
  const deleted = { ...source, id: "thr_deleted", deletedAt: 1 };
  for (const thread of [failed, archived, hidden, disabled, deleted]) threads.set(thread.id, thread);
  const group = (...rows: typeof source[]) => ({ total: rows.length, results: rows.map(thread => ({
    thread: { ...thread, hasPendingInteraction: false }, matches: [{ text: "Bearer SECRET " + "x".repeat(500) }],
  })) });
  harness.sdk.stub("threads.search", async () => ({ active: group(failed, hidden, disabled, deleted), archived: group(archived) }));
  const [search] = fixture.v14.commands.readRequests;
  observed.readRequests = [search, { ...search, requestId: "filtered", includeArchived: false, includeFailed: false },
    { ...search, requestId: "empty", targetIds: [] }, { ...search, requestId: "list", query: "", limit: 1 }];
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.search").length, 2);
  const [hits, filtered, empty, list] = observed.reads.map(r => r.result!);
  assert.deepEqual((hits.threads as Array<{ externalThreadId: string; status: string; archived: boolean }>)
    .map(row => [row.externalThreadId, row.status, row.archived]), [["thr_failed", "failed", false], ["thr_archive", "running", true]]);
  assert.doesNotMatch(JSON.stringify(observed.reads), /SECRET|mock-access|thr_hidden|thr_disabled|thr_deleted/);
  assert.equal((hits.threads as { snippet: string }[])[0].snippet.length, 400);
  assert.deepEqual(filtered.threads, []);
  assert.deepEqual(empty.threads, []);
  assert.equal(list.nextCursor, "1");
  assert.ok((observed.syncs[0].openThreads as {status: string}[]).some(row => row.status === "failed"));
});

test("live search pages eligible matches beyond 50 disabled hits within the byte budget", async t => {
  const { observed, harness, threads, cli } = await waveHost(t);
  const source = threads.get("thr_existing")!;
  const results = Array.from({ length: 60 }, (_, i) => ({
    thread: { ...source, id: `thr_${i}`, projectId: i < 50 ? "proj_disabled" : project.id, hasPendingInteraction: false },
    matches: [{ text: "parser " + "x".repeat(400) }],
  }));
  harness.sdk.stub("threads.search", async ({ limitPerGroup }: Parameters<Sdk["threads"]["search"]>[0]) => ({
    active: { total: results.length, results: results.slice(0, Number(limitPerGroup)) }, archived: { total: 0, results: [] },
  }));
  const [search] = fixture.v14.commands.readRequests;
  const ids: string[] = [];
  let cursor: unknown;
  for (let i = 0; i < 10; i++) {
    observed.readRequests = [{ ...search, requestId: `page-${i}`, cursor, limit: 6, maxBytes: 3000 }];
    await cli("sync-now");
    const page = observed.reads.at(-1)!.result!;
    assert.ok(Buffer.byteLength(JSON.stringify(page)) <= 3000);
    ids.push(...(page.threads as { externalThreadId: string }[]).map(row => row.externalThreadId));
    cursor = page.nextCursor;
    if (!i) assert.ok(cursor);
    if (!cursor) break;
  }
  assert.equal(cursor, undefined);
  assert.deepEqual(ids, results.slice(50).map(r => r.thread.id));
});

test("live reads redact private links in prose while keeping public links and surrounding text", async t => {
  const { observed, harness, threads, texts, cli } = await waveHost(t);
  const threadId = "thr_existing";
  const prose = "See [BB](https://bb.team.TS.NET:443/path?thread=thr_1#step), http://build.local:8080/logs. " +
    "**https://deploy.local** and “https://bb.team.ts.net”. Keep https://bb.local.example/path and https://example.org/file.ts.net";
  const safe = "See [BB]([private link]), [private link]. **[private link]** and “[private link]”. " +
    "Keep https://bb.local.example/path and https://example.org/file.ts.net";
  threads.set(threadId, { ...threads.get(threadId)!, title: prose });
  texts.set(threadId, prose);
  const stub = harness.sdk.stub;
  stub("threads.conversationOutline", async () => ({ items: [{ role: "assistant", preview: prose }] }));
  stub("threads.timeline", async () => ({
    rows: [{ threadId, kind: "conversation", text: prose, role: "user", sourceSeqStart: 2 }], timelinePage: {},
  }));
  stub("terminals.list", async () => ({ sessions: [{ id: "mine", title: "Build", threadId, status: "running" }] }));
  stub("terminals.output", async () => ({ chunks: [{ dataBase64: Buffer.from(prose).toString("base64") }], truncated: false }));
  observed.readRequests = [{ requestId: "private", kind: "inspect", externalThreadId: threadId, terminalId: "mine",
    sections: ["summary", "output", "outline", "timeline", "terminals"] }];
  await cli("sync-now");
  const data = observed.reads[0].result!;
  assert.equal((data.thread as { title: string }).title, safe);
  assert.deepEqual(data.output, { text: safe, truncated: false });
  assert.deepEqual(data.outline, [{ role: "assistant", summary: safe }]);
  assert.deepEqual(data.timeline, { items: [{ kind: "conversation", seq: 2, role: "user", text: safe }], truncated: false });
  assert.equal((data.terminals as { outputTail: string }[])[0].outputTail, safe);
});

test("inspect maps every section, excludes raw approval payloads and confines terminals and diffs to the thread", async t => {
  const { observed, harness, threads, texts, cli, acceptTurn } = await waveHost(t);
  const threadId = "thr_existing";
  const thread = { ...threads.get(threadId)!, environmentId: "env_only" };
  threads.set(threadId, thread);
  acceptTurn(threadId, "start", "turn-1");
  const stub = harness.sdk.stub;
  const source = question(threadId);
  const approvals = ["command", "file_change", "tool_use", "permission_grant", "plan"].map(kind => ({
    ...source, id: kind, payload: { kind: "approval", subject: { kind, command: "PRIVATE", plan: "PRIVATE" } },
  }));
  stub("threads.interactions.list", async () => [source, ...approvals, { ...source, id: "form", payload: { kind: "plugin", data: "PRIVATE" } }]);
  stub("threads.conversationOutline", async () => ({ items: [{ role: "assistant", preview: "Bearer PRIVATE" }] }));
  stub("threads.timeline", async () => ({
    rows: [{ threadId, kind: "conversation", text: "Bearer PRIVATE", role: "user", sourceSeqStart: 2 },
      { threadId, kind: "work", workKind: "approval", command: "PRIVATE" }],
    timelinePage: { olderCursor: { anchorId: "older", anchorSeq: 2 } },
  }));
  stub("threads.queuedMessages.list", async () => [{ threadId, id: "q", createdAt: 2, waitingOn: { kind: "interaction" },
    content: [{ type: "text", text: "next" }, { type: "text", visibility: "agent-only", text: "PRIVATE" }] }]);
  threads.set("thr_child", { ...thread, id: "thr_child" });
  threads.set("thr_hidden", { ...thread, id: "thr_hidden", visibility: "hidden" });
  threads.set("thr_disabled", { ...thread, id: "thr_disabled", projectId: "disabled" });
  stub("threads.experimental_listDescendants", async () => ({ threads: [{ threadId, descendantIds: ["thr_child", "thr_hidden", "thr_disabled"] }] }));
  stub("environments.status", async () => ({ outcome: "available", workspace: { branch: { currentBranch: "topic" },
    workingTree: { hasUncommittedChanges: true, state: "dirty_uncommitted", files: [{ status: "??" }] } } }));
  stub("environments.diffFiles", async () => ({ outcome: "available", files: [{ path: "app.ts", changeKind: "modified", additions: 1, deletions: 1 }],
    initialPatches: [{ path: "app.ts", patch: "+password=PRIVATE", truncated: false }] }));
  stub("environments.diffFile", async () => ({ path: "app.ts", content: "PRIVATE", contentEncoding: "utf8" }));
  stub("terminals.list", async () => ({ sessions: [{ id: "mine", title: "Build", threadId, status: "running" },
    { id: "foreign", title: "PRIVATE", threadId: "thr_other" }] }));
  stub("terminals.output", async () => ({ chunks: [{ dataBase64: Buffer.from("Build OK\nBearer PRIVATE").toString("base64") }], truncated: false }));
  stub("threads.context", async () => ({ usage: { estimated: true, usedTokens: 42, modelContextWindow: 1024, snapshot: { providerSessionId: "PRIVATE" } } }));
  texts.set(threadId, "output " + firstAccess);
  const read = { requestId: "all", kind: "inspect", externalThreadId: threadId, targetId: project.id, terminalId: "mine", diffPath: "app.ts",
    timelineCursor: "7:previous", sections: ["summary", "output", "outline", "timeline", "interactions", "queue", "descendants", "status", "diff", "terminals", "context"] };
  observed.readRequests = [read, { ...read, requestId: "foreign", terminalId: "foreign", sections: ["terminals"] }];
  await cli("sync-now");
  const data = observed.reads[0].result!;
  assert.ok(data);
  assert.doesNotMatch(JSON.stringify(observed.reads), /PRIVATE|mock-access|thr_hidden|thr_disabled|main-internal/);
  assert.deepEqual(data.output, { text: "output [redacted]", truncated: false });
  assert.deepEqual(data.outline, [{ role: "assistant", summary: "Bearer [redacted]" }]);
  assert.deepEqual(data.queue, [{ id: "q", text: "next", createdAt: 2, waitingOn: "interaction" }]);
  assert.deepEqual(data.context, { usage: { estimated: true, usedTokens: 42, modelContextWindow: 1024 } });
  assert.deepEqual(data.environmentStatus, { branch: "topic", dirty: true, untrackedCount: 1, summary: "dirty_uncommitted" });
  assert.match(JSON.stringify(data.descendants), /thr_child/);
  assert.match(JSON.stringify(data.diff), /password=\[redacted\]/);
  assert.match(JSON.stringify(data.terminals), /Build OK/);
  assert.match(JSON.stringify(data.timeline), /2:older/);
  assert.deepEqual((data.interactions as object[])[0], fixture.v14.report.pendingInteraction);
  for (const row of (data.interactions as typeof fixture.v14.report.pendingInteraction[]).slice(1)) {
    assert.equal(row.answerableFromContext, row.interactionId === "plan");
    if (!row.answerableFromContext) assert.equal(row.summary, "This coding thread requires direct confirmation in BB.");
    else assert.equal(row.kind, "plan_confirmation");
  }
  const calls = harness.inspection.sdk.callsTo;
  assert.equal(calls("terminals.output").length, 1);
  for (const [arg] of calls("terminals.list")) assert.deepEqual((arg as { scope: unknown }).scope, { kind: "thread", threadId });
  for (const method of ["environments.status", "environments.diffFiles", "environments.diffFile"] as const) {
    assert.equal((calls(method)[0][0] as { environmentId: string }).environmentId, "env_only");
  }
  assert.equal((calls("threads.timeline")[0][0] as { beforeAnchorId: string }).beforeAnchorId, "previous");
  texts.set(threadId, '𝄞"\n'.repeat(50000));
  observed.readRequests = [{ ...read, requestId: "budget", maxBytes: 1024, sections: ["output"] }];
  await cli("sync-now");
  const small = observed.reads.at(-1)!.result!;
  assert.ok(Buffer.byteLength(JSON.stringify(small)) <= 1024);
  assert.equal(small.truncated, true);
  assert.equal((small.output as { truncated: boolean }).truncated, true);
});

test("inspect denies non-visible, deleted, mismatched and unavailable targets without reading output", async t => {
  const { observed, threads, cli, harness } = await waveHost(t);
  const thread = threads.get("thr_existing")!;
  threads.set("thr_hidden", { ...thread, id: "thr_hidden", visibility: "hidden" });
  threads.set("thr_deleted", { ...thread, id: "thr_deleted", deletedAt: 123 });
  threads.set("thr_other", { ...thread, id: "thr_other", projectId: "disabled" });
  observed.readRequests = ["thr_hidden", "thr_deleted", "thr_other", "thr_missing", "thr_existing"].map(externalThreadId => ({
    requestId: externalThreadId, kind: "inspect", externalThreadId, targetId: externalThreadId === "thr_existing" ? "wrong" : undefined,
  }));
  await cli("sync-now");
  assert.deepEqual(observed.reads.map(r => r.ok), [false, false, false, false, false]);
  assert.equal(harness.inspection.sdk.callsTo("threads.output").length, 0);
});

test("policy-only reads respect current disabled projects, and revoked commands never run mid-batch", async t => {
  const { observed, harness, run } = await waveHost(t);
  observed.policyReads = [{ requestId: "policy", kind: "search", query: "", targetIds: [project.id] }];
  const [start] = fixture.commands.commands;
  observed.commands = ["first", "second"].map(id => ({
    ...start, kind: "message", externalThreadId: "thr_existing", outboxId: id, idempotencyKey: id,
  }));
  harness.sdk.stub("threads.send", async () => {
    observed.disabledTargetIds = [project.id];
    observed.policyReads = [{ requestId: "blocked", kind: "inspect", externalThreadId: "thr_existing" }];
    return { ok: true, delivery: "sent" };
  });
  const result = await run("sync-now");
  assert.match(result.stderr!, /outside the runner's current targets/);
  assert.deepEqual(observed.reads.map(r => [r.requestId, r.ok]), [["policy", true], ["blocked", false]]);
  assert.equal(harness.inspection.sdk.callsTo("threads.send").length, 1);
  assert.equal(harness.inspection.sdk.callsTo("threads.output").length, 0);
});

test("reads use the default sections and never pass arbitrary host paths to diffFile", async t => {
  const { harness, observed, threads, cli } = await waveHost(t);
  const threadId = "thr_existing";
  threads.set(threadId, { ...threads.get(threadId)!, environmentId: "env_thread" });
  harness.sdk.stub("threads.interactions.list", async () => []);
  harness.sdk.stub("environments.status", async () => ({ outcome: "not_applicable" }));
  const paths = ["/outside", "../outside", "C:\\outside", "unchanged.ts"];
  harness.sdk.stub("environments.diffFiles", async () => ({ outcome: "available", files: paths.slice(0, 3).map(path => ({ path })) }));
  const base = { kind: "inspect", externalThreadId: threadId };
  observed.readRequests = [{ ...base, requestId: "default" }, ...paths.map((diffPath, i) => ({
    ...base, requestId: String(i), sections: ["diff"], diffPath,
  }))];
  await cli("sync-now");
  assert.deepEqual(Object.keys(observed.reads[0].result!).sort(), ["environmentStatus", "interactions", "kind", "output", "queue", "thread"]);
  assert.deepEqual(observed.reads.slice(1).map(r => r.ok), [false, false, false, false]);
  assert.equal(harness.inspection.sdk.callsTo("environments.diffFile").length, 0);
});

test("BB turn becoming active after the spawn receipt reports its ID", async t => {
  const { observed, harness, threads, cli, requestTurn, acceptTurn } = await waveHost(t);
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  acceptTurn("thr_new", requestTurn("thr_new", plain("Start"), { source: "spawn" }), "late-turn");
  await harness.behavior.emitThreadEvent("thread.active", { thread: threads.get("thr_new")! });
  assert.equal(observed.reports.at(-1)?.turnId, "late-turn");
  assert.equal(observed.reports.at(-1)?.status, "running");
});

test("a stalled SDK read times out without dropping its sibling or leaking provider diagnostics", { timeout: 3000 }, async t => {
  const { harness, observed, cli } = await waveHost(t);
  const timeout = AbortSignal.timeout.bind(AbortSignal);
  t.mock.method(AbortSignal, "timeout", (ms: number) => timeout(ms === 8000 ? 100 : ms));
  harness.sdk.stub("threads.output", () => new Promise(() => undefined));
  const inspect = { kind: "inspect", externalThreadId: "thr_existing" };
  observed.readRequests = [
    { ...inspect, requestId: "stalled", sections: ["output"] },
    { ...inspect, requestId: "sibling", sections: ["summary"] },
  ];
  await cli("sync-now");
  assert.equal(observed.reads[0].errorCode, "read_timeout");
  assert.equal(observed.reads[1].ok, true);
});

test("a competing BB resolution is stale and tampered answer labels are refused", async t => {
  const { harness, observed, cli } = await waveHost(t);
  observed.commands = fixture.commands.commands;
  await cli("sync-now");
  const [answer] = fixture.v14.commands.commands;
  let pending = true;
  harness.sdk.stub("threads.interactions.list", async () => pending ? [question()] : []);
  harness.sdk.stub("threads.interactions.resolve", async () => {
    pending = false;
    throw new Error("private resolution details");
  });
  observed.commands = [{ ...answer, outboxId: "wrong", idempotencyKey: "wrong",
    interactionResponse: { kind: "user_question", answers: [{ questionId: "branch", selectedLabels: ["missing"] }] } }, answer];
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.interactions.resolve").length, 1);
  assert.equal(observed.reports.find(r => r.outboxId === "wrong")?.status, "failed");
  assert.match(String(observed.reports.at(-1)?.summary), /no longer open in BB/);
  assert.doesNotMatch(JSON.stringify(observed.reports), /private resolution details/);
});

test("a first native answer requires a live, turn-bound, answerable question and starts tracking only on success", async t => {
  const { observed, cli, harness, threads, run } = await waveHost(t);
  const thread = threads.get("thr_existing")!;
  const interaction = question(thread.id);
  const answer = { ...fixture.v14.commands.commands[0], externalThreadId: thread.id,
    interactionResponse: { kind: "user_question", answers: [{ questionId: "branch", text: "release" }] } };
  const send = async (id: string, changes: object = {}) => {
    observed.commands = [{ ...answer, ...changes, outboxId: id, idempotencyKey: id }];
    await cli("sync-now");
    return observed.reports.find(r => r.outboxId === id);
  };
  let open: object = interaction;
  harness.sdk.stub("threads.interactions.list", async () => [open]);
  harness.sdk.stub("threads.interactions.resolve", async () => ({ ...interaction, status: "resolved" }));
  assert.equal((await send("missing-turn", { expectedTurnId: undefined }))?.status, "failed");
  assert.equal((await send("wrong-turn", { expectedTurnId: "old" }))?.status, "failed");
  assert.equal((await send("wrong-question", { interactionId: "old" }))?.status, "failed");
  open = { ...interaction, payload: { kind: "approval", subject: { kind: "command" } } };
  assert.equal((await send("direct", { interactionResponse: { kind: "plan_confirmation", decision: "approve" } }))?.status, "failed");
  open = interaction;
  interaction.payload.questions[0].allowFreeText = false;
  observed.readRequests = [{ kind: "inspect", requestId: "choice", externalThreadId: thread.id, sections: ["interactions"] }];
  assert.equal((await send("no-text"))?.status, "failed");
  assert.equal((observed.reads[0].result!.interactions as typeof fixture.v14.report.pendingInteraction[])[0].questions[0].allowFreeText, false);
  observed.readRequests = [];
  observed.commands = [{ ...answer, kind: "cancel", outboxId: "native-stop", idempotencyKey: "native-stop" }];
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "idle");
  assert.equal(harness.inspection.sdk.callsTo("threads.stop").length, 0);
  assert.equal(harness.inspection.sdk.callsTo("threads.interactions.resolve").length, 0);
  interaction.payload.questions[0].allowFreeText = true;
  assert.equal((await send("accepted"))?.status, "running");
  await cli("sync-now");
  assert.deepEqual(harness.inspection.sdk.callsTo("threads.interactions.resolve"), [[{
    threadId: thread.id, interactionId: "iq", resolution: { kind: "user_answer", answers: { branch: { selected: [], freeText: "release" } } },
  }]]);
  await harness.behavior.emitThreadEvent("interaction.pending", { thread, interaction: { ...interaction, id: "next" } });
  assert.equal(observed.reports.at(-1)?.outboxId, "accepted");
  assert.equal(observed.reports.at(-1)?.status, "waiting_for_input");
  observed.commands = [{ ...answer, taskId: "other", outboxId: "other", idempotencyKey: "other" }];
  assert.match((await run("sync-now")).stderr!, /another conversation still needs/);
  assert.equal(harness.inspection.sdk.callsTo("threads.interactions.resolve").length, 1);
});

for (const kind of ["answer_interaction", "cancel"] as const) {
  test(`skipped ${kind} preserves the original command for ordinary progress and completion across reload`, async t => {
    const { observed, cli, harness, threads, records, finishTurn, reload } = await waveHost(t);
    const [start] = fixture.commands.commands;
    observed.commands = [start];
    await cli("sync-now");
    const thread = threads.get("thr_new")!;
    records.push({ id: "second", seq: 1, threadId: thread.id, createdAt: 1, type: "turn/started",
      scope: { kind: "turn", turnId: "turn-2" }, data: { providerThreadId: "provider-thread" } });
    const [answer] = fixture.v14.commands.commands;
    harness.sdk.stub("threads.interactions.list", async () => [{ ...question(), id: "replacement", turnId: "turn-2" }]);
    observed.commands = [{ ...answer, kind }];
    await cli("sync-now");
    const skipped = observed.reports.at(-1)!;
    assert.equal(skipped.outboxId, answer.outboxId);
    assert.equal(skipped.status, kind === "cancel" ? "running" : "failed");
    assert.equal(harness.inspection.sdk.callsTo("threads.interactions.resolve").length, 0);
    assert.equal(harness.inspection.sdk.callsTo("threads.stop").length, 0);
    observed.commands = [];
    const next = await reload();
    await cli("sync-now");
    const emit = next.behavior.emitThreadEvent;
    await emit("thread.active", { thread });
    assert.equal(observed.reports.at(-1)?.turnId, "turn-2");
    assert.equal(observed.reports.at(-1)?.status, "running");
    assert.equal(observed.reports.at(-1)?.outboxId, start.outboxId);
    finishTurn(thread.id, "turn-2", "Finished the original work.");
    await emit("thread.idle", { thread: { ...thread, status: "idle" }, lastAssistantText: "Finished the original work." });
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.reports.at(-1)?.summary, "Finished the original work.");
    assert.equal(observed.reports.at(-1)?.outboxId, start.outboxId);
  });
}

for (const via of ["event", "poll", "delayed turn ID"] as const) {
  test(`queued B lets A ask and receive an answer via ${via}, then reports only B's completion`, async t => {
    const { observed, cli, harness, threads, requestTurn, acceptTurn, finishTurn } = await waveHost(t);
    const [start] = fixture.commands.commands;
    observed.commands = [start];
    await cli("sync-now");
    const thread = threads.get("thr_new")!;
    const emit = harness.behavior.emitThreadEvent;
    if (via !== "delayed turn ID") {
      acceptTurn(thread.id, "start", "A");
      await emit("thread.active", { thread });
    }
    let queued: SendInput = [];
    harness.sdk.stub("threads.send", async ({ mode, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      assert.equal(mode, "queue-if-active");
      queued = input;
      return { ok: true, delivery: "queued", queuedMessage: makeQueueEntry({ threadId: thread.id, content: input }) };
    });
    observed.commands = [{ ...start, kind: "message", delivery: "queue", externalThreadId: thread.id,
      outboxId: "follow", idempotencyKey: "follow", text: "Check the parser." }];
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.turnId, undefined);
    if (via === "delayed turn ID") acceptTurn(thread.id, "start", "A");
    const interaction = { ...question(), turnId: "A" };
    let pending = true;
    harness.sdk.stub("threads.interactions.list", async () => pending ? [interaction] : []);
    harness.sdk.stub("threads.interactions.resolve", async () => {
      pending = false;
      return { ...interaction, status: "resolved" };
    });
    if (via !== "poll") {
      await emit("interaction.pending", { thread, interaction });
    } else {
      harness.sdk.stub("threads.list", async () => [{ ...thread, hasPendingInteraction: pending }]);
      observed.commands = [];
      await cli("sync-now");
    }
    const waiting = observed.reports.at(-1)!;
    assert.equal(waiting.status, "waiting_for_input");
    assert.equal(waiting.turnId, "A");
    assert.deepEqual(waiting.pendingInteraction, { ...fixture.v14.report.pendingInteraction, turnId: "A" });
    const [answer] = fixture.v14.commands.commands;
    observed.commands = [{ ...answer, expectedTurnId: "A" }];
    await cli("sync-now");
    assert.equal(harness.inspection.sdk.callsTo("threads.interactions.resolve").length, 1);
    assert.equal(observed.reports.at(-1)?.status, "running");
    assert.equal(observed.reports.at(-1)?.turnId, "A");
    finishTurn(thread.id, "A", "Previous result.");
    await emit("thread.idle", { thread: { ...thread, status: "idle" }, lastAssistantText: "Previous result." });
    assert.equal(observed.reports.at(-1)?.outboxId, answer.outboxId);
    acceptTurn(thread.id, requestTurn(thread.id, queued), "B");
    await emit("thread.active", { thread });
    assert.equal(observed.reports.at(-1)?.turnId, "B");
    assert.equal(observed.reports.at(-1)?.outboxId, "follow");
    finishTurn(thread.id, "B", "Parser verified.");
    await emit("thread.idle", { thread: { ...thread, status: "idle" }, lastAssistantText: "Previous result." });
    const completion = observed.reports.at(-1)!;
    assert.equal(completion.status, "idle");
    assert.equal(completion.turnId, "B");
    assert.equal(completion.outboxId, "follow");
    assert.equal(completion.summary, "Parser verified.");
    assert.ok(!observed.reports.some(r => r.summary === "Previous result."));
  });
}

for (const delivery of ["queue", "auto"] as const) {
  test(`${delivery} delivery behind A reports only accepted turn B and answers its question`, async t => {
    const { observed, cli, harness, threads, requestTurn, acceptTurn, finishTurn, storage } = await waveHost(t);
    const [start] = fixture.commands.commands;
    observed.commands = [start];
    await cli("sync-now");
    const thread = threads.get("thr_new")!;
    const emit = harness.behavior.emitThreadEvent;
    acceptTurn(thread.id, requestTurn(thread.id, plain("Start"), { source: "spawn" }), "A");
    await emit("thread.active", { thread });
    assert.equal(observed.reports.at(-1)?.turnId, "A");
    let queued: SendInput = [];
    harness.sdk.stub("threads.send", async ({ mode, input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      assert.equal(mode, delivery === "queue" ? "queue-if-active" : "auto");
      queued = input;
      return { ok: true, delivery: "queued", queuedMessage: makeQueueEntry({ threadId: thread.id, content: input }) };
    });
    observed.commands = [{ ...start, kind: "message", delivery, externalThreadId: thread.id,
      outboxId: "follow", idempotencyKey: "follow", text: "Check the parser." }];
    await cli("sync-now");
    const receipt = observed.reports.at(-1)!;
    assert.equal(receipt.outboxId, "follow");
    assert.equal(receipt.turnId, undefined);
    await emit("thread.active", { thread });
    await emit("interaction.pending", { thread, interaction: { ...question(), turnId: "stale", id: "previous" } });
    finishTurn(thread.id, "A", "Previous result.");
    await emit("thread.idle", { thread: { ...thread, status: "idle" }, lastAssistantText: "Previous result." });
    assert.equal(observed.reports.at(-1), receipt);
    const request = requestTurn(thread.id, queued);
    acceptTurn(thread.id, request, "B");
    await emit("thread.active", { thread });
    assert.equal(observed.reports.at(-1)?.turnId, "B");
    assert.equal(observed.reports.at(-1)?.outboxId, "follow");
    const interaction = { ...question(), turnId: "B" };
    await emit("interaction.pending", { thread, interaction });
    const waiting = observed.reports.at(-1)!;
    assert.equal(waiting.status, "waiting_for_input");
    assert.equal(waiting.outboxId, "follow");
    assert.deepEqual(waiting.pendingInteraction, { ...fixture.v14.report.pendingInteraction, turnId: "B" });
    harness.sdk.stub("threads.interactions.list", async () => [interaction]);
    harness.sdk.stub("threads.interactions.resolve", async () => ({ ...interaction, status: "resolved" }));
    const [answer] = fixture.v14.commands.commands;
    observed.commands = [{ ...answer, expectedTurnId: "B" }];
    await cli("sync-now");
    assert.equal(harness.inspection.sdk.callsTo("threads.interactions.resolve").length, 1);
    assert.equal(observed.reports.at(-1)?.outboxId, answer.outboxId);
    assert.equal(observed.reports.at(-1)?.turnId, "B");
    finishTurn(thread.id, "B", "Parser verified.");
    await emit("thread.idle", { thread: { ...thread, status: "idle" }, lastAssistantText: "Previous result." });
    const completion = observed.reports.at(-1)!;
    assert.equal(completion.status, "idle");
    assert.equal(completion.turnId, "B");
    assert.equal(completion.outboxId, answer.outboxId);
    assert.equal(storage.database().prepare("SELECT commandId FROM tracking WHERE threadId = ?").pluck().get(thread.id), "follow");
    assert.equal(completion.summary, "Parser verified.");
  });
}

test("live search beyond the 200-thread inventory admits only returned threads for message, steer and answer", async t => {
  const { observed, harness, cli, run, threads, reload } = await waveHost(t);
  const source = threads.get("thr_existing")!;
  for (let i = 0; i < 200; i++) {
    const id = `thr_filler_${i}`;
    threads.set(id, { ...source, id });
  }
  const ids = ["thr_message", "thr_steer", "thr_answer", "thr_unoffered"];
  for (const id of ids) threads.set(id, { ...source, id, updatedAt: 1 });
  const results = ids.slice(0, 3).map(id => ({ thread: { ...threads.get(id)!, hasPendingInteraction: id === "thr_answer" }, matches: [] }));
  harness.sdk.stub("threads.search", async () => ({ active: { total: results.length, results }, archived: { total: 0, results: [] } }));
  observed.readRequests = [fixture.v14.commands.readRequests[0]];
  await cli("sync-now");
  const inventory = observed.syncs.at(-1)!.openThreads as { externalThreadId: string }[];
  assert.equal(inventory.length, 200);
  assert.ok(inventory.every(thread => !ids.includes(thread.externalThreadId)));
  assert.deepEqual((observed.reads[0].result!.threads as typeof inventory).map(t => t.externalThreadId), ids.slice(0, 3));
  observed.readRequests = [];
  const next = await reload();
  const interaction = question("thr_answer");
  next.sdk.stub("threads.interactions.list", async () => [interaction]);
  next.sdk.stub("threads.interactions.resolve", async () => ({ ...interaction, status: "resolved" }));
  const [start] = fixture.commands.commands;
  const [answer] = fixture.v14.commands.commands;
  observed.commands = ids.slice(0, 3).map((id, index) => ({
    ...(index === 2 ? answer : { ...start, kind: "message", delivery: index === 1 ? "steer" : "queue" }),
    externalThreadId: id, taskId: id, outboxId: id, idempotencyKey: id,
  }));
  await cli("sync-now");
  assert.deepEqual(next.inspection.sdk.callsTo("threads.send").map(([input]) => (input as { mode: string }).mode),
    ["queue-if-active", "steer-if-active"]);
  assert.equal(next.inspection.sdk.callsTo("threads.interactions.resolve").length, 1);
  assert.deepEqual(observed.reports.filter(r => !r.reportId).map(r => r.outboxId), ids.slice(0, 3));
  observed.commands = [{ ...answer, externalThreadId: ids[3] }];
  assert.match((await run("sync-now")).stderr!, /outside this task's scope/);
  assert.equal(next.inspection.sdk.callsTo("threads.interactions.resolve").length, 1);
});

const waveStart = fixture.commands.commands[0];
const operation = (kind: string, key: string, params: object = {}) => ({
  ...waveStart, kind, outboxId: key, idempotencyKey: key, ...params,
});

test("Wave 2 catalogs 100 models, session controls and enrolled hosts and resolves fresh defaults on each poll", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.wave1 = observed.supportsRunOptions = true;
  observed.disabledTargetIds = [];
  const host = fake(t, fetcher);
  let available = true;
  const { sdk, inspection } = host.harness;
  sdk.stub("providers.list", () => [
    { id: "disabled", available: true, enabled: false }, { id: "codex", available, family: "openai" },
    { id: "agent", available: true, family: "anthropic" },
  ]);
  observed.completeness = true;
  sdk.stub("hosts.list", () => [hostTest, ...Array.from({ length: 34 }, (_, i) => ({
    id: "host_" + i, name: "Host " + i, status: "disconnected",
  }))]);
  sdk.stub("providers.models", ({ providerId }: { providerId: string }) => ({
    models: Array.from({ length: providerId === "agent" ? 1 : 104 }, (_, i) => ({
      model: providerId === "agent" ? "opus-1" : "astra-" + i, displayName: "Model " + i,
      supportedReasoningEfforts: ["max", "custom:1", "bad level", "max"].map(reasoningEffort => ({ reasoningEffort })),
      defaultReasoningEffort: "custom:1", supportedServiceTiers: [{ id: "default" }, { id: "fast" }],
      defaultServiceTier: "default", sessionOptions: [
        { id: "thinking", type: "boolean", label: "Think" },
        { id: "scope", type: "select", label: "Scope", values: [{ id: "short" }, { id: "full" }] },
      ],
    })),
  }));
  const chain = [{ providerFamily: "OpenAI", modelFamily: "ASTRA", reasoningLevel: "max", serviceTier: "fast" },
    { providerFamily: "Claude", modelFamily: "opus", reasoningLevel: "extra", serviceTier: "invalid" }];
  await host.cli("config", "--priority-chain", JSON.stringify(chain), "--service-tier", "fast");
  await connect(host);
  observed.commands = [waveStart];
  await host.cli("sync-now");
  const options = observed.syncs.at(-1)!.runOptions as import("../src/protocol.ts").RunOptions;
  assert.equal(options.models?.length, 100);
  assert.equal(options.hosts?.length, 32);
  assert.deepEqual(options.hosts?.[0], wireHost);
  assert.equal(options.hostsTruncated, true);
  assert.equal(options.hosts?.[1].online, false);
  assert.deepEqual(options.models?.[9].reasoningLevels, ["max", "custom:1"]);
  assert.deepEqual(options.models?.[9].serviceTiers, ["default", "fast"]);
  assert.deepEqual(options.models?.[9].sessionOptions, [
    { id: "thinking", label: "Think", kind: "boolean" }, { id: "scope", label: "Scope", kind: "select", values: ["short", "full"] },
  ]);
  assert.deepEqual(options.priorityChain, chain);
  const resolved = { providerId: "codex", model: "astra-103", reasoningLevel: "max", serviceTier: "fast" };
  assert.deepEqual(options.resolvedDefault, resolved);
  const spawn = inspection.sdk.callsTo("threads.spawn")[0][0] as Record<string, unknown>;
  for (const [key, value] of Object.entries(resolved)) assert.equal(spawn[key], value);
  assert.ok(Number.isSafeInteger(observed.reports[0].turnStartedAt));
  available = false;
  observed.commands = [];
  await host.cli("sync-now");
  assert.deepEqual((observed.syncs.at(-1)!.runOptions as typeof options).resolvedDefault,
    { providerId: "agent", model: "opus-1", reasoningLevel: "custom:1", serviceTier: "default" });
  assert.ok(!inspection.sdk.callsTo("providers.models").some(([arg]) => (arg as { providerId: string }).providerId === "disabled"));
});

test("Wave 2 owner config and connection-level settings persist, acknowledge, refresh and deduplicate", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.wave1 = observed.supportsRunOptions = true;
  observed.disabledTargetIds = [];
  const host = fake(t, fetcher);
  await connect(host);
  const chain = [{ providerFamily: "gemini", modelFamily: "neon" }];
  const rpc = host.harness.behavior.callRpc;
  const status = await rpc("updateConfig", { priorityChain: chain, provider: "static", model: "base", serviceTier: "fast" }) as RunnerStatus;
  assert.deepEqual(status.priorityChain, chain);
  assert.deepEqual(status.resolvedDefault, { providerId: "static", model: "base", serviceTier: "fast" });
  await assert.rejects(rpc("updateConfig", { allowedRepos: "" }));
  assert.notEqual((await host.run("config", "--priority-chain", "invalid")).exitCode, 0);
  assert.notEqual((await host.run("config", "--priority-chain", JSON.stringify(Array(17).fill(chain[0])))).exitCode, 0);
  assert.deepEqual(JSON.parse(await host.cli("config", "--priority-chain", "clear")).priorityChain, []);
  const settings = { priorityChain: chain, model: "next", reasoningLevel: "max", serviceTier: null };
  observed.commands = [operation("update_settings", "settings", { taskId: undefined, targetName: undefined, targetId: undefined, settings })];
  await host.cli("sync-now");
  assert.equal(observed.reports[0]?.outboxId, "settings");
  assert.equal(observed.reports[0]?.status, "done");
  assert.equal(observed.reports[0]?.externalThreadId, undefined);
  const refresh = observed.syncs.at(-1)!;
  assert.equal(refresh.claimLimit, 0);
  assert.equal(refresh.waitMs, undefined);
  assert.deepEqual((refresh.runOptions as RunnerStatus).resolvedDefault, { providerId: "static", model: "next", reasoningLevel: "max" });
  await host.reload();
  assert.deepEqual(JSON.parse(await host.cli("config")).priorityChain, chain);
  await host.cli("config", "--model", "newer");
  await host.cli("sync-now");
  assert.equal(JSON.parse(await host.cli("config")).model, "newer");
  assert.equal(observed.reports.length, 1);
});

test("Wave 2 controls guard archive, preserve command identity and apply all lifecycle and queue actions", async t => {
  const { harness, observed, threads, cli, acceptTurn } = await waveHost(t);
  const { sdk, inspection } = harness;
  const threadId = "thr_existing";
  const thread = { ...threads.get(threadId)!, status: "idle" as const };
  threads.set(threadId, thread);
  const run = async (action: string, controlParams?: object, key = action) => {
    observed.commands = [operation("control", key, { externalThreadId: threadId, action, controlParams })];
    await cli("sync-now");
    const report = observed.reports.find(r => r.outboxId === key)!;
    assert.ok(report, key);
    return report;
  };
  let count = 2;
  sdk.stub("threads.childSummary", () => ({ nonDeletedChildCount: count, unarchivedDescendantCount: count }));
  sdk.stub("threads.archive", () => { threads.set(threadId, { ...thread, archivedAt: 1 }); return { ok: true }; });
  sdk.stub("threads.unarchive", () => { threads.set(threadId, thread); return { ok: true }; });
  const refused = await run("archive", {}, "guard");
  assert.equal(refused.status, "failed");
  assert.equal("archived" in refused, false);
  assert.match(String(refused.summary), /2 active child threads. Confirm archiving children or stop them first/);
  assert.equal(inspection.sdk.callsTo("threads.archive").length, 0);
  const archived = await run("archive", { cascadeChildren: true });
  assert.equal(archived.status, "idle");
  assert.equal(archived.archived, true);
  assert.equal((await run("unarchive")).archived, false);
  count = 0;
  assert.equal((await run("archive", {}, "clean")).archived, true);
  await run("unarchive", {}, "again");
  assert.ok(!observed.reports.some(r => r.status === "done"));
  for (const [action, method] of [["compact", "compact"], ["clear_context", "clearContext"],
    ["cancel_plan", "cancelPlan"], ["restore_environment", "restoreEnvironment"]] as const) {
    sdk.stub(`threads.${method}`, () => ({ ok: true }));
    assert.equal((await run(action)).status, "idle");
    await run(action);
    assert.equal(inspection.sdk.callsTo(`threads.${method}`).length, 1);
  }
  for (const method of ["update", "pin", "unpin"] as const) sdk.stub(`threads.${method}`, () => ({ ok: true }));
  const update = { title: "New name", model: "new", reasoningLevel: "max", serviceTier: "fast" };
  await run("update", { ...update, pinned: true });
  await run("update", { pinned: false }, "unpin");
  assert.deepEqual(JSON.parse(JSON.stringify(inspection.sdk.callsTo("threads.update")[0][0])), { threadId, ...update });
  assert.equal(inspection.sdk.callsTo("threads.pin").length, 1);
  assert.equal(inspection.sdk.callsTo("threads.unpin").length, 1);
  const queuedMessageId = "queued";
  const queued = makeQueueEntry({ id: queuedMessageId, threadId, editable: true, updatedAt: 123 });
  sdk.stub("threads.queuedMessages.list", () => [queued]);
  sdk.stub("threads.queuedMessages.update", () => ({ ...queued, sendAt: null }));
  sdk.stub("threads.queuedMessages.delete", () => ({ ok: true }));
  sdk.stub("threads.queuedMessages.send", () => ({ ok: true }));
  await run("queue_edit", { queuedMessageId, newText: "Changed", sendAt: null });
  assert.deepEqual(inspection.sdk.callsTo("threads.queuedMessages.update")[0][0], {
    threadId, queuedMessageId, input: [{ type: "text", text: "Changed", mentions: [] }], expectedUpdatedAt: 123, sendAt: null,
  });
  await run("queue_delete", { queuedMessageId });
  await run("queue_send_now", { queuedMessageId });
  assert.deepEqual(inspection.sdk.callsTo("threads.queuedMessages.delete")[0][0], { threadId, queuedMessageId });
  assert.deepEqual(inspection.sdk.callsTo("threads.queuedMessages.send")[0][0], { threadId, queuedMessageId, mode: "auto" });
  sdk.stub("threads.retry", () => { acceptTurn(threadId, "req", "retry-turn"); return { delivery: "sent", turnRequestId: "req" }; });
  const retry = await run("retry");
  assert.equal(retry.status, "running");
  assert.equal(retry.turnId, "retry-turn");
  assert.ok(Number.isSafeInteger(retry.turnStartedAt));
  sdk.stub("threads.retry", () => ({ delivery: "queued", turnRequestId: "next" }));
  assert.equal((await run("retry", { sendAt: Date.now() + 60_000 }, "later")).status, "queued");
});

test("Wave 2 start selects an exact host, checkout, plan command, session options and execution tuple", async t => {
  const { observed, harness, cli, threads } = await waveHost(t);
  const { sdk, inspection } = harness;
  const execution = { providerId: "codex", model: "astra", reasoningLevel: "max", serviceTier: "fast" };
  const sessionOptions = { style: "short", thinking: true };
  sdk.stub("hosts.list", () => [hostTest]);
  const options = { ...execution, plan: true, sessionOptions, hostId: "host_test", workspaceMode: "checkout" };
  observed.commands = [{ ...waveStart, options }];
  await cli("sync-now");
  const spawn = inspection.sdk.callsTo("threads.spawn")[0][0] as Parameters<Sdk["threads"]["spawn"]>[0];
  assert.deepEqual(spawn.environment, { type: "host", hostId: "host_test", workspace: { type: "unmanaged", path: "/code/repo" } });
  assert.deepEqual(spawn.sessionOptions, sessionOptions);
  for (const [key, value] of Object.entries(execution)) assert.equal(spawn[key as keyof typeof execution], value);
  const first = spawn.input?.[0];
  assert.ok(first?.type === "text" && first.text.startsWith("/plan "));
  assert.equal(first.mentions[0].resource.kind, "command");
  sdk.stub("threads.update", () => ({ ok: true }));
  const thread = { ...threads.get("thr_new")!, status: "idle" as const, providerId: "codex" };
  threads.set(thread.id, thread);
  for (const params of [{ compactFirst: true }, { sendAt: Date.now() + 60_000 }]) {
    observed.commands = [operation("message", Object.keys(params)[0], { externalThreadId: thread.id, options: execution, ...params })];
    await cli("sync-now");
    assert.deepEqual(inspection.sdk.callsTo("threads.update").at(-1)?.[0], { threadId: thread.id, ...execution });
    const sent = inspection.sdk.callsTo("threads.send").at(-1)?.[0] as Record<string, unknown>;
    for (const [key, value] of Object.entries({ ...params, model: "astra", reasoningLevel: "max", serviceTier: "fast" })) {
      assert.equal(sent[key], value);
    }
  }
  observed.commands = [operation("start", "wrong-host", { options: { hostId: "missing" } })];
  await cli("sync-now");
  assert.equal(observed.reports.find(r => r.outboxId === "wrong-host")?.status, "failed");
  assert.equal(inspection.sdk.callsTo("threads.spawn").length, 1);
});

test("Wave 2 personal workspace requires its own enabled target and never borrows a repository grant", async t => {
  const { observed, harness, cli } = await waveHost(t);
  const personal = { ...project, id: "personal", kind: "personal", sources: [] };
  harness.sdk.stub("projects.list", ({ includePersonal }: { includePersonal?: boolean }) => includePersonal ? [project, personal] : [project]);
  observed.commands = [operation("start", "wrong-project", { options: { workspaceMode: "personal" } }),
    operation("start", "personal", { targetId: personal.id, options: { workspaceMode: "personal" } })];
  await cli("sync-now");
  assert.equal(observed.reports.find(r => r.outboxId === "wrong-project")?.status, "failed");
  const calls = harness.inspection.sdk.callsTo("threads.spawn");
  assert.equal(calls.length, 1);
  const spawn = calls[0][0] as Parameters<Sdk["threads"]["spawn"]>[0];
  assert.equal(spawn.projectId, personal.id);
  assert.deepEqual(spawn.environment, { type: "host", workspace: { type: "personal" }, hostId: undefined });
});

test("Wave 2 fork checks source visibility and project, sends once and tracks the new thread", async t => {
  const { observed, threads, harness, cli } = await waveHost(t);
  const source = threads.get("thr_existing")!;
  const forkFrom = { externalThreadId: source.id, upToSeq: 23 };
  harness.sdk.stub("threads.fork", () => {
    const fork = { ...source, id: "thr_fork", originPluginId: "bb-plugin-context-runner" };
    threads.set(fork.id, fork);
    return fork;
  });
  for (const [key, patch] of [["hidden", { visibility: "hidden" }], ["other", { projectId: "other" }]] as const) {
    threads.set(source.id, { ...source, ...patch });
    observed.commands = [operation("start", key, { options: { forkFrom } })];
    await cli("sync-now");
    assert.equal(observed.reports.find(r => r.outboxId === key)?.status, "failed");
  }
  threads.set(source.id, source);
  observed.commands = [operation("start", "fork", { options: { forkFrom },
    softwareGrantUserId: "user-7", softwareGrantRevision: 4, softwareTargetId: "target-5" })];
  await cli("sync-now");
  await cli("sync-now");
  const calls = harness.inspection.sdk.callsTo("threads.fork");
  assert.equal(calls.length, 1);
  const fork = calls[0][0] as Parameters<Sdk["threads"]["fork"]>[0];
  assert.equal(fork.sourceSeqEnd, 23);
  assert.equal(fork.pluginMetadata?.authority, "runner");
  assert.equal(fork.pluginMetadata?.initiatorUserId, "user-7");
  assert.equal(fork.pluginMetadata?.grantRevision, 4);
  assert.equal(fork.pluginMetadata?.softwareTargetId, "target-5");
  assert.equal(fork.sourceThreadId, source.id);
  const sends = harness.inspection.sdk.callsTo("threads.send");
  assert.equal(sends.length, 1);
  assert.equal((sends[0][0] as { threadId: string }).threadId, "thr_fork");
  assert.equal(observed.reports.find(r => r.outboxId === "fork")?.externalThreadId, "thr_fork");
  assert.equal((await harness.behavior.callRpc("status", {}) as RunnerStatus).trackedThreads[0].externalThreadId, "thr_fork");
});

test("Wave 2 sync-now queues behind a committed long-poll claim and dispatches it once", { timeout: 4500 }, async t => {
  const { observed, fetcher } = await contextMock(t);
  const held = Promise.withResolvers<AbortSignal>();
  const release = Promise.withResolvers<void>();
  const host = fake(t, async (url, init) => {
    const rpc = String(url) === runnerUrl ? JSON.parse(String(init?.body ?? "{}")) : {};
    const response = await fetcher(url, init);
    if (rpc.params?.arguments?.waitMs && observed.commands.length) {
      observed.commands = [];
      held.resolve(init!.signal!);
      await release.promise;
      init!.signal!.throwIfAborted();
    }
    return response;
  });
  await connect(host);
  observed.commands = [waveStart];
  const service = host.harness.behavior.runService("sync");
  try {
    const claim = await held.promise;
    const manual = host.cli("sync-now");
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(claim.aborted, false);
    assert.equal(observed.syncs.length, 1);
    release.resolve();
    await manual;
    assert.equal(observed.syncs[1].waitMs, undefined);
    assert.equal(host.fixtureState.spawnCount, 1);
    assert.equal(observed.reports[0].outboxId, waveStart.outboxId);
  } finally {
    release.resolve();
    service.controller.abort();
    await service.done;
  }
});

test("Wave 2 watch drains work immediately and backs off when a legacy server ignores waitMs", { timeout: 4500 }, async t => {
  const { observed, fetcher } = await contextMock(t);
  const second = Promise.withResolvers<void>();
  let calls = 0;
  const host = fake(t, async (url, init) => {
    const rpc = String(url) === runnerUrl ? JSON.parse(String(init?.body ?? "{}")) : {};
    if (rpc.params?.name === "coding_runner_sync") {
      calls++;
      if (calls === 2) { observed.commands = []; second.resolve(); }
    }
    return fetcher(url, init);
  });
  await connect(host);
  observed.commands = [waveStart];
  const service = host.harness.behavior.runService("sync");
  try {
    await observed.reported.promise;
    const start = Date.now();
    await second.promise;
    assert.ok(Date.now() - start < 1000);
    await new Promise(resolve => setTimeout(resolve, 250));
    assert.equal(calls, 2);
    assert.deepEqual(observed.syncs.map(s => s.waitMs), [15_000, 15_000]);
  } finally {
    service.controller.abort();
    await service.done;
  }
});

test("Wave 2 strict Wave 1 fallback keeps steering, inventory and existing turn IDs", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.wave1 = observed.supportsRunOptions = true;
  observed.disabledTargetIds = [];
  const host = fake(t, async (url, init) => {
    const rpc = String(url) === runnerUrl ? JSON.parse(String(init?.body ?? "{}")) : {};
    const args = rpc.params?.arguments;
    if (args?.abilities?.includes("lifecycle") || args?.runOptions?.hosts || args?.waitMs || args?.turnStartedAt || args?.openThreads?.some((row: object) => "archived" in row)) {
      return Response.json({ jsonrpc: "2.0", id: rpc.id, result: fixture.refusals.invalid });
    }
    return fetcher(url, init);
  });
  await connect(host);
  host.acceptTurn("thr_existing", "prior", "turn");
  observed.commands = [operation("message", "steer", { delivery: "steer", externalThreadId: "thr_existing" })];
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.abilities, ["live_read", "steer", "interactions"]);
  assert.ok(observed.syncs.at(-1)?.openThreads);
  assert.ok((observed.syncs.at(-1)?.openThreads as object[]).every(row => !("archived" in row)));
  assert.equal(observed.reports[0].turnStartedAt, undefined);
  assert.ok(observed.reports[0].turnId);
});

test("Wave 2 a tracked archive stays idle across BB events, lost acknowledgement and reload", async t => {
  const { observed, harness, cli, threads, reload, run } = await waveHost(t);
  observed.commands = [waveStart];
  await cli("sync-now");
  const thread = { ...threads.get("thr_new")!, status: "idle" as const, archivedAt: 456 };
  harness.sdk.stub("threads.childSummary", () => ({ unarchivedDescendantCount: 0 }));
  harness.sdk.stub("threads.archive", () => { threads.set(thread.id, thread); return { ok: true }; });
  observed.commands = [operation("control", "archive", { action: "archive", externalThreadId: thread.id })];
  observed.loseReply = true;
  await run("sync-now");
  await harness.behavior.emitThreadEvent("thread.archived", { thread });
  await reload();
  await cli("sync-now");
  assert.equal(observed.reports.find(r => r.outboxId === "archive")?.archived, true);
  assert.ok(!observed.reports.some(r => r.status === "done"));
  assert.equal(harness.inspection.sdk.callsTo("threads.archive").length, 1);
});

test("Wave 2 refuses stale lifecycle controls and does not claim unsupported host changes", async t => {
  const { observed, threads, harness, cli, acceptTurn } = await waveHost(t);
  const externalThreadId = "thr_existing";
  threads.set(externalThreadId, { ...threads.get(externalThreadId)!, providerId: "codex" });
  acceptTurn(externalThreadId, "live", "new-turn");
  const queued = makeQueueEntry({ threadId: externalThreadId, id: "q", editable: true, sendAt: 42 });
  harness.sdk.stub("threads.queuedMessages.list", () => [queued]);
  harness.sdk.stub("threads.queuedMessages.update", () => queued);
  observed.commands = [
    operation("control", "stale", { externalThreadId, action: "clear_context", expectedTurnId: "older-turn" }),
    operation("control", "provider", { externalThreadId, action: "update", controlParams: { providerId: "different" } }),
    operation("control", "schedule", { externalThreadId, action: "queue_edit", controlParams: { queuedMessageId: "q", sendAt: null } }),
  ];
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.clearContext").length, 0);
  assert.equal(harness.inspection.sdk.callsTo("threads.update").length, 0);
  assert.match(String(observed.reports[0].summary), /turn changed/);
  assert.equal(observed.reports[0].status, "failed");
  assert.equal("archived" in observed.reports[0], false);
  assert.deepEqual(observed.reports.slice(1).map(r => r.status), ["failed", "failed"]);
});

test("Wave 2 held empty poll reopens within 100ms and local events report without aborting the next claim", { timeout: 6000 }, async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.wave1 = true;
  observed.disabledTargetIds = [];
  const held = Promise.withResolvers<AbortSignal>();
  const release = Promise.withResolvers<void>();
  const answered = Promise.withResolvers<void>();
  let ended = 0;
  let elapsed = 0;
  const host = fake(t, async (url, init) => {
    const rpc = String(url) === runnerUrl ? JSON.parse(String(init?.body ?? "{}")) : {};
    init?.signal?.throwIfAborted();
    if (rpc.params?.arguments?.waitMs) {
      if (!ended) {
        await new Promise(resolve => setTimeout(resolve, 1050));
        ended = Date.now();
      } else if (!observed.reads.length) {
        elapsed = Date.now() - ended;
        observed.readRequests = [{ kind: "inspect", requestId: "leased", externalThreadId: "thr_new", sections: ["summary"] }];
        const response = await fetcher(url, init);
        observed.readRequests = [];
        held.resolve(init!.signal!);
        await release.promise;
        init!.signal!.throwIfAborted();
        return response;
      }
    }
    const response = await fetcher(url, init);
    if (rpc.params?.name === "coding_runner_read_result") answered.resolve();
    return response;
  });
  await connect(host);
  observed.commands = [waveStart];
  await host.cli("sync-now");
  observed.commands = [];
  const service = host.harness.behavior.runService("sync");
  try {
    const claim = await held.promise;
    assert.ok(elapsed < 100, String(elapsed));
    await host.harness.behavior.emitThreadEvent("interaction.pending", { thread: host.threads.get("thr_new")!, interaction: question() });
    assert.equal(observed.reports.at(-1)?.status, "waiting_for_input");
    assert.ok(observed.policyChecks.every(call => !call.waitMs));
    assert.equal(claim.aborted, false);
    release.resolve();
    await answered.promise;
    assert.deepEqual(observed.reads.map(r => [r.requestId, r.ok]), [["leased", true]]);
  } finally {
    release.resolve();
    service.controller.abort();
    await service.done;
  }
});

test("v1.5.1 settled controls need no turn ID and stale updates fail without changing BB", async t => {
  const { observed, harness, threads, cli } = await waveHost(t);
  const externalThreadId = "thr_existing";
  threads.set(externalThreadId, { ...threads.get(externalThreadId)!, status: "idle" });
  harness.sdk.stub("threads.update", () => ({ ok: true }));
  const rename = { externalThreadId, action: "update", controlParams: { title: "New name" } };
  observed.commands = [operation("control", "stale-name", { ...rename, expectedTurnId: "finished" }),
    operation("control", "rename", rename)];
  await cli("sync-now");
  const [stale, applied] = observed.reports;
  assert.equal(stale.status, "failed");
  assert.equal(stale.summary, "Skipped the command because the BB turn changed.");
  assert.equal("archived" in stale, false);
  assert.equal(applied.status, "idle");
  assert.equal(harness.inspection.sdk.callsTo("threads.update").length, 1);
  assert.equal(harness.inspection.sdk.callsTo("threads.timeline").length, 1);
});

test("v1.5.1 lifecycle, metadata and queue controls preserve a running execution through reload and completion", async t => {
  const { observed, harness, threads, cli, storage, finishTurn, reload } = await waveHost(t);
  observed.commands = [waveStart];
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  const { sdk } = harness;
  sdk.stub("threads.childSummary", () => ({ unarchivedDescendantCount: 0 }));
  sdk.stub("threads.archive", () => { threads.set(thread.id, { ...thread, archivedAt: 10 }); return { ok: true }; });
  sdk.stub("threads.unarchive", () => { threads.set(thread.id, thread); return { ok: true }; });
  for (const name of ["update", "restoreEnvironment", "compact", "clearContext", "cancelPlan"] as const) {
    sdk.stub(`threads.${name}`, () => ({ ok: true }));
  }
  const row = makeQueueEntry({ id: "q", threadId: thread.id, editable: true });
  sdk.stub("threads.queuedMessages.list", () => [row]);
  sdk.stub("threads.queuedMessages.update", () => row);
  sdk.stub("threads.queuedMessages.send", () => ({ delivery: "sent", ok: true }));
  sdk.stub("threads.queuedMessages.delete", () => ({ ok: true }));
  for (const action of ["archive", "unarchive", "update", "restore_environment", "compact", "cancel_plan",
    "clear_context", "queue_edit", "queue_send_now", "queue_delete"]) {
    const controlParams = action === "update" ? { title: "Renamed" } : action.startsWith("queue_")
      ? { queuedMessageId: "q", newText: "Edited" } : undefined;
    observed.commands = [operation("control", action, { action, externalThreadId: thread.id, controlParams })];
    await cli("sync-now");
    const receipt = observed.reports.find(r => r.outboxId === action);
    assert.ok(receipt && receipt.status !== "failed", action);
    assert.deepEqual(storage.database().prepare("SELECT commandId, status FROM tracking WHERE threadId = ?").get(thread.id),
      { commandId: waveStart.outboxId, status: "running" }, action);
  }
  observed.commands = [];
  const next = await reload();
  finishTurn(thread.id, "start", "Original work finished.");
  threads.set(thread.id, { ...thread, status: "idle" });
  await next.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: null });
  const completion = observed.reports.at(-1)!;
  assert.equal(completion.outboxId, waveStart.outboxId);
  assert.equal(completion.summary, "Original work finished.");
  assert.equal(completion.status, "idle");
  assert.ok(completion.reportId);
});

test("v1.5.1 native BB archive reports idle and unarchive explicitly clears the flag in inventory", async t => {
  const { observed, harness, threads, cli, finishTurn, reload } = await waveHost(t);
  observed.commands = [waveStart];
  await cli("sync-now");
  observed.commands = [];
  const thread = { ...threads.get("thr_new")!, status: "idle" as const };
  finishTurn(thread.id, "start", "Ready.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Ready." });
  const archived = { ...thread, archivedAt: 123 };
  threads.set(thread.id, archived);
  await harness.behavior.emitThreadEvent("thread.archived", { thread: archived });
  assertArchived(observed.reports.at(-1));
  assert.ok(!observed.reports.some(r => r.status === "done"));
  threads.set(thread.id, thread);
  await reload();
  await cli("sync-now");
  const rows = observed.syncs.at(-1)!.openThreads as Array<{ externalThreadId: string; archived?: boolean }>;
  assert.ok(rows.some(row => row.externalThreadId === thread.id));
  assert.ok(rows.every(row => row.archived === false));
});

for (const running of [false, true]) {
  test(`after reload, deleting another entry keeps the follow-up queued, then deleting it ${running ? "restores the preceding turn" : "settles idle"}`, async t => {
    const host = await waveHost(t);
    const { observed, harness, threads, cli, finishTurn, acceptTurn, reload } = host;
    observed.commands = [waveStart];
    await cli("sync-now");
    const thread = threads.get("thr_new")!;
    if (running) {
      acceptTurn(thread.id, "start", "A");
      await harness.behavior.emitThreadEvent("thread.active", { thread });
    } else {
      finishTurn(thread.id, "start", "Already finished.");
      threads.set(thread.id, { ...thread, status: "idle" });
      await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: null });
    }
    const sendAt = Date.now() + 60_000;
    harness.sdk.stub("threads.send", ({ input }: Parameters<Sdk["threads"]["send"]>[0]) => ({
      ok: true, delivery: "queued", queuedMessage: makeQueueEntry({ id: "scheduled", threadId: thread.id, content: input, sendAt }),
    }));
    observed.commands = [operation("message", "scheduled-follow", { externalThreadId: thread.id, sendAt })];
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, running ? "running" : "queued");
    assert.equal(observed.reports.at(-1)?.turnId, undefined);
    const tracking = () => host.storage.database().prepare(
      "SELECT commandId, status, followUpClaimId, awaitingTurnStart, turnId FROM tracking WHERE threadId = ?"
    ).get(thread.id) as { commandId: string; status: string; awaitingTurnStart: number; followUpClaimId: number | null; turnId: string | null };
    const before = tracking();
    assert.equal(before.awaitingTurnStart, 1);
    assert.ok(before.followUpClaimId);
    assert.equal(before.status, running ? "running" : "queued");
    const next = await reload();
    next.sdk.stub("threads.queuedMessages.delete", () => ({ ok: true }));
    const remove = (queuedMessageId: string) => operation("control", "delete-" + queuedMessageId, {
      externalThreadId: thread.id, action: "queue_delete", controlParams: { queuedMessageId },
    });
    observed.commands = [remove("unrelated")];
    await cli("sync-now");
    const unrelated = observed.reports.at(-1)!;
    assert.equal(unrelated.outboxId, "delete-unrelated");
    assert.equal(unrelated.status, "queued");
    assert.equal(unrelated.turnId, undefined);
    assert.deepEqual(tracking(), before);
    observed.commands = [remove("scheduled")];
    await cli("sync-now");
    const receipt = observed.reports.find(r => r.outboxId === "delete-scheduled")!;
    assert.equal(receipt.summary, "Deleted the queued message.");
    assert.equal(receipt.status, running ? "running" : "idle");
    assert.equal(receipt.turnId, running ? "A" : undefined);
    assert.deepEqual(tracking(), { status: receipt.status, followUpClaimId: null, awaitingTurnStart: 0,
      commandId: running ? waveStart.outboxId : "scheduled-follow", turnId: running ? "A" : null });
    observed.commands = [];
    if (running) {
      finishTurn(thread.id, "A", "Preceding work finished.");
      threads.set(thread.id, { ...thread, status: "idle" });
      await next.behavior.emitThreadEvent("thread.idle", { thread: threads.get(thread.id)!, lastAssistantText: null });
      assert.equal(observed.reports.at(-1)?.outboxId, waveStart.outboxId);
      assert.equal(observed.reports.at(-1)?.status, "idle");
    }
    const count = observed.reports.length;
    await reload();
    await cli("sync-now");
    assert.equal(observed.reports.length, count);
    assert.equal(tracking().status, "idle");
  });
}

test("v1.5.1 catalog omits empty and fully filtered selects and the wire rejects empty values", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.supportsRunOptions = true;
  observed.disabledTargetIds = [];
  const host = fake(t, fetcher);
  host.harness.sdk.stub("providers.list", () => [{ id: "provider", available: true }]);
  host.harness.sdk.stub("providers.models", () => ({ models: [{ model: "test", displayName: "Test", sessionOptions: [
    { id: "empty", type: "select", label: "Empty", values: [] }, { id: "filtered", type: "select", label: "Filtered", values: [{ id: "bad id" }] },
    { id: "valid", type: "select", label: "Valid", values: [{ id: "ok" }, { id: "" }] },
  ] }] }));
  await connect(host);
  await host.cli("sync-now");
  const sync = syncInput.parse(observed.syncs.at(-1));
  assert.deepEqual(sync.runOptions?.models?.[0].sessionOptions, [{ id: "valid", kind: "select", label: "Valid", values: ["ok"] }]);
  assert.equal(syncInput.safeParse({ ...sync, runOptions: { models: [{ id: "test",
    sessionOptions: [{ id: "empty", kind: "select", values: [] }] }] } }).success, false);
});

test("v1.5.2 deleting a scheduled retry after reload settles the failed thread idle", async t => {
  const host = await waveHost(t);
  const { observed, harness, threads, cli, failTurn, reload } = host;
  observed.commands = [waveStart];
  await cli("sync-now");
  const thread = { ...threads.get("thr_new")!, status: "error" as const, latestAttentionAt: 42 };
  threads.set(thread.id, thread);
  failTurn(thread.id, "failed-turn");
  await harness.behavior.emitThreadEvent("thread.failed", { thread, error: "Provider failed." });
  assert.equal(observed.reports.at(-1)?.status, "failed");

  const sendAt = Date.now() + 60_000;
  const queuedMessageId = "scheduled-retry";
  harness.sdk.stub("threads.retry", () => ({
    ok: true, delivery: "queued", turnRequestId: "request", attempt: 2, queuedMessageId, sendAt, waitingOn: { kind: "time" },
  }));
  observed.commands = [operation("control", "retry", { externalThreadId: thread.id, action: "retry", controlParams: { sendAt } })];
  await cli("sync-now");
  assert.deepEqual(harness.inspection.sdk.callsTo("threads.retry")[0][0], { threadId: thread.id, sendAt });
  assert.equal(observed.reports.at(-1)?.status, "queued");
  const next = await reload();
  const tracking = () => host.storage.database().prepare(
    "SELECT status, awaitingTurnStart, turnId, followUpClaimId FROM tracking WHERE threadId = ?"
  ).get(thread.id);
  assert.equal(host.storage.database().prepare("SELECT queuedMessageId FROM runner_queued_followups").pluck().get(), queuedMessageId);
  next.sdk.stub("threads.queuedMessages.delete", () => ({ ok: true }));
  for (const id of ["unrelated", queuedMessageId]) {
    observed.commands = [operation("control", "delete-" + id, {
      externalThreadId: thread.id, action: "queue_delete", controlParams: { queuedMessageId: id },
    })];
    await cli("sync-now");
    assert.deepEqual(next.inspection.sdk.callsTo("threads.queuedMessages.delete").at(-1)?.[0], { threadId: thread.id, queuedMessageId: id });
    assert.equal(observed.reports.at(-1)?.status, id === queuedMessageId ? "idle" : "queued");
  }
  const settled = { status: "idle", awaitingTurnStart: 0, turnId: null, followUpClaimId: null };
  assert.deepEqual(tracking(), settled);
  assert.equal(host.storage.database().prepare("SELECT count(*) FROM runner_queued_followups").pluck().get(), 0);
  const count = observed.reports.length;
  observed.commands = [];
  await reload();
  await cli("sync-now");
  assert.deepEqual(tracking(), settled);
  assert.equal(observed.reports.length, count);
});

for (const scenario of ["matching", "ID only", "timestamp only", "wrong ID", "newer", "unknown start", "unbound", "idle", "disabled"] as const) {
  test(`v1.5.2 Stop on a watched native thread: ${scenario}`, async t => {
    const { harness, observed, threads, records, cli, run, storage, acceptTurn } = await waveHost(t);
    const externalThreadId = "thr_existing";
    const thread = threads.get(externalThreadId)!;
    if (scenario === "idle") threads.set(thread.id, { ...thread, status: "idle" });
    if (scenario === "disabled") observed.disabledTargetIds = [thread.projectId];
    if (scenario === "unknown start") acceptTurn(thread.id, "steer", "current");
    else records.push({ id: "start", seq: 1, threadId: thread.id, createdAt: 20, type: "turn/started",
      scope: { kind: "turn", turnId: "current" }, data: { providerThreadId: "provider" } });
    const shouldStop = scenario === "matching" || scenario === "timestamp only" || scenario === "ID only";
    observed.commands = [operation("cancel", "stop-native", {
      externalThreadId, expectedTurnId: scenario === "timestamp only" || scenario === "unbound" ? undefined
        : scenario === "wrong ID" ? "previous" : "current",
      createdAt: scenario === "ID only" || scenario === "unbound" ? undefined : scenario === "newer" ? 19 : 21,
    })];
    if (scenario === "disabled") {
      assert.match((await run("sync-now")).stderr!, /outside the runner's current targets/);
    } else {
      await cli("sync-now");
      const receipt = observed.reports.at(-1)!;
      assert.equal(receipt.outboxId, "stop-native");
      assert.equal(receipt.status, shouldStop ? "cancelled"
        : scenario === "idle" ? "idle" : "running");
      if (receipt.status === "running") assert.equal(receipt.turnId, "current");
    }
    const stops = harness.inspection.sdk.callsTo("threads.stop");
    assert.deepEqual(stops.map(([args]) => (args as { threadId: string }).threadId),
      shouldStop ? [thread.id] : []);
    assert.equal(storage.database().prepare("SELECT count(*) FROM tracking").pluck().get(), 0);
  });
}

test("v1.5.2 deleting a scheduled retry stays idle when the failed thread has no event history", async t => {
  const { observed, harness, threads, cli, reload } = await waveHost(t);
  const externalThreadId = "thr_existing";
  threads.set(externalThreadId, { ...threads.get(externalThreadId)!, status: "error" });
  const sendAt = Date.now() + 60_000;
  const queuedMessageId = "retry-no-events";
  harness.sdk.stub("threads.retry", () => ({ delivery: "queued", queuedMessageId, sendAt, turnRequestId: "next" }));
  harness.sdk.stub("threads.queuedMessages.delete", () => ({ ok: true }));
  observed.commands = [
    operation("control", "retry", { externalThreadId, action: "retry", controlParams: { sendAt } }),
    operation("control", "delete", { externalThreadId, action: "queue_delete", controlParams: { queuedMessageId } }),
  ];
  await cli("sync-now");
  observed.commands = [];
  await reload();
  await cli("sync-now");
  assert.deepEqual(observed.reports.map(r => r.status), ["queued", "idle"]);
});

test("v1.5.2 a scheduled follow-up only starts when BB accepts that message", async t => {
  const { observed, harness, threads, cli, requestTurn, acceptTurn, finishTurn, reload } = await waveHost(t);
  const externalThreadId = "thr_existing";
  const thread = threads.get(externalThreadId)!;
  threads.set(thread.id, { ...thread, status: "idle" });
  let scheduled: SendInput = [];
  const sendAt = Date.now() + 60_000;
  harness.sdk.stub("threads.send", ({ input }: Parameters<Sdk["threads"]["send"]>[0]) => {
    scheduled = input;
    return { ok: true, delivery: "queued", queuedMessage: makeQueueEntry({ threadId: thread.id, content: input, sendAt }) };
  });
  observed.commands = [operation("message", "scheduled", { externalThreadId, sendAt })];
  await cli("sync-now");
  observed.commands = [];
  threads.set(thread.id, thread);
  acceptTurn(thread.id, "other", "unrelated");
  await cli("sync-now");
  assert.deepEqual(observed.reports.map(r => r.status), ["queued"]);
  finishTurn(thread.id, "unrelated", "Other work.");
  acceptTurn(thread.id, requestTurn(thread.id, scheduled), "scheduled-turn");
  await reload();
  await cli("sync-now");
  assert.deepEqual(observed.reports.map(r => [r.status, r.turnId]), [["queued", undefined], ["running", "scheduled-turn"]]);
});

const plain = (text: string): SendInput => [{ type: "text", text, mentions: [] }];

/** A Context start whose first turn failed, recorded the way BB 0.47 records it. */
async function failedStart(t: TestContext) {
  const host = await waveHost(t);
  const { observed, threads, records, cli, harness, requestTurn, acceptTurn, finishTurn, failTurn } = host;
  observed.commands = [waveStart];
  await cli("sync-now");
  observed.commands = [];
  const id = "thr_new";
  const request = requestTurn(id, plain("Approved brief"));
  Object.assign(records.at(-1)!.data, { source: "spawn" });
  acceptTurn(id, request, "failed-turn");
  failTurn(id, "failed-turn");
  let updatedAt = 1796150000000;
  const setThread = (status: "active" | "idle" | "error", extra: object = {}) => {
    updatedAt += 1;
    const thread = { ...threads.get(id)!, status, updatedAt, latestAttentionAt: updatedAt, ...extra };
    threads.set(id, thread);
    return thread;
  };
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Provider failed." });
  assert.equal(observed.reports.at(-1)?.status, "failed");
  assert.equal(observed.reports.at(-1)?.recoveredFromFailed, undefined);
  const startTurn = (turnId: string, initiator: "system" | "agent" | "user", target?: RequestData["target"]) => {
    const requestId = requestTurn(id, plain(`${initiator} input`), { initiator, ...(target ? { target } : {}) });
    records.push({ id: `start-${turnId}`, seq: records.length + 1, threadId: id, createdAt: 50, type: "turn/started",
      scope: { kind: "turn", turnId }, data: { providerThreadId: "provider-thread" } });
    acceptTurn(id, requestId, turnId);
  };
  const emit = async (event: "thread.active" | "thread.idle", status: "active" | "idle", text: string | null = null) => {
    const thread = setThread(status);
    if (event === "thread.active") await harness.behavior.emitThreadEvent(event, { thread });
    else await harness.behavior.emitThreadEvent(event, { thread, lastAssistantText: text });
  };
  const tracking = () => host.storage.database().prepare(
    "SELECT status, recovering, turnId FROM tracking WHERE threadId = ?").get(id);
  return { ...host, id, setThread, startTurn, emit, tracking, before: observed.attempts.length, finishTurn };
}

for (const initiator of ["system", "agent"] as const) {
  for (const via of ["events", "sync"] as const) {
    test(`a failed task follows the ${initiator} continuation through ${via}`, async t => {
      const { observed, cli, startTurn, emit, tracking, finishTurn, setThread, before, id } = await failedStart(t);
      startTurn("recovery", initiator);
      if (via === "events") await emit("thread.active", "active");
      else { setThread("active"); await cli("sync-now"); }
      const running = observed.attempts.at(-1)!;
      assert.deepEqual([running.status, running.turnId, running.turnStartedAt, running.recoveredFromFailed, running.outboxId],
        ["running", "recovery", 50, true, waveStart.outboxId]);
      assert.deepEqual(tracking(), { status: "running", recovering: 0, turnId: "recovery" });

      finishTurn(id, "recovery", "Shipped the fix and checked staging.");
      if (via === "events") await emit("thread.idle", "idle", "Shipped the fix and checked staging.");
      else { setThread("idle"); await cli("sync-now"); }
      assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed],
        ["idle", "Shipped the fix and checked staging.", undefined]);
      assert.equal(observed.attempts.length, before + 2);

      // Normal tracking is back: a later automated turn reports and a private one stays in BB.
      startTurn("later", "system");
      finishTurn(id, "later", "Merged the follow-up.");
      await emit("thread.idle", "idle", "Merged the follow-up.");
      assert.equal(observed.reports.at(-1)?.summary, "Merged the follow-up.");
      const settled = observed.attempts.length;
      startTurn("private", "user");
      finishTurn(id, "private", "PRIVATE_REPLY");
      await emit("thread.idle", "idle", "PRIVATE_REPLY");
      await cli("sync-now");
      assert.equal(observed.attempts.length, settled);
    });
  }
}

test("offline recovery attaches only matching linked PRs and preserves the shared result", async t => {
  for (const [text, status] of [["The late result.", "idle"], ["I've opened https://github.com/example/test/pull/71", "pr_opened"],
    ["I've merged https://github.com/example/test/pull/71", "done"]] as const) {
    const { observed, threads, cli, startTurn, finishTurn, setThread, reload, id, tracking } = await failedStart(t);

    startTurn("recovery", "system");
    finishTurn(id, "recovery", text);
    // A private turn that ran afterwards must not hide the result or leak its own.
    startTurn("private", "user");
    finishTurn(id, "private", "PRIVATE_REPLY");
    setThread("idle", { environmentId: "env_linked" });
    const live = await reload();
    if (status !== "idle") linkPr(live, threads.get(id)!, "https://github.com/example/test/pull/71", status === "done" ? "merged" : "open");
    await cli("sync-now");
    const report = observed.reports.find(row => row.recoveredFromFailed);
    assert.deepEqual([report?.status, report?.turnId, report?.summary], [status, "recovery", text]);
    assert.equal((tracking() as { status: string }).status, status);
    assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE_REPLY/);
  }
});

test("a failed task ignores private BB turns and anything that follows them", async t => {
  const { observed, cli, startTurn, emit, finishTurn, setThread, before, id, tracking } = await failedStart(t);
  startTurn("private", "user");
  await emit("thread.active", "active");
  await cli("sync-now");
  finishTurn(id, "private", "PRIVATE_REPLY");
  await emit("thread.idle", "idle", "PRIVATE_REPLY");
  await cli("sync-now");
  // This automated turn continues the private conversation, not the Context task.
  startTurn("after-private", "system");
  await emit("thread.active", "active");
  finishTurn(id, "after-private", "PRIVATE_CONTINUATION");
  await emit("thread.idle", "idle", "PRIVATE_CONTINUATION");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
  assert.equal((tracking() as { status: string }).status, "failed");
});

test("a failed task reads nothing after a private turn when it catches up on all of it at once", async t => {
  const { observed, cli, startTurn, finishTurn, setThread, before, id } = await failedStart(t);
  startTurn("private", "user");
  finishTurn(id, "private", "PRIVATE_REPLY");
  startTurn("after-private", "system");
  finishTurn(id, "after-private", "PRIVATE_CONTINUATION");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a failed task ignores a private message sent before the failure and run after it", async t => {
  const { observed, cli, records, requestTurn, startTurn, acceptTurn, finishTurn, setThread, storage, before, id } = await failedStart(t);
  const queued = requestTurn(id, plain("PRIVATE_QUEUED"));
  storage.database().prepare("UPDATE tracking SET failedSeq = ? WHERE threadId = ?").run(records.length, id);
  acceptTurn(id, queued, "private");
  finishTurn(id, "private", "PRIVATE_REPLY");
  startTurn("after-private", "system");
  finishTurn(id, "after-private", "PRIVATE_CONTINUATION");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a failed Context follow-up that mixed in private input never recovers by itself", async t => {
  const { observed, cli, harness, lastRequest, requestTurn, acceptTurn, failTurn, finishTurn, startTurn, setThread, id } = await failedStart(t);
  observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
  await cli("sync-now");
  observed.commands = [];
  const turnId = lastRequest();
  acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER")), turnId);
  failTurn(id, turnId);
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  assert.equal(observed.reports.at(-1)?.status, "failed");
  const before = observed.attempts.length;
  startTurn("recovery", "system");
  finishTurn(id, "recovery", "PRIVATE_CONTINUATION");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a private steer into an unreported continuation keeps it out of Context", async t => {
  const { observed, cli, startTurn, finishTurn, setThread, requestTurn, acceptTurn, before, id } = await failedStart(t);
  startTurn("recovery", "system");
  acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER")), "recovery");
  setThread("active");
  await cli("sync-now");
  finishTurn(id, "recovery", "PRIVATE_REPLY");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a failed private turn never opens a recovery window", async t => {
  const host = await waveHost(t);
  const { observed, threads, cli, harness, requestTurn, acceptTurn, finishTurn, failTurn, records } = host;
  observed.commands = [waveStart];
  await cli("sync-now");
  observed.commands = [];
  const start = requestTurn("thr_new", plain("Approved brief"));
  Object.assign(records.at(-1)!.data, { source: "spawn" });
  acceptTurn("thr_new", start, "context-turn");
  finishTurn("thr_new", "context-turn");
  acceptTurn("thr_new", requestTurn("thr_new", plain("Private")), "private");
  failTurn("thr_new", "private");
  const failed = { ...threads.get("thr_new")!, status: "error" as const, updatedAt: 1796150000100 };
  threads.set(failed.id, failed);
  await harness.behavior.emitThreadEvent("thread.failed", { thread: failed, error: "Failed." });
  const before = observed.attempts.length;
  acceptTurn("thr_new", requestTurn("thr_new", plain("Go on"), { initiator: "system" }), "auto");
  finishTurn("thr_new", "auto", "PRIVATE_CONTINUATION");
  threads.set(failed.id, { ...failed, status: "idle", updatedAt: 1796150000200 });
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

for (const ending of ["cancelled", "archived", "archived offline", "project off", "expired"] as const) {
  test(`a failed task stays closed once it is ${ending}`, async t => {
    const { observed, cli, harness, threads, startTurn, emit, finishTurn, setThread, id, tracking } = await failedStart(t);
    const now = Date.now();
    if (ending === "cancelled") {
      observed.commands = [operation("cancel", "stop", { externalThreadId: id })];
      await cli("sync-now");
      assert.equal(observed.reports.at(-1)?.status, "cancelled");
      observed.commands = [];
    } else if (ending === "archived") {
      await harness.behavior.emitThreadEvent("thread.archived", { thread: setThread("error", { archivedAt: 9 }) });
      setThread("error", { archivedAt: null });
    } else if (ending === "archived offline") {
      setThread("error", { archivedAt: 9 });
      await cli("sync-now");
      setThread("error", { archivedAt: null });
    } else if (ending === "project off") {
      observed.disabledTargetIds = [threads.get(id)!.projectId];
      await cli("sync-now");
      observed.disabledTargetIds = [];
      await cli("sync-now");
    } else {
      t.mock.method(Date, "now", () => now + 24 * 60 * 60 * 1000 + 1_000);
      harness.sdk.stub("threads.get", () => assert.fail("An expired failure must not be read."));
    }
    const before = observed.attempts.length;
    startTurn("recovery", "system");
    await emit("thread.active", "active");
    await cli("sync-now");
    finishTurn(id, "recovery", "Too late.");
    await emit("thread.idle", "idle", "Too late.");
    await cli("sync-now");
    assert.equal(observed.attempts.length, before);
    assert.equal((tracking() as { status: string }).status, ending === "cancelled" ? "cancelled" : "failed");
  });
}

test("a Context retry restarts a failed task and says it recovered", async t => {
  const { observed, cli, harness, id, tracking } = await failedStart(t);
  harness.sdk.stub("threads.retry", () => ({ ok: true, delivery: "sent", turnRequestId: "retry", attempt: 2, turnId: "retried" }));
  observed.commands = [operation("control", "retry", { externalThreadId: id, action: "retry" })];
  await cli("sync-now");
  const ack = observed.reports.find(row => row.outboxId === "retry")!;
  assert.deepEqual([ack.status, ack.recoveredFromFailed], ["running", true]);
  assert.equal((tracking() as { status: string }).status, "running");
});

test("a failed Context follow-up recovers, and a second failure opens a new window", async t => {
  const { observed, cli, harness, lastRequest, failTurn, finishTurn, startTurn, emit, setThread, id } = await failedStart(t);
  observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
  await cli("sync-now");
  observed.commands = [];
  assert.equal(observed.reports.at(-1)?.recoveredFromFailed, true);
  failTurn(id, lastRequest());
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  assert.equal(observed.reports.at(-1)?.status, "failed");
  startTurn("second", "system");
  await emit("thread.active", "active");
  assert.deepEqual([observed.reports.at(-1)?.turnId, observed.reports.at(-1)?.recoveredFromFailed], ["second", true]);
  failTurn(id, "second");
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  assert.equal(observed.reports.at(-1)?.status, "failed");
  startTurn("third", "system");
  finishTurn(id, "third", "Third time worked.");
  await emit("thread.idle", "idle", "Third time worked.");
  assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed],
    ["idle", "Third time worked.", true]);
});

test("a question in the continuation recovers the task as waiting", async t => {
  const { observed, harness, startTurn, setThread, id } = await failedStart(t);
  startTurn("recovery", "system");
  const interaction = { ...question(id), turnId: "recovery" };
  harness.sdk.stub("threads.interactions.list", () => [interaction]);
  await harness.behavior.emitThreadEvent("interaction.pending", { thread: setThread("active"), interaction });
  const report = observed.reports.at(-1)!;
  assert.deepEqual([report.status, report.recoveredFromFailed], ["waiting_for_input", true]);
});

test("an older Context server keeps the failure without breaking sync, then accepts the result after its upgrade", async t => {
  const { observed, cli, startTurn, finishTurn, setThread, tracking, id, before } = await failedStart(t);
  observed.closedFailures = true;
  startTurn("recovery", "system");
  setThread("active");
  await cli("sync-now");
  await cli("sync-now");
  // One attempt with the field and one without it. The refusal is not repeated.
  assert.deepEqual(observed.attempts.slice(before).map(row => row.recoveredFromFailed), [true, undefined]);
  assert.equal((tracking() as { status: string }).status, "failed");
  observed.closedFailures = false;
  finishTurn(id, "recovery", "Finished after the upgrade.");
  setThread("idle");
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed], ["Finished after the upgrade.", true]);
  assert.equal((tracking() as { status: string }).status, "idle");
});

test("a recovery report lost in transit is sent again after a reload", async t => {
  const { observed, cli, run, startTurn, setThread, reload, tracking } = await failedStart(t);
  startTurn("recovery", "system");
  setThread("active");
  observed.reportHttpStatus = 503;
  await run("sync-now");
  assert.equal((tracking() as { recovering: number }).recovering, 1);
  await reload();
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.recoveredFromFailed], ["running", true]);
  assert.deepEqual(tracking(), { status: "running", recovering: 0, turnId: "recovery" });
});

test("a stop sent while the recovery report is undelivered survives a refusal of that report", async t => {
  const { observed, run, cli, harness, startTurn, finishTurn, setThread, tracking, id } = await failedStart(t);
  startTurn("recovery", "system");
  setThread("active");
  observed.reportHttpStatus = 503;
  await run("sync-now");
  observed.reportHttpStatus = 503;
  observed.commands = [operation("cancel", "stop", { externalThreadId: id })];
  harness.sdk.stub("threads.stop", () => {
    observed.closedFailures = true;
    return { ok: true };
  });
  await run("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.stop").length, 1);
  observed.commands = [];
  assert.equal((tracking() as { status: string }).status, "cancelled");
  observed.closedFailures = false;
  const before = observed.attempts.length;
  startTurn("later", "system");
  finishTurn(id, "later", "After the stop.");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a Context message inside the failed turn keeps its recovery, and a private one ends it", async t => {
  for (const steer of ["Context", "private"] as const) {
    const host = await waveHost(t);
    const { observed, threads, records, cli, harness, requestTurn, acceptTurn, failTurn, finishTurn } = host;
    const id = "thr_new";
    observed.commands = [waveStart];
    await cli("sync-now");
    observed.commands = [];
    const start = requestTurn(id, plain("Approved brief"));
    Object.assign(records.at(-1)!.data, { source: "spawn" });
    acceptTurn(id, start, "failed-turn");
    const target = { kind: "steer" as const, expectedTurnId: "failed-turn" };
    if (steer === "Context") {
      harness.sdk.stub("threads.send", ({ input }: Parameters<Sdk["threads"]["send"]>[0]) => {
        acceptTurn(id, requestTurn(id, input, { target }), "failed-turn");
        return { ok: true, delivery: "sent" };
      });
      observed.commands = [operation("message", "steer", { externalThreadId: id })];
      await cli("sync-now");
      observed.commands = [];
    } else acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER"), { target }), "failed-turn");
    failTurn(id, "failed-turn");
    const thread = { ...threads.get(id)!, status: "error" as const, updatedAt: 1796150000100, latestAttentionAt: 7 };
    threads.set(id, thread);
    await harness.behavior.emitThreadEvent("thread.failed", { thread, error: "Failed." });
    assert.equal(observed.reports.at(-1)?.status, "failed");
    const before = observed.attempts.length;
    acceptTurn(id, requestTurn(id, plain("A child failed."), { initiator: "system" }), "recovery");
    finishTurn(id, "recovery", "The recovered result.");
    threads.set(id, { ...thread, status: "idle", updatedAt: 1796150000200 });
    await cli("sync-now");
    assert.deepEqual(observed.attempts.slice(before).map(row => [row.status, row.summary, row.recoveredFromFailed]),
      steer === "Context" ? [["idle", "The recovered result.", true]] : []);
  }
});

test("a continuation reported after private work never picks up that work's pull request or replies", async t => {
  const { observed, cli, harness, startTurn, finishTurn, setThread, reload, id } = await failedStart(t);
  startTurn("recovery", "system");
  finishTurn(id, "recovery", "The recovered result.");
  startTurn("private", "user");
  finishTurn(id, "private", "PRIVATE_REPLY");
  startTurn("after-private", "system");
  finishTurn(id, "after-private", "PRIVATE_CONTINUATION");
  setThread("idle", { environmentId: "env_shared" });
  const linkPrivatePr = (host: typeof harness) => host.sdk.stub("plugins.callRpc", () => ({ env_shared: { outcome: "available",
    pullRequest: { url: "https://github.com/example/test/pull/99", state: "open" } } }));
  linkPrivatePr(harness);
  await cli("sync-now");
  const report = observed.reports.at(-1)!;
  assert.deepEqual([report.status, report.summary, report.recoveredFromFailed], ["idle", "The recovered result.", true]);
  const before = observed.attempts.length;
  linkPrivatePr(await reload());
  startTurn("still-private", "system");
  finishTurn(id, "still-private", "PRIVATE_LATER");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
  assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE|pull\/99/);
});

test("a continuation counts only if the last automated turn succeeded, and older results stay unreported", async t => {
  for (const last of ["failed", "completed"] as const) {
    const { observed, cli, reload, failTurn, startTurn, finishTurn, setThread, id, before, tracking } = await failedStart(t);
    startTurn("first", "system");
    finishTurn(id, "first", "First result.");
    startTurn("second", "system");
    if (last === "failed") failTurn(id, "second");
    else finishTurn(id, "second", "Second result.");
    setThread(last === "failed" ? "error" : "idle");
    await cli("sync-now");
    // A fresh runner rereads every thread instead of its cached inventory.
    setThread(last === "failed" ? "error" : "idle");
    await reload();
    await cli("sync-now");
    assert.deepEqual(observed.attempts.slice(before).map(row => row.summary), last === "failed" ? [] : ["Second result."]);
    assert.equal((tracking() as { status: string }).status, last === "failed" ? "failed" : "idle");
  }
});

test("a failed task still recovers after a stop that BB skipped because its turn had already ended", async t => {
  const { observed, cli, harness, startTurn, setThread, id } = await failedStart(t);
  startTurn("recovery", "system");
  setThread("active");
  observed.commands = [operation("cancel", "late-stop", { externalThreadId: id, expectedTurnId: "failed-turn" })];
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.stop").length, 0);
  assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.turnId, observed.reports.at(-1)?.recoveredFromFailed],
    ["running", "recovery", true]);
});

test("a recovery interrupted before its report was queued starts again", async t => {
  const { observed, cli, startTurn, setThread, storage, id, tracking } = await failedStart(t);
  startTurn("recovery", "system");
  setThread("active");
  storage.database().prepare("UPDATE tracking SET status = 'running', recovering = 1 WHERE threadId = ?").run(id);
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.turnId, observed.reports.at(-1)?.recoveredFromFailed], ["recovery", true]);
  assert.deepEqual(tracking(), { status: "running", recovering: 0, turnId: "recovery" });
});

/** BB's own retry of a failed turn, as BB 0.47 records it. */
function retryTurn({ requestTurn, acceptTurn }: Pick<ReturnType<typeof fake>, "requestTurn" | "acceptTurn">, retryOfRequestId: string, turnId: string) {
  acceptTurn("thr_new", requestTurn("thr_new", [{ type: "text", text: "Please continue.", mentions: [], visibility: "agent-only" }],
    { initiator: "system", retryOfRequestId }), turnId);
}

test("a failed task follows BB's automatic retries of Context's own request to the final reply", async t => {
  const host = await failedStart(t);
  const { observed, harness, records, failTurn, finishTurn, emit, setThread, before, id } = host;
  const original = records.find(row => row.type === "client/turn/requested")!.data.requestId;
  retryTurn(host, original, "retry-1");
  await emit("thread.active", "active");
  failTurn(id, "retry-1");
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  retryTurn(host, original, "retry-2");
  await emit("thread.active", "active");
  finishTurn(id, "retry-2", "The retry finished the work.");
  await emit("thread.idle", "idle", "The retry finished the work.");
  assert.deepEqual(observed.attempts.slice(before).map(row => [row.status, row.turnId, row.recoveredFromFailed]), [
    ["running", "retry-1", true], ["failed", undefined, undefined], ["running", "retry-2", true], ["idle", undefined, undefined]]);
  assert.equal(observed.reports.at(-1)?.summary, "The retry finished the work.");
});

test("a failed task ignores BB's retry of a private request", async t => {
  const host = await failedStart(t);
  const { observed, cli, requestTurn, rejectTurn, finishTurn, setThread, before, id } = host;
  const request = requestTurn(id, plain("PRIVATE"));
  rejectTurn(id, request, "rate_limited");
  retryTurn(host, request, "private-retry");
  finishTurn(id, "private-retry", "PRIVATE_REPLY");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a private message that BB rejected does not end a failed task's window", async t => {
  const { observed, cli, requestTurn, rejectTurn, startTurn, finishTurn, setThread, id } = await failedStart(t);
  rejectTurn(id, requestTurn(id, plain("PRIVATE")), "busy");
  startTurn("recovery", "system");
  finishTurn(id, "recovery", "The recovered result.");
  setThread("idle");
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed], ["The recovered result.", true]);
});

test("a rejected Context follow-up recovers only through a retry of that follow-up", async t => {
  for (const next of ["retry", "unrelated"] as const) {
    const host = await failedStart(t);
    const { observed, cli, harness, requestTurn, rejectTurn, acceptTurn, startTurn, finishTurn, setThread, id } = host;
    // A private turn holds the thread while BB rejects the follow-up.
    acceptTurn(id, requestTurn(id, plain("PRIVATE")), "private");
    let request = "";
    harness.sdk.stub("threads.send", ({ input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      request = requestTurn(id, input);
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
    await cli("sync-now");
    observed.commands = [];
    rejectTurn(id, request, "rate_limited");
    await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
    assert.equal(observed.reports.at(-1)?.status, "failed");
    const before = observed.attempts.length;
    finishTurn(id, "private", "PRIVATE_REPLY");
    if (next === "retry") retryTurn(host, request, "next");
    else startTurn("next", "system");
    finishTurn(id, "next", "The next result.");
    setThread("idle");
    await cli("sync-now");
    assert.deepEqual(observed.attempts.slice(before).map(row => [row.summary, row.recoveredFromFailed]),
      next === "retry" ? [["The next result.", true]] : []);
  }
});

test("a failure that names only the thread still checks every message in its turn", async t => {
  for (const mixed of [false, true]) {
    const { observed, threads, records, cli, harness, requestTurn, acceptTurn, finishTurn } = await waveHost(t);
    const id = "thr_new";
    observed.commands = [waveStart];
    await cli("sync-now");
    observed.commands = [];
    const start = requestTurn(id, plain("Approved brief"));
    Object.assign(records.at(-1)!.data, { source: "spawn" });
    acceptTurn(id, start, "failed-turn");
    if (mixed) acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER")), "failed-turn");
    acceptTurn(id, requestTurn(id, plain("A child finished."), { initiator: "system" }), "failed-turn");
    // BB recorded this one but the provider exited before accepting it.
    requestTurn(id, plain("Another child finished."), { initiator: "system" });
    records.push({ id: "exit", seq: records.length + 1, threadId: id, createdAt: 1, scope: { kind: "thread" },
      type: "system/error", data: { code: "provider_process_exited", message: "Exited." } });
    const thread = { ...threads.get(id)!, status: "error" as const, updatedAt: 1796150000100, latestAttentionAt: 7 };
    threads.set(id, thread);
    await harness.behavior.emitThreadEvent("thread.failed", { thread, error: "Failed." });
    assert.equal(observed.reports.at(-1)?.status, "failed");
    if (mixed) assert.equal(observed.reports.at(-1)?.summary, undefined);
    const before = observed.attempts.length;
    acceptTurn(id, requestTurn(id, plain("Go on"), { initiator: "system" }), "recovery");
    finishTurn(id, "recovery", "The recovered result.");
    threads.set(id, { ...thread, status: "idle", updatedAt: 1796150000200 });
    await cli("sync-now");
    assert.deepEqual(observed.attempts.slice(before).map(row => row.summary), mixed ? [] : ["The recovered result."]);
  }
});

test("a failed task stays failed when its last continuation crashed without finishing", async t => {
  const { observed, cli, startTurn, finishTurn, setThread, before, id } = await failedStart(t);
  startTurn("first", "system");
  finishTurn(id, "first", "First result.");
  startTurn("crashed", "system");
  setThread("error");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a Context retry that Context then refuses leaves the task failed", async t => {
  const { observed, run, harness, id, tracking } = await failedStart(t);
  harness.sdk.stub("threads.retry", () => {
    observed.closedFailures = true;
    return { ok: true, delivery: "sent", turnRequestId: "retry", attempt: 2, turnId: "retried" };
  });
  observed.commands = [operation("control", "retry", { externalThreadId: id, action: "retry" })];
  const result = await run("sync-now");
  // The person asked for this retry, so its refusal is shown.
  assert.notEqual(result.exitCode, 0);
  assert.equal((tracking() as { status: string }).status, "failed");
});

test("a recovery repeats the pull request that an older Context server refused", async t => {
  const { observed, harness, threads, cli, startTurn, finishTurn, setThread, id } = await failedStart(t);
  const url = "https://github.com/example/test/pull/72";
  linkPr(harness, threads.get(id)!, url);
  observed.closedFailures = true;
  startTurn("first", "system");
  finishTurn(id, "first", `I've opened ${url}`);
  setThread("idle");
  await cli("sync-now");
  observed.closedFailures = false;
  startTurn("second", "system");
  setThread("active");
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.recoveredFromFailed], ["running", true]);
  finishTurn(id, "second", "Checks are green.");
  setThread("idle");
  await cli("sync-now");
  const report = observed.reports.at(-1)!;
  assert.deepEqual([report.status, report.prUrl, report.prState], ["pr_opened", url, "open"]);
});

test("a failed Context follow-up never recovers with a pull request from other work in its environment", async t => {
  const host = await failedStart(t);
  const { observed, cli, harness, lastRequest, failTurn, finishTurn, startTurn, emit, setThread, id } = host;
  harness.sdk.stub("plugins.callRpc", () => ({ env_shared: { outcome: "available",
    pullRequest: { url: "https://github.com/example/test/pull/99", state: "open" } } }));
  observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
  await cli("sync-now");
  observed.commands = [];
  const request = lastRequest();
  failTurn(id, request);
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error", { environmentId: "env_shared" }), error: "Failed." });
  retryTurn(host, request, "retry");
  await emit("thread.active", "active");
  finishTurn(id, "retry", "The follow-up is done.");
  await emit("thread.idle", "idle", "The follow-up is done.");
  // A finished follow-up leaves later turns in BB.
  startTurn("later", "system");
  finishTurn(id, "later", "One more note.");
  await emit("thread.idle", "idle", "One more note.");
  assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.summary], ["idle", "The follow-up is done."]);
  assert.doesNotMatch(JSON.stringify(observed.attempts), /pull\/99/);
});

test("a question on a thread that BB lists as idle still recovers the failed task", async t => {
  const { observed, cli, harness, startTurn, setThread, id } = await failedStart(t);
  startTurn("recovery", "system");
  harness.sdk.stub("threads.interactions.list", () => [{ ...question(id), turnId: "recovery" }]);
  const thread = setThread("idle");
  harness.sdk.stub("threads.list", ({ archived }: { archived?: boolean } = {}) => archived ? [] : [{ ...thread, hasPendingInteraction: true,
    activity: { activeBackgroundAgentCount: 0, activeBackgroundCommandCount: 0, activeGoalCount: 0, activePlanModeCount: 0, activeWorkflowCount: 0 } }]);
  await cli("sync-now");
  const report = observed.reports.find(row => row.recoveredFromFailed);
  assert.equal(report?.status, "waiting_for_input");
});

test("a recovered turn that crashes without a turn record fails again and can recover again", async t => {
  const { observed, cli, harness, records, startTurn, finishTurn, emit, setThread, id } = await failedStart(t);
  startTurn("recovery", "system");
  await emit("thread.active", "active");
  records.push({ id: "exit", seq: records.length + 1, threadId: id, createdAt: 60, scope: { kind: "thread" },
    type: "system/error", data: { code: "provider_process_exited", message: "Exited." } });
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Exited." });
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "failed");
  startTurn("next", "system");
  finishTurn(id, "next", "Finished at last.");
  await emit("thread.idle", "idle", "Finished at last.");
  assert.deepEqual([observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed], ["Finished at last.", true]);
});

test("a rejected Context follow-up ignores a retry of an older Context request", async t => {
  const host = await failedStart(t);
  const { observed, cli, harness, records, requestTurn, rejectTurn, finishTurn, setThread, id } = host;
  const older = records.find(row => row.type === "client/turn/requested")!.data.requestId;
  let request = "";
  harness.sdk.stub("threads.send", ({ input }: Parameters<Sdk["threads"]["send"]>[0]) => {
    request = requestTurn(id, input);
    return { ok: true, delivery: "sent" };
  });
  observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
  await cli("sync-now");
  observed.commands = [];
  rejectTurn(id, request, "rate_limited");
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  const before = observed.attempts.length;
  retryTurn(host, older, "older");
  finishTurn(id, "older", "The older request.");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a private message that BB has not accepted yet pauses recovery without ending it", async t => {
  const { observed, cli, requestTurn, rejectTurn, startTurn, finishTurn, setThread, before, id } = await failedStart(t);
  const request = requestTurn(id, plain("PRIVATE"));
  setThread("active");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
  rejectTurn(id, request, "busy");
  await cli("sync-now");
  startTurn("recovery", "system");
  finishTurn(id, "recovery", "The recovered result.");
  setThread("idle");
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed], ["The recovered result.", true]);
});

test("a finished continuation waits for BB to decide on a private message, then tracking stays open", async t => {
  const { observed, cli, reload, requestTurn, rejectTurn, startTurn, finishTurn, setThread, before, id } = await failedStart(t);
  startTurn("first", "system");
  finishTurn(id, "first", "First result.");
  const request = requestTurn(id, plain("PRIVATE"));
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
  // The rejection does not change the thread's own timestamp.
  rejectTurn(id, request, "busy");
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.summary, "First result.");
  startTurn("second", "system");
  finishTurn(id, "second", "Second result.");
  setThread("idle");
  await reload();
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.summary, "Second result.");
});

for (const upgraded of [false, true]) {
  test(`a Context retry of a failed follow-up ignores older private turns and ambient PRs ${upgraded ? "after upgrade" : "on dispatch"}`, async t => {
    const host = await failedStart(t);
    const { observed, cli, harness, lastRequest, failTurn, finishTurn, emit, setThread, id } = host;
    harness.sdk.stub("plugins.callRpc", () => ({ env_shared: { outcome: "available",
      pullRequest: { url: "https://github.com/example/test/pull/99", state: "open" } } }));
    host.startTurn("earlier-private", "user");
    finishTurn(id, "earlier-private", "PRIVATE_EARLIER");
    observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
    await cli("sync-now");
    const request = lastRequest();
    failTurn(id, request);
    await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error", { environmentId: "env_shared" }), error: "Failed." });
    harness.sdk.stub("threads.retry", () => {
      retryTurn(host, request, "retried");
      return { ok: true, delivery: "sent", turnRequestId: request, attempt: 2, turnId: "retried" };
    });
    observed.commands = [operation("control", "retry", { externalThreadId: id, action: "retry" })];
    await cli("sync-now");
    observed.commands = [];
    if (upgraded) {
      host.storage.database().prepare("UPDATE tracking SET reconcileSeq = 0 WHERE threadId = ?").run(id);
    }
    finishTurn(id, "retried", "The follow-up is done.");
    if (upgraded) {
      setThread("idle");
      await host.reload();
      await cli("sync-now");
    } else await emit("thread.idle", "idle", "The follow-up is done.");
    assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.summary], ["idle", "The follow-up is done."]);
    assert.doesNotMatch(JSON.stringify(observed.attempts), /pull\/99/);
  });
}

test("a recovery keeps a refused pull request's merged state", async t => {
  const { observed, harness, threads, cli, startTurn, finishTurn, setThread, id } = await failedStart(t);
  const url = "https://github.com/example/test/pull/73";
  linkPr(harness, threads.get(id)!, url, "merged");
  observed.closedFailures = true;
  startTurn("first", "system");
  finishTurn(id, "first", `I've merged ${url}`);
  setThread("idle");
  await cli("sync-now");
  observed.closedFailures = false;
  startTurn("second", "system");
  finishTurn(id, "second", "Staging looks healthy.");
  setThread("idle");
  await cli("sync-now");
  const report = observed.reports.findLast(row => row.prUrl)!;
  assert.deepEqual([report.status, report.prUrl, report.prState], ["done", url, "merged"]);
});

test("a retry of a rejected follow-up can take in further automated messages", async t => {
  const host = await failedStart(t);
  const { observed, cli, harness, requestTurn, rejectTurn, acceptTurn, finishTurn, setThread, id } = host;
  let request = "";
  harness.sdk.stub("threads.send", ({ input }: Parameters<Sdk["threads"]["send"]>[0]) => {
    request = requestTurn(id, input);
    return { ok: true, delivery: "sent" };
  });
  observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
  await cli("sync-now");
  observed.commands = [];
  rejectTurn(id, request, "rate_limited");
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  retryTurn(host, request, "retry");
  acceptTurn(id, requestTurn(id, plain("A child finished."), { initiator: "agent" }), "retry");
  finishTurn(id, "retry", "The follow-up is done.");
  setThread("idle");
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed], ["The follow-up is done.", true]);
});

test("a failed continuation is not replaced by an earlier result when private work follows", async t => {
  const { observed, cli, requestTurn, acceptTurn, startTurn, finishTurn, failTurn, setThread, before, id } = await failedStart(t);
  startTurn("first", "system");
  finishTurn(id, "first", "First result.");
  const request = requestTurn(id, plain("Continue."), { initiator: "agent" });
  acceptTurn(id, request, "second");
  failTurn(id, "second");
  acceptTurn(id, requestTurn(id, plain("PRIVATE")), "private");
  setThread("active");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a recovery that finishes before a waiting private message starts is still reported", async t => {
  const { observed, cli, requestTurn, acceptTurn, startTurn, finishTurn, setThread, id } = await failedStart(t);
  startTurn("recovery", "system");
  const request = requestTurn(id, plain("PRIVATE"));
  finishTurn(id, "recovery", "Finished before the private message.");
  acceptTurn(id, request, "private");
  finishTurn(id, "private", "PRIVATE");
  setThread("idle");
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed],
    ["Finished before the private message.", true]);
  assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE/);
});

test("a waiting private message that joins the recovery turn keeps it out of Context", async t => {
  const { observed, cli, requestTurn, acceptTurn, startTurn, finishTurn, setThread, before, id } = await failedStart(t);
  startTurn("recovery", "system");
  acceptTurn(id, requestTurn(id, plain("PRIVATE")), "recovery");
  finishTurn(id, "recovery", "PRIVATE reply");
  startTurn("later", "system");
  finishTurn(id, "later", "PRIVATE follow-on");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a retry of a rejected follow-up is followed when an automated message was requested before it was accepted", async t => {
  const host = await failedStart(t);
  const { observed, cli, harness, requestTurn, rejectTurn, acceptTurn, finishTurn, setThread, id } = host;
  let request = "";
  harness.sdk.stub("threads.send", ({ input }: Parameters<Sdk["threads"]["send"]>[0]) => {
    request = requestTurn(id, input);
    return { ok: true, delivery: "sent" };
  });
  observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
  await cli("sync-now");
  observed.commands = [];
  rejectTurn(id, request, "rate_limited");
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  const retry = requestTurn(id, plain("Please continue."), { initiator: "system", retryOfRequestId: request });
  const child = requestTurn(id, plain("A child finished."), { initiator: "agent" });
  acceptTurn(id, retry, "retry");
  acceptTurn(id, child, "retry");
  finishTurn(id, "retry", "The follow-up is done.");
  setThread("idle");
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed], ["The follow-up is done.", true]);
});

test("a failed task ignores a retry of another Context task on the same thread", async t => {
  const host = await failedStart(t);
  const { observed, cli, harness, records, lastRequest, failTurn, finishTurn, setThread, id } = host;
  const spawn = records.find(row => row.type === "client/turn/requested")!.data.requestId;
  observed.directoryRequest = { id: "browse" };
  await cli("sync-now");
  await cli("sync-now");
  observed.commands = [operation("message", "other", { externalThreadId: id, taskId: "task-other" })];
  await cli("sync-now");
  observed.commands = [];
  const request = lastRequest();
  failTurn(id, request);
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  assert.deepEqual([observed.reports.at(-1)?.taskId, observed.reports.at(-1)?.status], ["task-other", "failed"]);
  const before = observed.attempts.length;
  retryTurn(host, spawn, "first-task");
  finishTurn(id, "first-task", "The first task's answer.");
  setThread("idle");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a Context retry names the pull request that an older Context server refused", async t => {
  const host = await failedStart(t);
  const { observed, threads, cli, harness, startTurn, finishTurn, emit, setThread, id } = host;
  const spawn = host.records.find(row => row.type === "client/turn/requested")!.data.requestId;
  const url = "https://github.com/example/test/pull/74";
  linkPr(harness, threads.get(id)!, url);
  observed.closedFailures = true;
  startTurn("first", "system");
  finishTurn(id, "first", `I've opened ${url}`);
  setThread("idle");
  await cli("sync-now");
  observed.closedFailures = false;
  harness.sdk.stub("threads.retry", () => {
    retryTurn(host, spawn, "retried");
    return { ok: true, delivery: "sent", turnRequestId: spawn, attempt: 2, turnId: "retried" };
  });
  observed.commands = [operation("control", "retry", { externalThreadId: id, action: "retry" })];
  await cli("sync-now");
  observed.commands = [];
  finishTurn(id, "retried", "Checks are green.");
  await emit("thread.idle", "idle", "Checks are green.");
  const report = observed.reports.at(-1)!;
  assert.deepEqual([report.status, report.prUrl, report.prState], ["pr_opened", url, "open"]);
});

test("a redelivered Context retry repeats that it recovered the task", async t => {
  const { observed, cli, harness, id } = await failedStart(t);
  harness.sdk.stub("threads.retry", () => ({ ok: true, delivery: "sent", turnRequestId: "retry", attempt: 2, turnId: "retried" }));
  const retry = operation("control", "retry", { externalThreadId: id, action: "retry" });
  observed.commands = [retry];
  await cli("sync-now");
  observed.commands = [{ ...retry, outboxId: "retry-again" }];
  await cli("sync-now");
  for (const outboxId of ["retry", "retry-again"]) {
    const attempts = observed.attempts.filter(row => row.outboxId === outboxId);
    assert.deepEqual(attempts.map(row => [row.recoveredFromFailed, row.reportId]), [[true, fingerprint(`ack:${outboxId}`)]]);
  }
});

for (const kind of ["start", "follow-up"] as const) {
  test(`a recovered ${kind} that takes in a private message keeps later turns in BB`, async t => {
    const { observed, cli, lastRequest, failTurn, requestTurn, acceptTurn, startTurn, finishTurn, emit, harness, setThread, id } = await failedStart(t);
    if (kind === "follow-up") {
      observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
      await cli("sync-now");
      observed.commands = [];
      failTurn(id, lastRequest());
      await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
    }
    startTurn("recovery", "system");
    await emit("thread.active", "active");
    assert.equal(observed.reports.at(-1)?.recoveredFromFailed, true);
    acceptTurn(id, requestTurn(id, plain("PRIVATE")), "recovery");
    finishTurn(id, "recovery", "PRIVATE reply");
    await emit("thread.idle", "idle", "PRIVATE reply");
    assert.equal(observed.reports.at(-1)?.status, "idle");
    const before = observed.attempts.length;
    startTurn("later", "agent");
    finishTurn(id, "later", "PRIVATE follow-on");
    await emit("thread.idle", "idle", "PRIVATE follow-on");
    await cli("sync-now");
    assert.equal(observed.attempts.length, before);
    assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE/);
  });
}

test("a recovered follow-up reports its own turn and keeps later turns in BB", async t => {
  const { observed, cli, lastRequest, failTurn, startTurn, finishTurn, emit, harness, setThread, id } = await failedStart(t);
  observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
  await cli("sync-now");
  observed.commands = [];
  failTurn(id, lastRequest());
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  startTurn("recovery", "system");
  await emit("thread.active", "active");
  finishTurn(id, "recovery", "The follow-up is done.");
  await emit("thread.idle", "idle", "The follow-up is done.");
  assert.equal(observed.reports.at(-1)?.summary, "The follow-up is done.");
  const before = observed.attempts.length;
  startTurn("later", "agent");
  finishTurn(id, "later", "Something else.");
  await emit("thread.idle", "idle", "Something else.");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a failed task follows BB's retry of a continuation that never became a turn", async t => {
  const host = await waveHost(t);
  const { observed, cli, records, threads, requestTurn, acceptTurn, finishTurn, harness } = host;
  const id = "thr_new";
  observed.commands = [waveStart];
  await cli("sync-now");
  observed.commands = [];
  acceptTurn(id, requestTurn(id, plain("Approved brief")), "first");
  Object.assign(records.at(-2)!.data, { source: "spawn" });
  finishTurn(id, "first", "First result.");
  const request = requestTurn(id, plain("A child finished."), { initiator: "agent" });
  records.push({ id: "exit", seq: records.length + 1, threadId: id, createdAt: 60, type: "system/error", scope: { kind: "thread" },
    data: { code: "thread_command_failed", message: "The provider did not start." } });
  const failed = { ...threads.get(id)!, status: "error" as const, updatedAt: 1796150000000, latestAttentionAt: 1796150000000 };
  threads.set(id, failed);
  await harness.behavior.emitThreadEvent("thread.failed", { thread: failed, error: "Failed." });
  assert.equal(observed.reports.at(-1)?.status, "failed");
  retryTurn(host, request, "retry");
  finishTurn(id, "retry", "Second result.");
  threads.set(id, { ...failed, status: "idle", updatedAt: failed.updatedAt + 1 });
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed], ["Second result.", true]);
});

test("a crashed continuation is not reported as running once another turn starts", async t => {
  const { observed, cli, records, startTurn, setThread, before, id } = await failedStart(t);
  startTurn("crashed", "system");
  records.push({ id: "next", seq: records.length + 1, threadId: id, createdAt: 60, type: "turn/started",
    scope: { kind: "turn", turnId: "next" }, data: { providerThreadId: "provider-thread" } });
  setThread("active");
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

for (const ending of ["finishes", "crashes"] as const) {
  test(`a recovered turn that takes in a private message and ${ending} offline keeps later turns in BB`, async t => {
    const { observed, cli, reload, requestTurn, acceptTurn, startTurn, finishTurn, emit, setThread, id } = await failedStart(t);
    startTurn("recovery", "system");
    await emit("thread.active", "active");
    await reload();
    acceptTurn(id, requestTurn(id, plain("PRIVATE")), "recovery");
    if (ending === "finishes") finishTurn(id, "recovery", "PRIVATE reply");
    startTurn("later", "agent");
    finishTurn(id, "later", "PRIVATE follow-on");
    setThread("idle");
    await cli("sync-now");
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE/);
  });
}

for (const live of [false, true]) {
  test(`a recovered follow-up reports its own result when another turn finished before the ${live ? "next" : "first"} look`, async t => {
    const { observed, cli, lastRequest, failTurn, startTurn, finishTurn, emit, harness, setThread, id } = await failedStart(t);
    observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
    await cli("sync-now");
    observed.commands = [];
    failTurn(id, lastRequest());
    await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
    startTurn("recovery", "system");
    if (live) await emit("thread.active", "active");
    finishTurn(id, "recovery", "The follow-up is done.");
    startTurn("later", "agent");
    finishTurn(id, "later", "Something else.");
    setThread("idle");
    await cli("sync-now");
    await cli("sync-now");
    assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.summary], ["idle", "The follow-up is done."]);
  });
}

test("a recovered turn that BB records only as failed fails again and can recover", async t => {
  const { observed, cli, records, startTurn, finishTurn, emit, setThread, id } = await failedStart(t);
  startTurn("recovery", "system");
  await emit("thread.active", "active");
  records.push({ id: "failed-again", seq: records.length + 1, threadId: id, createdAt: 60, type: "turn/completed",
    scope: { kind: "turn", turnId: "recovery" }, data: { providerThreadId: "provider-thread", status: "failed" } });
  setThread("error");
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "failed");
  startTurn("again", "system");
  finishTurn(id, "again", "Done at last.");
  setThread("idle");
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.summary, observed.reports.at(-1)?.recoveredFromFailed], ["Done at last.", true]);
});

test("a recovered task archived after private input never reports what continued it", async t => {
  const { observed, cli, harness, requestTurn, acceptTurn, startTurn, finishTurn, emit, setThread, id } = await failedStart(t);
  startTurn("recovery", "system");
  await emit("thread.active", "active");
  acceptTurn(id, requestTurn(id, plain("PRIVATE")), "recovery");
  finishTurn(id, "recovery", "PRIVATE reply");
  startTurn("later", "agent");
  finishTurn(id, "later", "PRIVATE follow-on");
  const thread = setThread("idle", { archivedAt: 1796150000099 });
  await harness.behavior.emitThreadEvent("thread.archived", { thread });
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.archived], ["idle", true]);
  assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE/);
});

test("a recovered follow-up waits for its background agents and still reports its own turn", async t => {
  const { observed, cli, lastRequest, failTurn, startTurn, finishTurn, emit, harness, setThread, id } = await failedStart(t);
  observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
  await cli("sync-now");
  observed.commands = [];
  failTurn(id, lastRequest());
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  startTurn("recovery", "system");
  await emit("thread.active", "active");
  finishTurn(id, "recovery", "The follow-up is done.");
  const waiting = setThread("idle", { activeBackgroundAgentCount: 1 });
  await harness.behavior.emitThreadEvent("thread.idle", { thread: waiting, lastAssistantText: null });
  assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.summary], ["running", "The follow-up is done."]);
  startTurn("later", "agent");
  finishTurn(id, "later", "Something else.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread: setThread("idle"), lastAssistantText: null });
  const settled = setThread("idle", { activeBackgroundAgentCount: 0 });
  await harness.behavior.emitThreadEvent("thread.idle", { thread: settled, lastAssistantText: null });
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "idle");
  assert.doesNotMatch(JSON.stringify(observed.attempts), /Something else/);
});

test("a recovered turn that failed again on an archived thread stays failed", async t => {
  const { observed, cli, records, startTurn, finishTurn, emit, setThread, id } = await failedStart(t);
  startTurn("recovery", "system");
  await emit("thread.active", "active");
  records.push({ id: "failed-again", seq: records.length + 1, threadId: id, createdAt: 60, type: "turn/completed",
    scope: { kind: "turn", turnId: "recovery" }, data: { providerThreadId: "provider-thread", status: "failed" } });
  setThread("error", { archivedAt: 9 });
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "failed");
  const before = observed.attempts.length;
  startTurn("again", "system");
  finishTurn(id, "again", "Too late.");
  setThread("idle", { archivedAt: null });
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("a recovered follow-up archived while its background agents run is not reported as finished", async t => {
  const { observed, cli, lastRequest, failTurn, startTurn, finishTurn, emit, harness, setThread, id } = await failedStart(t);
  observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
  await cli("sync-now");
  observed.commands = [];
  failTurn(id, lastRequest());
  await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
  startTurn("recovery", "system");
  await emit("thread.active", "active");
  finishTurn(id, "recovery", "The follow-up is done.");
  setThread("idle", { activeBackgroundAgentCount: 1 });
  await cli("sync-now");
  setThread("idle", { archivedAt: 9 });
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.archived], ["running", undefined]);
  setThread("idle", { activeBackgroundAgentCount: 0 });
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.archived], ["idle", true]);
});

for (const origin of ["ordinary", "recovered"] as const) {
  for (const via of ["live", "reconciliation"] as const) {
    test(`a synced ${origin} start keeps private BB continuations and ambient PRs out of ${via} reports`, async t => {
      let now = Date.now();
      t.mock.method(Date, "now", () => now);
      const host = origin === "recovered" ? await failedStart(t) : await waveHost(t);
      const { observed, cli, harness, threads, requestTurn, acceptTurn, finishTurn, reload } = host;
      const id = "thr_new";
      if (origin === "ordinary") {
        observed.commands = [waveStart];
        await cli("sync-now");
        observed.commands = [];
      } else {
        acceptTurn(id, requestTurn(id, plain("Continue"), { initiator: "system" }), "result");
      }
      finishTurn(id, "result", "Context result.");
      threads.set(id, { ...threads.get(id)!, status: "idle", environmentId: "env_shared" });
      if (origin === "ordinary") await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(id)!, lastAssistantText: "Context result." });
      now += 61_000;
      await cli("sync-now");
      const result = observed.reports.at(-1)!;
      assert.deepEqual([result.status, result.summary, result.recoveredFromFailed],
        ["idle", "Context result.", origin === "recovered" ? true : undefined]);
      const before = observed.attempts.length;
      const linkPrivatePr = (bb: typeof harness) => bb.sdk.stub("plugins.callRpc", () => ({
        env_shared: { outcome: "available", pullRequest: { url: "https://github.com/example/test/pull/99", state: "open" } },
      }));
      linkPrivatePr(harness);
      const turn = (name: string, initiator: "user" | "system" | "agent") => {
        acceptTurn(id, requestTurn(id, plain(name), { initiator }), name);
        finishTurn(id, name, name);
      };
      turn("PRIVATE_REPLY", "user");
      // The event for the manual turn may have been missed entirely.
      turn("PRIVATE_CONTINUATION", via === "live" ? "system" : "agent");
      if (via === "live") {
        await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(id)!, lastAssistantText: "PRIVATE_CONTINUATION" });
      } else {
        now += 61_000;
        await cli("sync-now");
      }
      assert.deepEqual(observed.attempts.slice(before), []);
      assert.ok(host.storage.database().prepare("SELECT followUpClaimId FROM tracking WHERE threadId = ?").pluck().get(id));
      linkPrivatePr(await reload());
      turn("PRIVATE_LATER", "agent");
      await cli("sync-now");
      assert.deepEqual(observed.attempts.slice(before), []);
    });
  }
}

test("a recovered retry acknowledgement persists its report ID across a lost reply without falling back", async t => {
  const host = await failedStart(t);
  const { observed, cli, run, harness, id, reload } = host;
  harness.sdk.stub("threads.retry", () => ({ ok: true, delivery: "sent", turnRequestId: "retry", attempt: 2, turnId: "retried" }));
  observed.commands = [operation("control", "retry", { externalThreadId: id, action: "retry" })];
  observed.loseReply = true;
  await run("sync-now");
  const saved = JSON.parse(host.storage.database().prepare("SELECT payload FROM reports WHERE key = 'ack:retry'").pluck().get() as string);
  assert.equal(saved.reportId, fingerprint("ack:retry"));
  assert.equal(saved.recoveredFromFailed, true);
  assert.equal(reportInput.safeParse(saved).success, true);
  assert.equal(reportInput.safeParse({ ...saved, reportId: undefined }).success, false);
  observed.commands = [];
  await reload();
  await cli("sync-now");
  const attempts = observed.attempts.filter(row => row.outboxId === "retry");
  assert.deepEqual(attempts.map(row => [row.recoveredFromFailed, row.reportId]), [[true, saved.reportId], [true, saved.reportId]]);
  assert.equal(harness.inspection.sdk.callsTo("threads.retry").length, 1);
});

for (const scenario of ["active private turn", "running verification", "missed events", "interrupted read"] as const) {
  test(`catch-up preserves the result before private input without the ambient PR after ${scenario}`, async t => {
    const { observed, cli, run, startTurn, finishTurn, setThread, id, reload } = await failedStart(t);
    startTurn("recovery", "system");
    finishTurn(id, "recovery", "Back on track.");
    setThread("idle");
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "idle");
    startTurn("check", "agent");
    if (scenario === "running verification") {
      setThread("active");
      await reload();
      await cli("sync-now");
      assert.equal(observed.reports.at(-1)?.status, "running");
    }
    const before = observed.attempts.length;
    finishTurn(id, "check", "Checks passed.");
    startTurn("private", "user");
    if (scenario !== "active private turn") {
      // A manual turn does not need a successful completion to end sharing.
      startTurn("after-private", "system");
      finishTurn(id, "after-private", "PRIVATE_CONTINUATION");
    }
    setThread(scenario === "active private turn" ? "active" : "idle", { environmentId: "env_shared" });
    if (scenario === "interrupted read") {
      let reads = 0;
      (await reload()).sdk.stub("threads.get", () => {
        reads++;
        throw new Error("BB read interrupted.");
      });
      await run("sync-now");
      assert.ok(reads > 0);
      assert.equal(observed.attempts.length, before);
    }
    (await reload()).sdk.stub("plugins.callRpc", () => ({
      env_shared: { outcome: "available", pullRequest: { url: "https://github.com/example/test/pull/99", state: "open" } },
    }));
    await cli("sync-now");
    assert.deepEqual(observed.attempts.slice(before).map(row => [row.summary, row.prUrl]), [["Checks passed.", undefined]]);
    startTurn("later", "system");
    finishTurn(id, "later", "PRIVATE_LATER");
    setThread("idle");
    await reload();
    await cli("sync-now");
    assert.equal(observed.attempts.length, before + 1);
  });
}

test("a failed private turn cannot leave the settled background task running", async t => {
  const { observed, cli, startTurn, finishTurn, failTurn, setThread, id, reload } = await failedStart(t);
  startTurn("recovery", "system");
  finishTurn(id, "recovery", "Checking.");
  setThread("idle", { activeBackgroundAgentCount: 1 });
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "running");
  startTurn("private", "user");
  failTurn(id, "private");
  setThread("idle", { activeBackgroundAgentCount: 0 });
  await reload();
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "idle");
  const before = observed.attempts.length;
  startTurn("later", "system");
  finishTurn(id, "later", "PRIVATE_LATER");
  setThread("idle");
  await reload();
  await cli("sync-now");
  assert.equal(observed.attempts.length, before);
});

test("an explicit retry queued by an older runner gets its recovery ID on replay", async t => {
  const host = await failedStart(t);
  const { observed, cli, run, harness, id, reload } = host;
  harness.sdk.stub("threads.retry", () => ({ ok: true, delivery: "sent", turnRequestId: "retry", attempt: 2, turnId: "retried" }));
  observed.commands = [operation("control", "retry", { externalThreadId: id, action: "retry" })];
  observed.reportHttpStatus = 503;
  await run("sync-now");
  const changed = host.storage.database().prepare(
    "UPDATE reports SET payload = json_remove(payload, '$.reportId') WHERE key = 'ack:retry' AND payload IS NOT NULL").run();
  assert.equal(changed.changes, 1);
  observed.commands = [];
  const before = observed.attempts.length;
  await reload();
  await cli("sync-now");
  assert.deepEqual(observed.attempts.slice(before).map(row => [row.outboxId, row.recoveredFromFailed, row.reportId]),
    [["retry", true, fingerprint("ack:retry")]]);
});

for (const upgraded of [false, true]) {
  test(`a native answer never replays earlier BB history ${upgraded ? "after upgrade" : "on dispatch"}`, async t => {
    const host = await waveHost(t);
    const { observed, cli, harness, threads, requestTurn, acceptTurn, finishTurn, reload } = host;
    const id = "thr_existing";
    const interaction = question(id);
    acceptTurn(id, requestTurn(id, plain("Old task"), { initiator: "system" }), "old");
    finishTurn(id, "old", "PRIVATE_OLD_RESULT");
    acceptTurn(id, requestTurn(id, plain("Private")), "private");
    finishTurn(id, "private", "PRIVATE_MANUAL");
    acceptTurn(id, requestTurn(id, plain("Question"), { initiator: "agent" }), interaction.turnId);
    harness.sdk.stub("threads.interactions.list", () => [interaction]);
    harness.sdk.stub("threads.interactions.resolve", () => ({ ...interaction, status: "resolved" }));
    observed.commands = [{ ...fixture.v14.commands.commands[0], externalThreadId: id,
      interactionResponse: { kind: "user_question", answers: [{ questionId: "branch", text: "release" }] } }];
    await cli("sync-now");
    observed.commands = [];
    assert.equal(observed.reports.at(-1)?.status, "running");
    if (upgraded) host.storage.database().prepare("UPDATE tracking SET reconcileSeq = 0 WHERE threadId = ?").run(id);
    finishTurn(id, interaction.turnId, "Answered result.");
    threads.set(id, { ...threads.get(id)!, status: "idle" });
    await reload();
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.summary, "Answered result.");
    assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE_/);
  });
}

test("a private failure before the first idle report settles when the child clears", async t => {
  const { observed, cli, harness, threads, requestTurn, acceptTurn, failTurn } = await waveHost(t);
  observed.commands = [waveStart];
  await cli("sync-now");
  observed.commands = [];
  const id = "thr_new";
  acceptTurn(id, requestTurn(id, plain("Private")), "private");
  failTurn(id, "private");
  const thread = { ...threads.get(id)!, status: "idle" as const, activeBackgroundAgentCount: 1 };
  threads.set(id, thread);
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "PRIVATE" });
  assert.equal(observed.reports.at(-1)?.status, "running");
  threads.set(id, { ...thread, activeBackgroundAgentCount: 0 });
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "idle");
  assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE/);
});

test("an in-flight native retry after upgrade reports only its bound result", async t => {
  const host = await waveHost(t);
  const { observed, cli, harness, threads, requestTurn, acceptTurn, finishTurn, failTurn, reload } = host;
  const id = "thr_existing";
  acceptTurn(id, requestTurn(id, plain("Old task"), { initiator: "system" }), "old");
  finishTurn(id, "old", "PRIVATE_OLD_RESULT");
  acceptTurn(id, requestTurn(id, plain("Private")), "private");
  finishTurn(id, "private", "PRIVATE_MANUAL");
  const original = requestTurn(id, plain("Failed task"), { initiator: "agent" });
  acceptTurn(id, original, "failed");
  failTurn(id, "failed");
  threads.set(id, { ...threads.get(id)!, status: "error" });
  harness.sdk.stub("threads.retry", () => {
    acceptTurn(id, requestTurn(id, plain("Retry"), { initiator: "system", retryOfRequestId: original }), "retried");
    threads.set(id, { ...threads.get(id)!, status: "active" });
    return { ok: true, delivery: "sent", turnRequestId: original, attempt: 2, turnId: "retried" };
  });
  observed.commands = [operation("control", "native-retry", { externalThreadId: id, action: "retry" })];
  await cli("sync-now");
  observed.commands = [];
  assert.equal(observed.reports.at(-1)?.status, "running");
  host.storage.database().prepare("UPDATE tracking SET reconcileSeq = 0 WHERE threadId = ?").run(id);
  finishTurn(id, "retried", "The requested result.");
  threads.set(id, { ...threads.get(id)!, status: "idle" });
  await reload();
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.summary, "The requested result.");
  assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE_/);
});

for (const via of ["events", "sync", "upgrade after dequeue"] as const) {
  test(`a scheduled retry waits through private BB work and reports its own reply via ${via}`, async t => {
    const host = await failedStart(t);
    const { observed, cli, harness, id, lastRequest, startTurn, finishTurn, emit, setThread, reload } = host;
    const original = lastRequest();
    const sendAt = Date.now() + 60_000;
    const queuedMessageId = "scheduled";
    const entry = makeQueueEntry({ threadId: id, id: queuedMessageId, sendAt,
      payload: { kind: "retry", retryOfTurnRequestId: original, attempt: 2, reason: "Retry" } });
    let pending = true;
    harness.sdk.stub("threads.queuedMessages.list", () => pending ? [entry] : []);
    harness.sdk.stub("threads.retry", () => ({
      ok: true, delivery: "queued", turnRequestId: original, attempt: 2, queuedMessageId, sendAt, waitingOn: { kind: "time" },
    }));
    observed.commands = [operation("control", "scheduled", { externalThreadId: id, action: "retry", controlParams: { sendAt } })];
    await cli("sync-now");
    observed.commands = [];
    assert.equal(observed.reports.at(-1)?.status, "queued");
    const before = observed.attempts.length;
    if (via === "sync") host.storage.database().prepare("UPDATE runner_queued_followups SET retryKey = NULL").run();
    startTurn("private", "user");
    finishTurn(id, "private", "PRIVATE_MANUAL");
    setThread("idle", { environmentId: "env_shared" });
    await emit("thread.idle", "idle", "PRIVATE_MANUAL");
    assert.deepEqual(host.storage.database().prepare("SELECT status, followUpClaimId FROM tracking WHERE threadId = ?").get(id),
      { status: "queued", followUpClaimId: null });
    assert.deepEqual(observed.attempts.slice(before), []);
    if (via === "upgrade after dequeue") {
      host.storage.database().prepare("UPDATE runner_queued_followups SET retryKey = NULL").run();
      host.storage.database().prepare("UPDATE tracking SET reconcileSeq = 0").run();
    }
    pending = false;
    retryTurn(host, original, "scheduled-turn");
    if (via !== "events") Object.assign(host.records.at(-2)!.data, { retryAttempt: 2 });
    finishTurn(id, "scheduled-turn", "Scheduled result.");
    setThread("idle");
    startTurn("later", "system");
    finishTurn(id, "later", "PRIVATE_LATER");
    if (via === "upgrade after dequeue") {
      startTurn("later-failed", "agent");
      const unrelated = lastRequest();
      host.failTurn(id, "later-failed");
      retryTurn(host, unrelated, "later-retried");
      finishTurn(id, "later-retried", "PRIVATE_RETRIED");
    }
    const live = via !== "events" ? await reload() : harness;
    live.sdk.stub("plugins.callRpc", () => ({ env_shared: { outcome: "available",
      pullRequest: { url: "https://github.com/example/test/pull/99", state: "open" } } }));
    if (via !== "events") await cli("sync-now");
    else await emit("thread.idle", "idle", "PRIVATE_LATER");
    assert.equal(observed.reports.at(-1)?.summary, "Scheduled result.");
    assert.doesNotMatch(JSON.stringify(observed.attempts.slice(before)), /PRIVATE_|pull\/99/);
  });
}

test("an upgraded retry without a turn ID uses the accepted retry after dispatch", async t => {
  const host = await failedStart(t);
  const { observed, cli, harness, id, lastRequest, finishTurn, setThread, reload, records } = host;
  const original = lastRequest();
  harness.sdk.stub("threads.retry", () => {
    setThread("active");
    return { ok: true, delivery: "sent", turnRequestId: original, attempt: 2 };
  });
  observed.commands = [operation("control", "delayed-retry", { externalThreadId: id, action: "retry" })];
  await cli("sync-now");
  observed.commands = [];
  assert.equal(observed.reports.at(-1)?.status, "running");
  host.storage.database().prepare("UPDATE tracking SET reconcileSeq = 0, turnId = NULL WHERE threadId = ?").run(id);
  retryTurn(host, original, "delayed");
  records.at(-2)!.createdAt = Date.now();
  finishTurn(id, "delayed", "Delayed result.");
  setThread("idle");
  await reload();
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.summary, "Delayed result.");
});

for (const outcome of ["failed", "rejected"] as const) {
  test(`a scheduled retry leaves the queue after BB reports it as ${outcome} before sync`, async t => {
    const host = await failedStart(t);
    const { observed, cli, harness, id, lastRequest, failTurn, requestTurn, rejectTurn, setThread, reload } = host;
    const original = lastRequest();
    const sendAt = Date.now() + 60_000;
    harness.sdk.stub("threads.retry", () => ({
      ok: true, delivery: "queued", turnRequestId: original, attempt: 2, queuedMessageId: "scheduled", sendAt, waitingOn: { kind: "time" },
    }));
    observed.commands = [operation("control", "scheduled", { externalThreadId: id, action: "retry", controlParams: { sendAt } })];
    await cli("sync-now");
    observed.commands = [];
    assert.equal(observed.reports.at(-1)?.status, "queued");
    if (outcome === "failed") {
      host.storage.database().prepare("UPDATE runner_queued_followups SET retryKey = NULL").run();
      host.storage.database().prepare("UPDATE tracking SET reconcileSeq = 0").run();
      retryTurn(host, original, "failed-retry");
      failTurn(id, "failed-retry");
    } else {
      const request = requestTurn(id, plain("Retry"), { initiator: "system", retryOfRequestId: original });
      Object.assign(host.records.at(-1)!.data, { retryAttempt: 2 });
      rejectTurn(id, request, "rate_limited");
    }
    setThread("error");
    await reload();
    await cli("sync-now");
    assert.equal(observed.reports.at(-1)?.status, "failed");
    assert.equal((host.tracking() as { status: string }).status, "failed");
  });
}

test("a failed private turn cannot hide a Context reply before the first idle", async t => {
  const { cli, observed, threads, records, requestTurn, acceptTurn, finishTurn, failTurn, reload } = await waveHost(t);
  const id = "thr_new";
  observed.commands = [waveStart];
  await cli("sync-now");
  observed.commands = [];
  const request = requestTurn(id, plain("Approved brief"));
  Object.assign(records.at(-1)!.data, { source: "spawn" });
  acceptTurn(id, request, "original");
  finishTurn(id, "original", "Original result.");
  acceptTurn(id, requestTurn(id, plain("PRIVATE")), "private");
  failTurn(id, "private");
  threads.set(id, { ...threads.get(id)!, status: "idle" });
  await reload();
  await cli("sync-now");
  assert.deepEqual([observed.reports.at(-1)?.status, observed.reports.at(-1)?.summary], ["idle", "Original result."]);
});

for (const scenario of ["private question", "agent question", "private steer", "private reply after failure", "legacy agent", "legacy pending"] as const) {
  test(`a scheduled retry keeps its own outcome through ${scenario}`, async t => {
    const host = await failedStart(t);
    const { observed, cli, harness, lastRequest, id, startTurn, finishTurn, failTurn, setThread, reload } = host;
    if (scenario === "legacy agent") {
      startTurn("verification", "agent");
      failTurn(id, "verification");
    }
    const original = lastRequest();
    if (scenario === "legacy pending") {
      retryTurn(host, original, "prior-attempt");
      failTurn(id, "prior-attempt");
    }
    const sendAt = Date.now() + 60_000;
    const queuedMessageId = "scheduled";
    const attempt = scenario === "legacy pending" ? 3 : 2;
    const entry = makeQueueEntry({ threadId: id, id: queuedMessageId, sendAt,
      payload: { kind: "retry", retryOfTurnRequestId: original, attempt, reason: "Retry" } });
    harness.sdk.stub("threads.queuedMessages.list", () => [entry]);
    harness.sdk.stub("threads.retry", () => ({
      ok: true, delivery: "queued", turnRequestId: original, attempt, queuedMessageId, sendAt, waitingOn: { kind: "time" },
    }));
    observed.commands = [operation("control", "scheduled", { externalThreadId: id, action: "retry", controlParams: { sendAt } })];
    await cli("sync-now");
    observed.commands = [];
    assert.equal(observed.reports.at(-1)?.status, "queued");
    if (scenario.startsWith("legacy")) {
      host.storage.database().prepare("UPDATE runner_queued_followups SET retryKey = NULL").run();
      host.storage.database().prepare("UPDATE tracking SET reconcileSeq = 0").run();
      if (scenario === "legacy pending") await cli("sync-now");
    }
    if (scenario === "legacy agent") {
      startTurn("private", "user");
      finishTurn(id, "private", "PRIVATE_RESULT");
    }
    retryTurn(host, original, "retry");
    if (scenario !== "legacy pending") Object.assign(host.records.at(-2)!.data, { retryAttempt: attempt });
    if (scenario === "private steer") {
      host.acceptTurn(id, host.requestTurn(id, plain("PRIVATE_STEER")), "retry");
      finishTurn(id, "retry", "PRIVATE_RESULT");
    } else if (scenario === "private reply after failure") {
      failTurn(id, "retry");
      startTurn("private", "user");
      finishTurn(id, "private", "PRIVATE_RESULT");
    } else finishTurn(id, "retry", "Scheduled result.");
    const asks = scenario === "private question" || scenario === "agent question";
    if (asks) startTurn("question", scenario === "private question" ? "user" : "agent");
    const thread = setThread(asks ? "active" : "idle");
    const live = await reload();
    if (asks) {
      live.sdk.stub("threads.list", ({ archived }: { archived?: boolean } = {}) => archived ? [] : [{ ...thread, hasPendingInteraction: true }]);
      live.sdk.stub("threads.interactions.list", () => [{ ...question(id), turnId: "question" }]);
    }
    await cli("sync-now");
    if (scenario === "agent question") {
      assert.equal(observed.reports.at(-1)?.status, "waiting_for_input");
      assert.match(JSON.stringify(observed.reports.at(-1)), /Which branch/);
      return;
    }
    if (scenario === "private steer") {
      const count = observed.attempts.length;
      startTurn("later", "system");
      finishTurn(id, "later", "PRIVATE_LATER");
      setThread("idle");
      await reload();
      await cli("sync-now");
      assert.equal(observed.attempts.length, count);
      assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE_/);
      return;
    }
    assert.doesNotMatch(JSON.stringify(observed.attempts), /Which branch|PRIVATE_RESULT/);
    if (scenario === "private reply after failure") assert.equal(observed.reports.at(-1)?.status, "failed");
    else assert.equal(observed.reports.at(-1)?.summary, "Scheduled result.");
  });
}

for (const delivery of ["sent", "queued"] as const) {
  test(`a failed explicit follow-up retry can still recover through BB's own retry when ${delivery}`, async t => {
    const host = await failedStart(t);
    const { observed, cli, harness, lastRequest, id, failTurn, finishTurn, setThread, emit } = host;
    observed.commands = [operation("message", "follow-up", { externalThreadId: id })];
    await cli("sync-now");
    const original = lastRequest();
    failTurn(id, original);
    await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed." });
    harness.sdk.stub("threads.retry", () => {
      if (delivery === "queued") return {
        ok: true, delivery, turnRequestId: original, attempt: 2, queuedMessageId: "scheduled", sendAt: null, waitingOn: { kind: "thread-busy" },
      };
      setThread("active");
      retryTurn(host, original, "explicit");
      return { ok: true, delivery: "sent", turnRequestId: original, attempt: 2, turnId: "explicit" };
    });
    observed.commands = [operation("control", "explicit", { externalThreadId: id, action: "retry" })];
    await cli("sync-now");
    observed.commands = [];
    if (delivery === "queued") retryTurn(host, original, "explicit");
    failTurn(id, "explicit");
    await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Failed again." });
    assert.equal(observed.reports.at(-1)?.status, "failed");
    retryTurn(host, original, "automatic");
    if (delivery === "queued") {
      // A child completion can wait in BB until the live retry's question is answered.
      host.requestTurn(id, plain("Child finished."), { initiator: "agent" });
      const interaction = { ...question(id), turnId: "automatic" };
      harness.sdk.stub("threads.interactions.list", () => [interaction]);
      await harness.behavior.emitThreadEvent("interaction.pending", { thread: setThread("active"), interaction });
      assert.equal(observed.reports.at(-1)?.status, "waiting_for_input");
      assert.match(JSON.stringify(observed.reports.at(-1)), /Which branch/);
    }
    finishTurn(id, "automatic", "Recovered follow-up.");
    await emit("thread.idle", "idle", "Recovered follow-up.");
    assert.equal(observed.reports.at(-1)?.summary, "Recovered follow-up.");
  });
}

for (const scenario of ["failed attempts", "interrupted settlement"] as const) {
  test(`a scheduled retry preserves the privacy boundary across ${scenario}`, async t => {
    const host = await failedStart(t);
    const { observed, harness, cli, id, lastRequest, startTurn, finishTurn, failTurn, emit, setThread, reload, fixtureState } = host;
    const original = lastRequest();
    const sendAt = Date.now() + 60_000;
    harness.sdk.stub("threads.retry", () => ({
      ok: true, delivery: "queued", turnRequestId: original, attempt: 2, queuedMessageId: "scheduled", sendAt, waitingOn: { kind: "time" },
    }));
    observed.commands = [operation("control", "scheduled", { externalThreadId: id, action: "retry", controlParams: { sendAt } })];
    await cli("sync-now");
    observed.commands = [];
    if (scenario === "failed attempts") {
      startTurn("private", "user");
      finishTurn(id, "private", "PRIVATE_RESULT");
    }
    retryTurn(host, original, "scheduled");
    await emit("thread.active", "active");
    assert.equal(observed.reports.at(-1)?.status, "running");
    if (scenario === "failed attempts") {
      failTurn(id, "scheduled");
      await harness.behavior.emitThreadEvent("thread.failed", { thread: setThread("error"), error: "Provider failed." });
      assert.equal(observed.reports.at(-1)?.status, "failed");
      retryTurn(host, original, "automatic");
      failTurn(id, "automatic");
    } else {
      host.acceptTurn(id, host.requestTurn(id, plain("PRIVATE_STEER")), "scheduled");
      finishTurn(id, "scheduled", "PRIVATE_RESULT");
      fixtureState.unavailableProjects = true;
      await emit("thread.idle", "idle", "PRIVATE_RESULT");
      fixtureState.unavailableProjects = false;
      assert.deepEqual(host.storage.database().prepare("SELECT status, followUpClaimId FROM tracking WHERE threadId = ?").get(id),
        { status: "running", followUpClaimId: null });
      await reload();
      await cli("sync-now");
      assert.equal(observed.reports.at(-1)?.status, "idle");
    }
    const count = observed.attempts.length;
    startTurn("later", "agent");
    finishTurn(id, "later", "PRIVATE_LATER");
    setThread("idle");
    await reload();
    await cli("sync-now");
    assert.equal(observed.attempts.length, count);
    assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE_/);
  });
}

async function acceptedStart(t: TestContext) {
  const host = await waveHost(t);
  const { observed, cli, requestTurn, acceptTurn } = host;
  observed.commands = [waveStart];
  await cli("sync-now");
  observed.commands = [];
  const id = "thr_new";
  const request = requestTurn(id, plain("Approved brief"), { initiator: "agent", source: "spawn" });
  acceptTurn(id, request, "original");
  return { host, id };
}

for (const via of ["live", "reload", "missed idle"] as const) {
  test(`a private steer before first idle keeps questions and later progress in BB via ${via}`, async t => {
    const { host, id } = await acceptedStart(t);
    const { observed, cli, harness, requestTurn, acceptTurn, finishTurn, threads, reload } = host;
    const before = observed.attempts.length;
    const target = { kind: "steer" as const, expectedTurnId: "original" };
    acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER"), { target }), "original");
    const interaction = { ...question(id), turnId: "original" };
    interaction.payload.questions[0].prompt = "PRIVATE_PROMPT";
    interaction.payload.questions[0].options[0].label = "PRIVATE_OPTION";
    const thread = threads.get(id)!;
    if (via === "reload") {
      const live = await reload();
      live.sdk.stub("threads.list", ({ archived }: { archived?: boolean } = {}) => archived ? [] : [{ ...thread, hasPendingInteraction: true }]);
      live.sdk.stub("threads.interactions.list", () => [interaction]);
      await cli("sync-now");
      assert.ok(live.inspection.sdk.callsTo("threads.interactions.list").length);
    } else {
      await harness.behavior.emitThreadEvent("interaction.pending", { thread, interaction });
      await harness.behavior.emitThreadEvent("thread.active", { thread });
    }
    assert.deepEqual(observed.attempts.slice(before), []);
    finishTurn(id, "original", "PRIVATE_REPLY");
    const idle = () => ({ ...threads.get(id)!, status: "idle" as const, environmentId: "env_shared" });
    threads.set(id, idle());
    if (via === "live") await harness.behavior.emitThreadEvent("thread.idle", { thread: idle(), lastAssistantText: "PRIVATE_REPLY" });
    acceptTurn(id, requestTurn(id, plain("Continue"), { initiator: "agent" }), "later");
    finishTurn(id, "later", "PRIVATE_LATER");
    const next = await reload();
    next.sdk.stub("plugins.callRpc", () => ({ env_shared: { outcome: "available",
      pullRequest: { url: "https://github.com/example/test/pull/99", state: "open" } } }));
    await cli("sync-now");
    const sent = observed.attempts.slice(before);
    assert.deepEqual(sent.filter(row => row.status === "waiting_for_input"), []);
    assert.doesNotMatch(JSON.stringify(sent), /PRIVATE_|pull\/99/);
    assert.ok(host.storage.database().prepare("SELECT followUpClaimId FROM tracking WHERE threadId = ?").pluck().get(id));
  });
}

// Reopen the SQLite layout predating the recovery and ownership columns.
function asLegacyJournal(host: Awaited<ReturnType<typeof waveHost>>) {
  const db = host.storage.database();
  db.exec("DROP INDEX IF EXISTS tracking_unchecked; DROP INDEX IF EXISTS reports_unchecked");
  for (const [table, names] of Object.entries({
    tracking: ["commandSeq", "failedAt", "failedSeq", "failedTurnId", "failedRequestId", "recovering", "recoveredFollowUp", "prUnsent"],
    reports: ["ownershipChecked"], claims: ["taskId"], runner_queued_followups: ["retryKey", "retryAfterSeq"],
  })) {
    const columns = db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[];
    for (const name of names) if (columns.some(col => col.name === name)) db.exec(`ALTER TABLE ${table} DROP COLUMN ${name}`);
  }
}

for (const scenario of ["queued 503", "acknowledged", "clean 503", "active"] as const) {
  test(`legacy ownership upgrade validates progress before delivery: ${scenario}`, async t => {
    const { host, id } = await acceptedStart(t);
    const { observed, cli, harness, records, requestTurn, acceptTurn, finishTurn, threads, reload } = host;
    const db = host.storage.database();
    const privateWork = scenario === "queued 503" || scenario === "acknowledged";
    if (scenario !== "active") {
      finishTurn(id, "original", "Shared result.");
      const thread = { ...threads.get(id)!, status: "idle" as const };
      threads.set(id, thread);
      await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Shared result." });
      assert.equal(observed.reports.at(-1)?.summary, "Shared result.");
      // 1.6.3 advanced both cursors across a missed manual turn. Hide its
      // acceptance from the old observer only, then restore BB's actual log.
      if (privateWork) {
        acceptTurn(id, requestTurn(id, plain("PRIVATE_INPUT")), "manual");
        finishTurn(id, "manual", "PRIVATE_MANUAL");
      }
      const manual = privateWork ? records.findLast(event => event.type === "turn/input/accepted") : undefined;
      acceptTurn(id, requestTurn(id, plain("Continue"), { initiator: "system" }), "auto");
      finishTurn(id, "auto", privateWork ? "PRIVATE_QUEUED" : "Shared continuation.");
      if (manual) records.splice(records.indexOf(manual), 1);
      if (scenario.endsWith("503")) observed.reportHttpStatus = 503;
      await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(id)!, lastAssistantText: null });
      if (manual) records.splice(manual.seq - 1, 0, manual);
      const seq = records.at(-1)!.seq;
      assert.equal(db.prepare("SELECT idleSeq FROM tracking").pluck().get(), seq);
      if (scenario === "acknowledged") db.prepare("UPDATE tracking SET reconcileSeq = ?").run(seq);
      assert.equal(db.prepare("SELECT count(*) FROM reports WHERE payload IS NOT NULL").pluck().get(), Number(scenario.endsWith("503")));
    }
    const before = observed.attempts.length;
    asLegacyJournal(host);
    if (scenario === "queued 503") {
      // A command receipt can still be in the same outbox.
      db.prepare("UPDATE reports SET payload = ? WHERE key = ?").run(JSON.stringify(observed.reports[0]), `ack:${waveStart.outboxId}`);
    }
    if (scenario !== "active") acceptTurn(id, requestTurn(id, plain("Continue"), { initiator: "agent" }), "later");
    finishTurn(id, scenario === "active" ? "original" : "later", privateWork ? "PRIVATE_LATER" : "Shared final.");
    threads.set(id, { ...threads.get(id)!, status: "idle", environmentId: privateWork ? "env_shared" : null });
    const next = await reload();
    next.sdk.stub("plugins.callRpc", () => ({ env_shared: { outcome: "available",
      pullRequest: { url: "https://github.com/example/test/pull/99", state: "open" } } }));
    await cli("sync-now");
    const sent = observed.attempts.slice(before);
    if (scenario === "queued 503") assert.deepEqual(sent.shift(), observed.reports[0]);
    assert.deepEqual(sent.map(row => row.summary), privateWork ? [] :
      scenario === "clean 503" ? ["Shared continuation.", "Shared final."] : ["Shared final."]);
    assert.equal(host.storage.database().prepare("SELECT count(*) FROM reports WHERE payload IS NOT NULL").pluck().get(), 0);
    assert.equal(Boolean(host.storage.database().prepare("SELECT followUpClaimId FROM tracking").pluck().get()), privateWork);
    assert.equal(host.storage.database().prepare("SELECT commandSeq FROM tracking").pluck().get(), 0);
  });
}

for (const delayed of [false, true]) {
  test(`an immediate Context retry after private work reports only its own turn (delayed ID: ${delayed})`, async t => {
    const host = await failedStart(t);
    const { id, harness, observed, cli, lastRequest, startTurn, finishTurn, setThread, emit, reload } = host;
    const original = lastRequest();
    startTurn("manual", "user");
    finishTurn(id, "manual", "PRIVATE_MANUAL");
    setThread("idle", { environmentId: "env_shared" });
    harness.sdk.stub("threads.retry", () => {
      setThread("active");
      if (delayed) return { ok: true, delivery: "sent", turnRequestId: original, attempt: 2 };
      retryTurn(host, original, "retry-turn");
      return { ok: true, delivery: "sent", turnRequestId: original, attempt: 2, turnId: "retry-turn" };
    });
    observed.commands = [operation("control", "retry", { externalThreadId: id, action: "retry" })];
    await cli("sync-now");
    observed.commands = [];
    assert.equal(observed.reports.at(-1)?.recoveredFromFailed, true);
    if (delayed) retryTurn(host, original, "retry-turn");
    finishTurn(id, "retry-turn", "Shared retry.");
    if (!delayed) {
      await emit("thread.idle", "idle", "Shared retry.");
      assert.equal(observed.reports.at(-1)?.summary, "Shared retry.");
    }
    startTurn("later", "system");
    finishTurn(id, "later", "PRIVATE_LATER");
    setThread("idle");
    await reload();
    await cli("sync-now");
    assert.deepEqual(observed.attempts.filter(row => row.status === "idle").map(row => row.summary), ["Shared retry."]);
    assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE_/);
  });
}

for (const after of ["private input", "next command", "unavailable history"] as const) {
  test(`legacy upgrade preserves an undelivered shared result before ${after}`, async t => {
    const { host, id } = await acceptedStart(t);
    const { observed, harness, requestTurn, acceptTurn, finishTurn, threads, cli, run, reload } = host;
    finishTurn(id, "original", "Shared first.");
    const thread = { ...threads.get(id)!, status: "idle" as const };
    threads.set(id, thread);
    observed.reportHttpStatus = 503;
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Shared first." });
    const original = observed.attempts.at(-1)!;
    assert.equal(original.summary, "Shared first.");
    if (after === "private input") {
      acceptTurn(id, requestTurn(id, plain("PRIVATE")), "manual");
      finishTurn(id, "manual", "PRIVATE_REPLY");
    } else if (after === "next command") {
      observed.invalidReport = true;
      observed.commands = [operation("message", "second", { externalThreadId: id })];
      await run("sync-now");
      observed.commands = [];
      observed.invalidReport = false;
      assert.equal(host.storage.database().prepare("SELECT turn FROM tracking").pluck().get(), 2);
    }
    asLegacyJournal(host);
    const next = await reload();
    if (after === "unavailable history") {
      next.sdk.stub("threads.events.list", ({ threadId }: { threadId: string }) => {
        if (threadId === id) throw new Error("History unavailable");
        return [];
      });
      observed.commands = [operation("control", "other", { externalThreadId: "thr_existing", action: "compact" })];
      next.sdk.stub("threads.compact", () => ({ ok: true }));
      await cli("sync-now");
      assert.equal(observed.reports.at(-1)?.outboxId, "other");
      assert.equal(next.inspection.sdk.callsTo("threads.compact").length, 1);
      assert.equal(observed.reports.some(row => row.reportId === original.reportId), false);
      observed.commands = [];
      await reload();
    }
    await cli("sync-now");
    assert.deepEqual(observed.reports.filter(row => row.reportId === original.reportId), [original]);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE/);
  });
}

for (const queued of [false, true]) {
  test(`a native answer keeps its dispatch boundary through a 1.6.5 upgrade (queued: ${queued})`, async t => {
    const host = await waveHost(t);
    const { observed, cli, harness, requestTurn, acceptTurn, finishTurn, threads, reload } = host;
    const id = "thr_existing";
    const interaction = question(id);
    acceptTurn(id, requestTurn(id, plain("BB request")), interaction.turnId);
    harness.sdk.stub("threads.interactions.list", () => [interaction]);
    harness.sdk.stub("threads.interactions.resolve", () => ({ ...interaction, status: "resolved" }));
    observed.commands = [{ ...fixture.v14.commands.commands[0], externalThreadId: id,
      interactionResponse: { kind: "user_question", answers: [{ questionId: "branch", text: "release" }] } }];
    await cli("sync-now");
    observed.commands = [];
    finishTurn(id, interaction.turnId, "Shared answer.");
    threads.set(id, { ...threads.get(id)!, status: "idle" });
    if (queued) {
      observed.reportHttpStatus = 503;
      await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(id)!, lastAssistantText: "Shared answer." });
      assert.equal(observed.attempts.at(-1)?.status, "idle");
    }
    host.storage.database().exec("UPDATE tracking SET commandSeq = NULL; UPDATE reports SET ownershipChecked = 0");
    await reload();
    await cli("sync-now");
    if (queued) assert.deepEqual(observed.reports.at(-1), observed.attempts.at(-2));
    assert.equal(observed.reports.at(-1)?.summary, "Shared answer.");
  });
}

for (const queued of [false, true]) {
  test(`a retry after private input forwards its first question with a delayed ID (queued: ${queued})`, async t => {
    const host = await failedStart(t);
    const { observed, cli, harness, lastRequest, startTurn, finishTurn, id, setThread, reload } = host;
    const original = lastRequest();
    startTurn("manual", "user");
    finishTurn(id, "manual", "PRIVATE");
    setThread("idle");
    const sendAt = Date.now() + 60_000;
    const entry = makeQueueEntry({ threadId: id, id: "queue", sendAt,
      payload: { kind: "retry", retryOfTurnRequestId: original, attempt: 2, reason: "Retry" } });
    harness.sdk.stub("threads.queuedMessages.list", () => [entry]);
    harness.sdk.stub("threads.retry", () => {
      if (!queued) setThread("active");
      return queued ? { ok: true, delivery: "queued", turnRequestId: original, attempt: 2,
        queuedMessageId: entry.id, sendAt, waitingOn: { kind: "time" } }
        : { ok: true, delivery: "sent", turnRequestId: original, attempt: 2 };
    });
    observed.commands = [operation("control", "retry", { externalThreadId: id, action: "retry",
      ...(queued ? { controlParams: { sendAt } } : {}) })];
    await cli("sync-now");
    observed.commands = [];
    if (queued) host.storage.database().prepare("UPDATE tracking SET commandSeq = NULL, recoveredFollowUp = 0").run();
    const live = queued ? await reload() : harness;
    retryTurn(host, original, "retry");
    await live.behavior.emitThreadEvent("interaction.pending", { thread: setThread("active"), interaction: { ...question(id), turnId: "retry" } });
    assert.equal(observed.reports.at(-1)?.status, "waiting_for_input");
    assert.equal(observed.reports.at(-1)?.turnId, "retry");
    assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE/);
  });
}

for (const outcome of ["PR", "linked PR", "failure", "early failure", "removed", "preliminary"] as const) {
  test(`legacy upgrade keeps verified ${outcome} progress queued before private work`, async t => {
    const { host, id } = await acceptedStart(t);
    const { observed, harness, requestTurn, acceptTurn, finishTurn, failTurn, threads, cli, reload } = host;
    observed.reportHttpStatus = 503;
    if (outcome.endsWith("failure")) {
      failTurn(id, "original");
      await harness.behavior.emitThreadEvent("thread.failed", { thread: { ...threads.get(id)!, status: "error" }, error: "Failed." });
    } else {
      if (outcome === "removed") harness.sdk.stub("threads.queuedMessages.list", () => {
        throw Object.assign(new Error("Missing"), { code: "thread_not_found" });
      });
      const url = "https://github.com/example/test/pull/97";
      const text = outcome === "PR" ? `Opened ${url}` : "Prepared for review.";
      finishTurn(id, "original", text);
      if (outcome === "preliminary") host.records.pop();
      if (outcome.endsWith("PR")) harness.sdk.stub("plugins.callRpc", () => ({
        env_shared: { outcome: "available", pullRequest: { url, state: "open" } },
      }));
      await harness.behavior.emitThreadEvent("thread.idle", {
        thread: { ...threads.get(id)!, status: "idle", environmentId: "env_shared" }, lastAssistantText: text,
      });
    }
    const pending = observed.attempts.at(-1)!;
    assert.equal(pending.status, outcome.endsWith("PR") ? "pr_opened" : outcome === "preliminary" ? "idle" : "failed");
    if (outcome.endsWith("PR")) assert.match(String(pending.prUrl), /pull\/97/);
    acceptTurn(id, requestTurn(id, plain("PRIVATE")), "manual");
    finishTurn(id, "manual", "PRIVATE_REPLY");
    host.storage.database().exec("UPDATE tracking SET commandSeq = NULL; UPDATE reports SET ownershipChecked = 0");
    if (outcome === "early failure") asLegacyJournal(host);
    const live = await reload();
    if (outcome === "removed") {
      threads.delete(id);
      live.sdk.stub("threads.events.list", () => { throw Object.assign(new Error("Missing"), { code: "thread_not_found" }); });
    }
    await cli("sync-now");
    assert.deepEqual(observed.reports.filter(row => row.reportId === pending.reportId), [pending]);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE/);
  });
}

for (const reply of ["", "After dispatch."]) {
  test(`a native answer excludes earlier text and ambient PRs with reply '${reply}'`, async t => {
    const { observed, cli, harness, requestTurn, acceptTurn, records, finishTurn, threads } = await waveHost(t);
    const id = "thr_existing";
    const interaction = question(id);
    acceptTurn(id, requestTurn(id, plain("Private request")), interaction.turnId);
    finishTurn(id, interaction.turnId, "PRIVATE_BEFORE_ANSWER");
    records.pop(); // The same turn pauses for a question instead of completing.
    harness.sdk.stub("threads.interactions.list", () => [interaction]);
    harness.sdk.stub("threads.interactions.resolve", () => ({ ...interaction, status: "resolved" }));
    harness.sdk.stub("plugins.callRpc", () => ({ env_private: { outcome: "available",
      pullRequest: { url: "https://github.com/example/test/pull/98", state: "open" } } }));
    observed.commands = [{ ...fixture.v14.commands.commands[0], externalThreadId: id,
      interactionResponse: { kind: "user_question", answers: [{ questionId: "branch", text: "release" }] } }];
    await cli("sync-now");
    observed.commands = [];
    finishTurn(id, interaction.turnId, reply);
    const thread = { ...threads.get(id)!, status: "idle" as const, environmentId: "env_private" };
    threads.set(id, thread);
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: reply || "PRIVATE_BEFORE_ANSWER" });
    assert.equal(observed.reports.at(-1)?.status, "idle");
    assert.equal(observed.reports.at(-1)?.summary, reply || undefined);
    assert.doesNotMatch(JSON.stringify(observed.attempts), /PRIVATE_|pull\/98/);
  });
}

for (const kind of ["PR refresh", "linked PR refresh", "addendum", "settlement", "question", "archive"] as const) {
  test(`mixed journal retains queued shared ${kind} through upgrade`, async t => {
    const { host, id } = await acceptedStart(t);
    const { observed, cli, harness, requestTurn, acceptTurn, finishTurn, threads, reload } = host;
    const thread = { ...threads.get(id)!, status: "idle" as const, environmentId: "env_shared" };
    threads.set(id, thread);
    const idle = async (text: string) => harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: text });
    const url = "https://github.com/example/test/pull/97";
    if (kind === "settlement") {
      acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER"), { target: { kind: "steer", expectedTurnId: "original" } }), "original");
      finishTurn(id, "original", "PRIVATE_TEXT");
      observed.reportHttpStatus = 503;
      await idle("PRIVATE_TEXT");
      assert.equal(observed.attempts.at(-1)?.status, "idle");
    } else {
      if (kind.endsWith("PR refresh")) {
        harness.sdk.stub("plugins.callRpc", () => ({ env_shared: { outcome: "available", pullRequest: { url, state: "open" } } }));
      }
      if (kind === "addendum") linkPr(harness, thread, url, "merged");
      const text = kind === "addendum" ? `Merged ${url}` : kind === "PR refresh" ? `Opened ${url}` : "Ready.";
      finishTurn(id, "original", text);
      await idle(text);
      if (kind === "archive") {
        acceptTurn(id, requestTurn(id, plain("PRIVATE_WORK")), "manual");
        finishTurn(id, "manual", "PRIVATE_TEXT");
        observed.reportHttpStatus = 503;
        threads.set(id, { ...thread, archivedAt: 123 });
        await harness.behavior.emitThreadEvent("thread.archived", { thread: threads.get(id)! });
        assert.equal(observed.attempts.at(-1)?.archived, true);
      } else if (kind === "question") {
        acceptTurn(id, requestTurn(id, plain("PRIVATE_WORK")), "manual");
        finishTurn(id, "manual", "PRIVATE_TEXT");
        harness.sdk.stub("threads.send", ({ input }: Parameters<Sdk["threads"]["send"]>[0]) => {
          acceptTurn(id, requestTurn(id, input), "follow");
          return { ok: true, delivery: "sent" };
        });
        observed.commands = [operation("message", "follow", { externalThreadId: id })];
        await cli("sync-now");
        observed.commands = [];
        observed.reportHttpStatus = 503;
        await harness.behavior.emitThreadEvent("interaction.pending", { thread, interaction: { ...question(id), turnId: "follow" } });
        assert.equal(observed.attempts.at(-1)?.status, "waiting_for_input");
      } else {
        observed.reportHttpStatus = 503;
        if (kind === "addendum") {
          acceptTurn(id, requestTurn(id, plain("Check"), { initiator: "system" }), "check");
          finishTurn(id, "check", "Shared verification.");
          await idle("Shared verification.");
          assert.equal(observed.attempts.at(-1)?.summary, "Shared verification.");
        } else {
          harness.sdk.stub("plugins.callRpc", () => ({ env_shared: { outcome: "available", pullRequest: { url, state: "merged" } } }));
          await idle(text);
          assert.equal(observed.attempts.at(-1)?.prState, "merged");
        }
        acceptTurn(id, requestTurn(id, plain("PRIVATE_WORK")), "manual");
        finishTurn(id, "manual", "PRIVATE_TEXT");
      }
    }
    const pending = observed.attempts.at(-1)!;
    host.storage.database().exec("UPDATE tracking SET commandSeq = NULL; UPDATE reports SET ownershipChecked = 0");
    await reload();
    await cli("sync-now");
    assert.deepEqual(observed.reports.filter(row => row.reportId === pending.reportId), [pending]);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_/);
  });
}

for (const kind of ["later command", "answer", "mixed completion", "mixed failure"] as const) {
  test(`mixed journal verifies each queued follow-up by its original claim after ${kind}`, async t => {
    const host = await waveHost(t);
    const { cli, observed, harness, requestTurn, acceptTurn, finishTurn, failTurn, threads, reload, run } = host;
    const id = "thr_existing";
    const thread = { ...threads.get(id)!, status: "idle" as const };
    threads.set(id, thread);
    acceptTurn(id, requestTurn(id, plain("PRIVATE_WORK")), "manual");
    finishTurn(id, "manual", "PRIVATE_TEXT");
    harness.sdk.stub("threads.send", ({ input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      acceptTurn(id, requestTurn(id, input), "follow");
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [operation("message", "first", { externalThreadId: id })];
    await cli("sync-now");
    observed.commands = [];
    if (kind === "answer") {
      const interaction = { ...question(id), turnId: "follow" };
      await harness.behavior.emitThreadEvent("interaction.pending", { thread, interaction });
      harness.sdk.stub("threads.interactions.list", () => [interaction]);
      harness.sdk.stub("threads.interactions.resolve", () => ({ ...interaction, status: "resolved" }));
      observed.commands = [{ ...fixture.v14.commands.commands[0], taskId: waveStart.taskId, externalThreadId: id,
        expectedTurnId: "follow", interactionResponse: { kind: "user_question", answers: [{ questionId: "branch", text: "release" }] } }];
      await cli("sync-now");
      observed.commands = [];
    } else if (kind !== "later command") {
      acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER"), { target: { kind: "steer", expectedTurnId: "follow" } }), "follow");
    }
    observed.reportHttpStatus = 503;
    if (kind === "mixed failure") {
      failTurn(id, "follow");
      await harness.behavior.emitThreadEvent("thread.failed", { thread: { ...thread, status: "error" }, error: "PRIVATE_ERROR" });
    } else {
      const text = kind === "later command" || kind === "answer" ? "Shared result." : "PRIVATE_OUTPUT";
      finishTurn(id, "follow", text);
      await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: text });
    }
    const pending = observed.attempts.at(-1)!;
    assert.equal(pending.status, kind === "mixed failure" ? "failed" : "idle");
    if (kind === "answer") {
      assert.equal(pending.outboxId, fixture.v14.commands.commands[0].outboxId);
      assert.equal(pending.summary, "Shared result.");
    }
    if (kind === "later command") {
      assert.equal(pending.summary, "Shared result.");
      observed.invalidReport = true;
      observed.commands = [operation("message", "second", { externalThreadId: id })];
      await run("sync-now");
      observed.commands = [];
      observed.invalidReport = false;
      assert.equal(host.storage.database().prepare("SELECT turn FROM tracking").pluck().get(), 2);
    }
    host.storage.database().exec("UPDATE tracking SET commandSeq = NULL; UPDATE reports SET ownershipChecked = 0");
    await reload();
    await cli("sync-now");
    assert.deepEqual(observed.reports.filter(row => row.reportId === pending.reportId), [pending]);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE_/);
  });
}

test("a private steer before first idle also suppresses the failure diagnostic", async t => {
  const { host, id } = await acceptedStart(t);
  const { harness, threads, observed, acceptTurn, requestTurn, failTurn } = host;
  acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER")), "original");
  failTurn(id, "original");
  await harness.behavior.emitThreadEvent("thread.failed", { thread: { ...threads.get(id)!, status: "error" }, error: "Permission denied" });
  assert.equal(observed.reports.at(-1)?.status, "failed");
  assert.equal(observed.reports.at(-1)?.summary, undefined);
});

for (const kind of ["failure", "background", "open PR", "merged PR"] as const) {
  test(`mixed journal keeps the original ${kind} settlement`, async t => {
    const { host, id } = await acceptedStart(t);
    const { cli, run, harness, observed, requestTurn, acceptTurn, failTurn, finishTurn, threads, reload } = host;
    const idle = { ...threads.get(id)!, status: "idle" as const, environmentId: kind === "merged PR" ? "env_shared" : null };
    if (kind === "failure") {
      failTurn(id, "original");
      observed.reportHttpStatus = 503;
      await harness.behavior.emitThreadEvent("thread.failed", { thread: { ...idle, status: "error" }, error: "Failed." });
    } else {
      if (kind.endsWith("PR")) linkPr(harness, idle, "https://github.com/example/test/pull/86");
      const text = kind.endsWith("PR") ? "Opened https://github.com/example/test/pull/86" : "Checking.";
      finishTurn(id, "original", text);
      await harness.behavior.emitThreadEvent("thread.idle", { thread: { ...idle, activeBackgroundAgentCount: 1 }, lastAssistantText: text });
      assert.equal(observed.reports.at(-1)?.status, "running");
    }
    acceptTurn(id, requestTurn(id, plain("PRIVATE")), "manual");
    if (kind === "background" || kind === "merged PR") failTurn(id, "manual");
    else finishTurn(id, "manual", "PRIVATE_TEXT");
    threads.set(id, { ...idle, status: kind === "background" || kind === "merged PR" ? "error" : "idle" });
    if (kind === "failure") {
      observed.invalidReport = true;
      observed.commands = [operation("message", "next", { externalThreadId: id })];
      await run("sync-now");
      observed.commands = [];
      observed.invalidReport = false;
      assert.equal(host.storage.database().prepare("SELECT turn FROM tracking").pluck().get(), 2);
    } else {
      observed.reportHttpStatus = 503;
      if (kind === "merged PR") harness.sdk.stub("plugins.callRpc", () => ({
        env_shared: { outcome: "available", pullRequest: { url: "https://github.com/example/test/pull/86", state: "merged" } },
      }));
      if (kind === "background" || kind === "merged PR") await run("sync-now");
      else await harness.behavior.emitThreadEvent("thread.idle", { thread: idle, lastAssistantText: "PRIVATE_TEXT" });
    }
    const pending = observed.attempts.findLast(row => row.status === (kind === "failure" ? "failed" : kind === "open PR" ? "pr_opened" : kind === "merged PR" ? "done" : "idle"))!;
    assert.ok(pending);
    host.storage.database().exec("UPDATE tracking SET commandSeq = NULL; UPDATE reports SET ownershipChecked = 0");
    const live = await reload();
    if (kind === "open PR") linkPr(live, idle, "https://github.com/example/test/pull/86");
    await cli("sync-now");
    assert.deepEqual(observed.reports.filter(row => row.reportId === pending.reportId), [pending]);
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE/);
  });
}

test("mixed journal settles a still-running start without replaying its queued private completion", async t => {
  const { host, id } = await acceptedStart(t);
  const { observed, cli, requestTurn, acceptTurn, finishTurn, records, threads, harness, reload } = host;
  acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER")), "original");
  const manual = records.at(-1)!;
  finishTurn(id, "original", "PRIVATE_REPLY");
  records.splice(records.indexOf(manual), 1);
  const idle = { ...threads.get(id)!, status: "idle" as const };
  threads.set(id, idle);
  observed.reportHttpStatus = 503;
  await harness.behavior.emitThreadEvent("thread.idle", { thread: idle, lastAssistantText: "PRIVATE_REPLY" });
  assert.equal(observed.attempts.at(-1)?.summary, "PRIVATE_REPLY");
  records.splice(manual.seq - 1, 0, manual);
  asLegacyJournal(host);
  const before = observed.attempts.length;
  await reload();
  await cli("sync-now");
  await cli("sync-now");
  assert.deepEqual(observed.attempts.slice(before).map(row => [row.status, row.summary, row.turnId, row.prUrl]),
    [["idle", undefined, undefined, undefined]]);
});

test("mixed journal preserves an answered turn after another message takes over", async t => {
  const host = await waveHost(t);
  const { observed, cli, harness, requestTurn, acceptTurn, finishTurn, threads, reload, run } = host;
  const id = "thr_existing";
  const interaction = question(id);
  acceptTurn(id, requestTurn(id, plain("PRIVATE_WORK")), "manual");
  finishTurn(id, "manual", "PRIVATE_REPLY");
  acceptTurn(id, requestTurn(id, plain("Choose"), { initiator: "agent" }), interaction.turnId);
  harness.sdk.stub("threads.interactions.list", () => [interaction]);
  harness.sdk.stub("threads.interactions.resolve", () => ({ ...interaction, status: "resolved" }));
  observed.commands = [{ ...fixture.v14.commands.commands[0], taskId: waveStart.taskId, externalThreadId: id,
    interactionResponse: { kind: "user_question", answers: [{ questionId: "branch", text: "release" }] } }];
  await cli("sync-now");
  finishTurn(id, interaction.turnId, "Answered.");
  threads.set(id, { ...threads.get(id)!, status: "idle" });
  observed.reportHttpStatus = 503;
  await harness.behavior.emitThreadEvent("thread.idle", { thread: threads.get(id)!, lastAssistantText: "Answered." });
  const pending = observed.attempts.at(-1)!;
  assert.equal(pending.summary, "Answered.");
  observed.invalidReport = true;
  observed.commands = [operation("message", "next", { externalThreadId: id })];
  await run("sync-now");
  observed.commands = [];
  observed.invalidReport = false;
  assert.equal(host.storage.database().prepare("SELECT turn FROM tracking").pluck().get(), 2);
  host.storage.database().exec("UPDATE tracking SET commandSeq = NULL; UPDATE reports SET ownershipChecked = 0");
  await reload();
  await cli("sync-now");
  assert.deepEqual(observed.reports.filter(row => row.reportId === pending.reportId), [pending]);
  assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE/);
});

test("mixed journal strips a private failure diagnostic and still settles the failed start", async t => {
  const { host, id } = await acceptedStart(t);
  const { observed, cli, requestTurn, acceptTurn, failTurn, records, threads, harness, reload } = host;
  acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER")), "original");
  const manual = records.at(-1)!;
  failTurn(id, "original");
  records.splice(records.indexOf(manual), 1);
  observed.reportHttpStatus = 503;
  await harness.behavior.emitThreadEvent("thread.failed", { thread: { ...threads.get(id)!, status: "error" }, error: "Permission denied" });
  assert.ok(observed.attempts.at(-1)?.summary);
  records.splice(manual.seq - 1, 0, manual);
  asLegacyJournal(host);
  await reload();
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "failed");
  assert.equal(observed.reports.at(-1)?.summary, undefined);
});

test("mixed journal validates queued linked PR revisions even after a prior upgrade", async t => {
  const { host, id } = await acceptedStart(t);
  const { observed, cli, requestTurn, acceptTurn, finishTurn, threads, harness, reload } = host;
  const thread = { ...threads.get(id)!, status: "idle" as const, environmentId: "env_shared" };
  threads.set(id, thread);
  finishTurn(id, "original", "Ready for review.");
  const url = "https://github.com/example/test/pull/123";
  for (const state of ["open", "merged"]) {
    harness.sdk.stub("plugins.callRpc", () => ({ env_shared: { outcome: "available", pullRequest: { url, state } } }));
    observed.reportHttpStatus = 503;
    await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Ready for review." });
  }
  acceptTurn(id, requestTurn(id, plain("PRIVATE_WORK")), "manual");
  finishTurn(id, "manual", "PRIVATE_REPLY");
  host.storage.database().exec("UPDATE reports SET ownershipChecked = 0");
  await reload();
  await cli("sync-now");
  assert.deepEqual(observed.reports.filter(row => row.prUrl === url).map(row => row.prState), ["open", "merged"]);
  assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE/);
});

test("a private steer before first idle preserves a failed completion without a separate error", async t => {
  const { host, id } = await acceptedStart(t);
  const { harness, threads, observed, acceptTurn, requestTurn, failTurn, records } = host;
  acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER")), "original");
  failTurn(id, "original");
  records.splice(-3, 2);
  await harness.behavior.emitThreadEvent("thread.failed", { thread: { ...threads.get(id)!, status: "error" }, error: "Permission denied" });
  assert.equal(observed.reports.at(-1)?.status, "failed");
  assert.equal(observed.reports.at(-1)?.summary, undefined);
});

for (const queued of [false, true]) {
  test(`mixed journal settles after the last shared background update (queued: ${queued})`, async t => {
    const { host, id } = await acceptedStart(t);
    const { observed, cli, requestTurn, acceptTurn, finishTurn, records, threads, harness, reload } = host;
    const idle = { ...threads.get(id)!, status: "idle" as const };
    if (queued) {
      observed.invalidReport = true;
      await harness.behavior.emitThreadEvent("thread.active", { thread: threads.get(id)! });
    }
    finishTurn(id, "original", "Shared progress.");
    await harness.behavior.emitThreadEvent("thread.idle", { thread: { ...idle, activeBackgroundAgentCount: 1 }, lastAssistantText: null });
    host.storage.database().exec("UPDATE tracking SET reconcileSeq = idleSeq");
    acceptTurn(id, requestTurn(id, plain("PRIVATE_INPUT")), "manual");
    finishTurn(id, "manual", "PRIVATE_REPLY");
    const manual = records.findLast(event => event.type === "turn/input/accepted")!;
    acceptTurn(id, requestTurn(id, plain("Continue"), { initiator: "agent" }), "auto");
    finishTurn(id, "auto", "PRIVATE_LATER");
    records.splice(records.indexOf(manual), 1);
    await harness.behavior.emitThreadEvent("thread.idle", {
      thread: { ...idle, activeBackgroundAgentCount: queued ? 0 : 1 }, lastAssistantText: null,
    });
    records.splice(manual.seq - 1, 0, manual);
    threads.set(id, idle);
    observed.invalidReport = false;
    asLegacyJournal(host);
    const before = observed.attempts.length;
    await reload();
    await cli("sync-now");
    const updates = observed.attempts.slice(before);
    assert.equal(updates.at(-1)?.status, "idle");
    assert.equal(updates.at(-1)?.summary, undefined);
    assert.equal(updates.filter(row => row.summary === "Shared progress.").length, Number(queued));
    assert.doesNotMatch(JSON.stringify(updates), /PRIVATE/);
  });
}

test("legacy ownership closes disabled recoveries before the first history check", async t => {
  const host = await failedStart(t);
  const { observed, cli, reload, startTurn, finishTurn, setThread, id } = host;
  host.storage.database().exec("UPDATE tracking SET commandSeq = NULL");
  observed.disabledTargetIds = [project.id];
  await reload();
  await cli("sync-now");
  observed.disabledTargetIds = [];
  startTurn("later", "agent");
  finishTurn(id, "later", "PRIVATE_LATER");
  setThread("idle");
  await cli("sync-now");
  assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE/);
});

for (const queued of [true, false]) {
  test(`legacy ownership reports a missing thread exactly once (queued: ${queued})`, async t => {
    const { host, id } = await acceptedStart(t);
    const { observed, cli, reload, threads } = host;
    if (queued) {
      host.finishTurn(id, "original", "Gone.");
      observed.reportHttpStatus = 503;
      await host.harness.behavior.emitThreadEvent("thread.idle", {
        thread: { ...threads.get(id)!, status: "idle" }, lastAssistantText: "Gone.",
      });
      assert.equal(observed.attempts.at(-1)?.status, "idle");
    }
    asLegacyJournal(host);
    const live = await reload();
    threads.delete(id);
    live.sdk.stub("threads.events.list", () => { throw Object.assign(new Error("Missing"), { code: "thread_not_found" }); });
    await cli("sync-now");
    await cli("sync-now");
    assert.deepEqual(observed.reports.map(row => row.status), ["running", "failed"]);
    assert.equal(host.storage.database().prepare("SELECT status FROM tracking").pluck().get(), "failed");
  });
}

for (const steer of [false, true]) {
  test(`a native answer failure never shares later automation (private steer: ${steer})`, async t => {
    const { observed, cli, harness, requestTurn, acceptTurn, finishTurn, failTurn, exitTurn, threads, reload } = await waveHost(t);
    const id = "thr_existing";
    const interaction = question(id);
    acceptTurn(id, requestTurn(id, plain("BB request")), interaction.turnId);
    harness.sdk.stub("threads.interactions.list", () => [interaction]);
    harness.sdk.stub("threads.interactions.resolve", () => ({ ...interaction, status: "resolved" }));
    observed.commands = [{ ...fixture.v14.commands.commands[0], externalThreadId: id,
      interactionResponse: { kind: "user_question", answers: [{ questionId: "branch", text: "release" }] } }];
    await cli("sync-now");
    observed.commands = [];
    if (steer) {
      acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER")), interaction.turnId);
      exitTurn(id, interaction.turnId);
    } else failTurn(id, interaction.turnId);
    const thread = { ...threads.get(id)!, status: "error" as const };
    threads.set(id, thread);
    await harness.behavior.emitThreadEvent("thread.failed", { thread, error: "Permission denied" });
    assert.equal(observed.reports.at(-1)?.status, "failed");
    if (steer) assert.equal(observed.reports.at(-1)?.summary, undefined);
    const before = observed.attempts.length;
    acceptTurn(id, requestTurn(id, plain("Continue"), { initiator: "agent" }), "later");
    finishTurn(id, "later", "PRIVATE_RESULT");
    threads.set(id, { ...thread, status: "idle" });
    await reload();
    await cli("sync-now");
    assert.equal(observed.attempts.length, before);
  });
}

test("a private steer before first idle cannot hide a preceding shared failure", async t => {
  const { host, id } = await acceptedStart(t);
  const { cli, observed, threads, acceptTurn, requestTurn, failTurn } = host;
  failTurn(id, "original");
  acceptTurn(id, requestTurn(id, plain("PRIVATE_INPUT")), "manual");
  failTurn(id, "manual");
  threads.set(id, { ...threads.get(id)!, status: "error" });
  await host.reload();
  await cli("sync-now");
  assert.equal(observed.reports.at(-1)?.status, "failed");
  assert.equal(observed.reports.at(-1)?.summary, undefined);
});

for (const scenario of ["waiting", "recovering"] as const) {
  test(`legacy ownership keeps the approved follow-up ${scenario} across reload`, async t => {
    const host = await waveHost(t);
    const { observed, cli, harness, requestTurn, acceptTurn, finishTurn, failTurn, threads, reload } = host;
    const id = "thr_existing";
    const thread = { ...threads.get(id)!, status: "idle" as const };
    threads.set(id, thread);
    acceptTurn(id, requestTurn(id, plain("PRIVATE_WORK")), "manual");
    finishTurn(id, "manual", "PRIVATE_TEXT");
    harness.sdk.stub("threads.send", ({ input }: Parameters<Sdk["threads"]["send"]>[0]) => {
      acceptTurn(id, requestTurn(id, input), "follow");
      return { ok: true, delivery: "sent" };
    });
    observed.commands = [operation("message", "first", { externalThreadId: id })];
    await cli("sync-now");
    observed.commands = [];
    if (scenario === "waiting") {
      acceptTurn(id, requestTurn(id, plain("PRIVATE_STEER")), "follow");
      finishTurn(id, "follow", "PRIVATE_MIXED");
      const busy = { ...thread, activeBackgroundAgentCount: 1 };
      threads.set(id, busy);
      await harness.behavior.emitThreadEvent("thread.idle", { thread: busy, lastAssistantText: "PRIVATE_MIXED" });
    } else {
      failTurn(id, "follow");
      await harness.behavior.emitThreadEvent("thread.failed", { thread: { ...thread, status: "error" }, error: "Failed." });
      acceptTurn(id, requestTurn(id, plain("Continue"), { initiator: "agent" }), "recover");
      const active = { ...thread, status: "active" as const };
      threads.set(id, active);
      observed.reportHttpStatus = 503;
      await harness.behavior.emitThreadEvent("thread.active", { thread: active });
      assert.equal(observed.attempts.at(-1)?.recoveredFromFailed, true);
    }
    const before = observed.reports.length;
    host.storage.database().exec("UPDATE tracking SET commandSeq = NULL; UPDATE reports SET ownershipChecked = 0");
    const next = await reload();
    await cli("sync-now");
    if (scenario === "waiting") {
      assert.equal(observed.reports.length, before);
      threads.set(id, thread);
      await next.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: null });
      assert.equal(observed.reports.at(-1)?.status, "idle");
    } else {
      assert.equal(observed.reports.at(-1)?.recoveredFromFailed, true);
      assert.equal(observed.reports.at(-1)?.status, "running");
    }
    assert.doesNotMatch(JSON.stringify(observed.reports), /PRIVATE/);
  });
}

const notGit = () => { throw Object.assign(new Error("Folder"), { code: "not_git_repo" }); };
const worktreeSummary = "A Git checkout is required to use a Git worktree.";

for (const [name, git, options, expected] of [
  ["folder default", false, undefined, { type: "project-default" }],
  ["folder checkout", false, { workspaceMode: "checkout" },
    { type: "host", hostId: hostTest.id, workspace: { type: "unmanaged", path: project.sources[0].path } }],
  ["Git worktree", true, { workspaceMode: "worktree" },
    { type: "host", hostId: hostTest.id, workspace: { type: "managed-worktree", baseBranch: { kind: "default" } } }],
] as const) {
  test("workspace start preserves " + name, async t => {
    const { observed, harness, cli } = await waveHost(t);
    if (!git) harness.sdk.stub("projects.branches", notGit);
    observed.commands = [operation("start", "start", { options })];
    await cli("sync-now");
    const calls = harness.inspection.sdk.callsTo("threads.spawn");
    assert.equal(calls.length, 1);
    assert.deepEqual((calls[0][0] as Parameters<Sdk["threads"]["spawn"]>[0]).environment, expected);
  });
}

test("workspace start refuses incompatible requests before spawn or fork and names the exact option", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  observed.startFailure = observed.paginateTools = observed.wave1 = true;
  const host = fake(t, fetcher);
  const { harness, threads } = host;
  const personal = { ...project, kind: "personal", id: "personal", sources: [] };
  harness.sdk.stub("projects.list", () => [project, personal]);
  await connect(host);
  const forkFrom = { externalThreadId: "thr_existing" };
  threads.set("thr_existing", { ...threads.get("thr_existing")!, providerId: "source-provider" });
  const invalid = "A Git worktree is required to use a base branch.";
  const mismatch = "Choose the personal project and personal workspace together.";
  const check = async (key: string, options: object, code: string, summary: string, targetId = project.id) => {
    observed.commands = [operation("start", key, { options, targetId })];
    await host.cli("sync-now");
    const report = observed.reports.find(row => row.outboxId === key);
    assert.equal(report?.status, "failed", key);
    assert.equal(report?.summary, summary, key);
    assert.equal(report?.startFailureCode, code, key);
  };
  await check("checkout", { workspaceMode: "checkout", baseBranch: "main" }, "invalid_workspace", invalid);
  await check("wrong-project", { workspaceMode: "personal" }, "invalid_workspace", mismatch);
  await check("wrong-mode", {}, "invalid_workspace", mismatch, personal.id);
  await check("personal-branch", { workspaceMode: "personal", baseBranch: "main" }, "invalid_workspace", invalid, personal.id);
  await check("host", { hostId: "missing" }, "invalid_host", "The project has no checkout on that host.");
  await check("personal-host", { workspaceMode: "personal", hostId: "missing" },
    "invalid_host", "Choose a host enrolled in BB.", personal.id);
  await check("provider", { forkFrom, providerId: "other" }, "invalid_run_option", "BB forks must use the source thread's provider.");
  harness.sdk.stub("projects.branches", notGit);
  await check("isolation", { workspaceMode: "worktree" }, "worktree_requires_git", worktreeSummary);
  await check("folder-fork", { workspaceMode: "worktree", forkFrom }, "worktree_requires_git", worktreeSummary);
  await check("branch", { baseBranch: "main" }, "branch_requires_git", "A Git checkout is required to use a base branch.");
  assert.equal(harness.inspection.sdk.callsTo("threads.spawn").length, 0);
  assert.equal(harness.inspection.sdk.callsTo("threads.fork").length, 0);
  harness.sdk.stub("threads.fork", () => {
    const fork = { ...threads.get("thr_existing")!, id: "thr_folder_fork", originPluginId: "bb-plugin-context-runner" };
    threads.set(fork.id, fork);
    return fork;
  });
  observed.commands = [operation("start", "inherit", { options: { forkFrom } })];
  await host.cli("sync-now");
  const forks = harness.inspection.sdk.callsTo("threads.fork");
  assert.equal(forks.length, 1);
  assert.ok(!Object.hasOwn(forks[0][0] as object, "environment"));
  assert.equal(observed.reports.at(-1)?.externalThreadId, "thr_folder_fork");
});

test("workspace sync uses the default local source per host, then the first, without listing branches", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.workspace = true;
  observed.disabledTargetIds = [];
  const sources = [
    { ...project.sources[0], path: "/private/other", isDefault: false },
    { ...project.sources[0], path: "/private/default" },
    { ...project.sources[0], path: "/private/first", hostId: "remote", isDefault: false },
    { ...project.sources[0], path: "/private/last", hostId: "remote", isDefault: false },
  ];
  const host = fake(t, fetcher, { hostRpc: ({ hostId }) => ({ git: hostId === hostTest.id }) });
  const { harness } = host;
  harness.sdk.stub("projects.list", () => [{ ...project, sources }]);
  harness.sdk.stub("hosts.list", () => [hostTest, { ...hostTest, id: "remote" }]);
  await connect(host);
  await host.cli("sync-now");
  assert.deepEqual(harness.inspection.experimental_hostRpcCalls.map(({ method, hostId, input }) => [method, hostId, input]), [
    ["gitSupport", hostTest.id, { path: "/private/default" }], ["gitSupport", "remote", { path: "/private/first" }],
  ]);
  assert.equal(harness.inspection.sdk.callsTo("projects.branches").length, 0);
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, [{ id: project.id, name: project.name, workspace: {
    kind: "standard", defaultHostId: hostTest.id, sources: [{ hostId: hostTest.id, git: true }, { hostId: "remote", git: false }],
  } }]);
  assert.doesNotMatch(JSON.stringify([observed.syncs, observed.policyChecks]), /\/private\/|github\.com/);
});

test("a remote grant cannot cover a second non-Git source on the same host", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher, { hostRpc: ({ input }) => ({ git: (input as { path: string }).path === project.sources[0].path }) });
  host.harness.sdk.stub("projects.list", () => [{ ...project, sources: [
    ...project.sources, { ...project.sources[0], id: "folder", isDefault: false, path: "/private/folder" },
  ] }]);
  await connect(host);
  await host.cli("config", "--allowed-repos", project.gitRemoteUrl);
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, []);
});

test("workspace fallback handles older hosts and checkout states without sharing Git diagnostics", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.workspace = true;
  observed.disabledTargetIds = [];
  const results = { folder: "unknown", branch: true, detached: true, unborn: true, base: true, error: false, ambiguous: "unknown" };
  const ids = Object.keys(results);
  const host = fake(t, fetcher, { hostRpc: ({ hostId }) => {
    if (hostId === "base") return { git: "unknown" };
    throw new Error("Unsupported method: PRIVATE_STDERR /code/repo");
  } });
  const { harness } = host;
  harness.sdk.stub("projects.list", () => [{ ...project,
    sources: ids.map(hostId => ({ ...project.sources[0], hostId, isDefault: hostId === "folder" })) }]);
  harness.sdk.stub("hosts.list", () => ids.map(id => ({ ...hostTest, id })));
  harness.sdk.stub("projects.branches", ({ hostId }: { hostId: string }) => {
    if (hostId === "error") return notGit();
    if (hostId === "base") return { defaultWorktreeBaseBranch: "main" };
    if (hostId === "ambiguous") return { checkout: { kind: "unknown", reason: "PRIVATE_STDERR /code/repo" } };
    if (hostId === "folder") return {
      checkout: { kind: "unknown", reason: "Path is not a Git repository" }, defaultWorktreeBaseBranch: null,
    };
    return { checkout: { kind: hostId }, defaultWorktreeBaseBranch: null };
  });
  await connect(host);
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, [{ id: project.id, name: project.name, workspace: {
    kind: "standard", defaultHostId: "folder", sources: Object.entries(results).map(([hostId, git]) => ({ hostId, git })),
  } }]);
  assert.doesNotMatch(JSON.stringify([observed.syncs, observed.policyChecks]), /PRIVATE_STDERR|\/code\/repo|github\.com|not a Git repository/);
  harness.sdk.stub("projects.branches", () => ({ checkout: { kind: "branch" } }));
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, [{ id: project.id, name: project.name, workspace: {
    kind: "standard", defaultHostId: "folder", sources: ids.map(hostId => ({ hostId, git: hostId !== "error" })),
  } }]);
});

test("an expired workspace deadline retries both aborted and unstarted probes on the next sync", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.workspace = true;
  const deadline = new AbortController();
  const timeout = AbortSignal.timeout.bind(AbortSignal);
  t.mock.method(AbortSignal, "timeout", (ms: number) => ms === 4_000 && !deadline.signal.aborted ? deadline.signal : timeout(ms));
  const host = fake(t, fetcher, { hostRpc: () => {
    if (!deadline.signal.aborted) deadline.abort();
    return { git: true };
  } });
  const ids = Array.from({ length: 10 }, (_, i) => "host_" + i);
  host.harness.sdk.stub("hosts.list", () => ids.map(id => ({ ...hostTest, id })));
  host.harness.sdk.stub("projects.list", () => [{ ...project,
    sources: ids.map(hostId => ({ ...project.sources[0], hostId, isDefault: false })) }]);
  await connect(host);
  await host.cli("sync-now");
  const expected = (git: boolean | string) => [{ id: project.id, name: project.name, workspace: {
    kind: "standard", defaultHostId: ids[0], sources: ids.map(hostId => ({ hostId, git })),
  } }];
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, expected("unknown"));
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, expected(true));
  assert.equal(host.harness.inspection.sdk.callsTo("projects.branches").length, 0);
});

test("workspace inventory caches only definite results for five minutes and refreshes changed sources", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  observed.workspace = observed.wave1 = true;
  const { harness, cli, finish } = fake(t, fetcher);
  const now = Date.now();
  const clock = t.mock.method(Date, "now", () => now);
  const hosts = ["folder", "git", "timeout", "error", "missing", "offline"];
  const sources = [...hosts, "git", "unregistered"].map((hostId, index) =>
    ({ ...project.sources[0], hostId, isDefault: index === 1 }));
  const personal = { ...project, id: "personal", kind: "personal", sources: [] };
  harness.sdk.stub("projects.list", () => [{ ...project, sources }, personal]);
  harness.sdk.stub("hosts.list", () => hosts.map(id => ({ ...hostTest, id, status: id === "offline" ? "disconnected" : "connected" })));
  harness.sdk.stub("projects.branches", ({ hostId }: { hostId: string }) => {
    if (hostId === "folder") return notGit();
    if (hostId === "git") return { defaultWorktreeBaseBranch: "main" };
    if (hostId === "missing") return { defaultWorktreeBaseBranch: null };
    throw Object.assign(new Error("Unavailable"), { code: hostId === "timeout" ? "command_timeout" : "other" });
  });
  await connect({ cli, finish });
  await cli("sync-now");
  const expected = [{ id: project.id, name: project.name, workspace: { kind: "standard", defaultHostId: "git",
    sources: hosts.map(hostId => ({ hostId, git: hostId === "git" ? true : hostId === "folder" ? false : "unknown" })) } },
    { id: personal.id, name: personal.name, workspace: { kind: "personal" } }];
  assert.deepEqual(observed.policyChecks.at(-1)?.workspaces, expected);
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, expected);
  const calls = () => harness.inspection.sdk.callsTo("projects.branches").length;
  assert.equal(calls(), 5);
  await cli("sync-now");
  assert.equal(calls(), 8);
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, expected);
  assert.ok(!(await harness.behavior.callRpc("status", {}) as RunnerStatus).advertisedTargets.some(row => "workspace" in row));
  clock.mock.mockImplementation(() => now + 299_999);
  await cli("sync-now");
  assert.equal(calls(), 11);
  clock.mock.mockImplementation(() => now + 300_000);
  await cli("sync-now");
  assert.equal(calls(), 16);
  sources[1].isDefault = false;
  sources[0].path = "/moved";
  await cli("sync-now");
  assert.equal(calls(), 21);
  assert.equal((observed.syncs.at(-1)?.workspaces as typeof expected)[0].workspace.defaultHostId, "folder");
});

test("workspace start rechecks cached Git support live and replays the failure after reload", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.workspace = observed.startFailure = true;
  observed.disabledTargetIds = [];
  const host = fake(t, fetcher);
  host.harness.sdk.stub("hosts.list", () => [hostTest]);
  await connect(host);
  await host.cli("sync-now");
  const command = operation("start", "folder", { options: { workspaceMode: "worktree" } });
  host.harness.sdk.stub("projects.branches", notGit);
  observed.commands = [command];
  observed.reportHttpStatus = 503;
  await host.run("sync-now");
  assert.equal(observed.attempts.at(-1)?.startFailureCode, "worktree_requires_git");
  assert.equal(host.harness.inspection.sdk.callsTo("threads.spawn").length, 0);
  assert.equal(host.storage.database().prepare("SELECT startFailureCode FROM claims").pluck().get(), "worktree_requires_git");
  const next = await host.reload();
  observed.commands = [];
  await host.cli("sync-now");
  assert.equal(observed.reports.at(-1)?.startFailureCode, "worktree_requires_git");
  observed.commands = [{ ...command, outboxId: "alias" }];
  await host.cli("sync-now");
  assert.equal(observed.reports.at(-1)?.outboxId, "alias");
  assert.equal(observed.reports.at(-1)?.startFailureCode, "worktree_requires_git");
  assert.equal(next.inspection.sdk.callsTo("threads.spawn").length, 0);
});

for (const advertised of [false, true]) {
  test("workspace negotiation keeps strict servers compatible " + (advertised ? "after schema drift" : "without extensions"), async t => {
    const { observed, fetcher } = await contextMock(t);
    observed.workspace = observed.startFailure = advertised;
    observed.rejectWorkspace = observed.rejectStartFailure = true;
    const host = fake(t, fetcher);
    host.harness.sdk.stub("hosts.list", () => [hostTest]);
    host.harness.sdk.stub("projects.branches", notGit);
    await connect(host);
    observed.syncs.length = 0;
    observed.commands = [operation("start", "folder", { options: { workspaceMode: "worktree" } })];
    await host.cli("sync-now");
    assert.equal(observed.syncs.length, advertised ? 2 : 1);
    if (advertised) assert.deepEqual(observed.syncs[0].workspaces, [{ ...fixture.sync.workspaces[0],
      workspace: { kind: "standard", defaultHostId: hostTest.id, sources: [{ hostId: hostTest.id, git: false }] } }]);
    assert.deepEqual(observed.syncs.at(-1)?.workspaces, fixture.sync.workspaces);
    assert.equal(observed.syncs.at(-1)?.runnerVersion, "1.6.12");
    assert.equal(observed.attempts.length, advertised ? 2 : 1);
    assert.equal(observed.reports[0].summary, worktreeSummary);
    assert.ok(!("startFailureCode" in observed.reports[0]));
    assert.equal(host.harness.inspection.sdk.callsTo("threads.spawn").length, 0);
  });
}

test("workspace negotiation strips both extensions when a session expires during sync", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  observed.replaceSession = true;
  await connect(host);
  observed.syncs.length = 0;
  observed.workspace = observed.startFailure = true;
  host.harness.sdk.stub("projects.branches", notGit);
  observed.commands = [operation("start", "folder", { options: { workspaceMode: "worktree" } })];
  await host.cli("sync-now");
  assert.equal(observed.syncs.length, 2);
  assert.deepEqual(observed.syncs[1].workspaces, fixture.sync.workspaces);
  assert.equal(observed.attempts.length, 1);
  assert.equal(observed.reports[0].summary, worktreeSummary);
  assert.ok(!("startFailureCode" in observed.reports[0]));
});

for (const [label, options] of [
  ["worktree with named base", { hostId: "remote", workspaceMode: "worktree", baseBranch: "develop" }],
  ["worktree", { hostId: "remote", workspaceMode: "worktree" }],
  ["named base", { hostId: "remote", baseBranch: "develop" }],
  ["automatic workspace", {}],
] as const) {
  test("an inconclusive checkout defers and replays exactly once for " + label, async t => {
    const { observed, fetcher } = await contextMock(t);
    observed.workspace = observed.startFailure = observed.supportsRunOptions = true;
    observed.disabledTargetIds = [];
    let git: boolean | "unknown" = true;
    let now = Date.now();
    t.mock.method(Date, "now", () => now);
    const host = fake(t, fetcher, { hostRpc: ({ hostId }) => ({ git: hostId === "remote" ? git : false }) });
    const { sdk, inspection } = host.harness;
    sdk.stub("hosts.list", () => [hostTest, { ...hostTest, id: "remote" }]);
    sdk.stub("projects.list", () => [{ ...project, sources: [
      { ...project.sources[0], isDefault: false }, { ...project.sources[0], hostId: "remote", isDefault: true },
    ] }]);
    sdk.stub("projects.branches", () => ({ checkout: { kind: "unknown", reason: "Path is not a git repository" } }));
    await connect(host);
    await host.cli("sync-now");
    observed.commands = [operation("start", "approved", { options })];
    git = "unknown";
    const failed = await host.run("sync-now");
    assert.notEqual(failed.exitCode, 0);
    assert.match(failed.stderr ?? "", /could not confirm whether the checkout uses Git/);
    assert.equal(host.fixtureState.spawnCount, 0);
    assert.deepEqual(observed.attempts, []);
    assert.deepEqual(host.storage.database().prepare("SELECT status, startFailureCode, retryAllowed, spawnRequested FROM claims").all(),
      [{ status: null, startFailureCode: null, retryAllowed: 1, spawnRequested: 0 }]);
    now += 300_000;
    git = true;
    await host.cli("sync-now");
    await host.cli("sync-now");
    const calls = inspection.sdk.callsTo("threads.spawn");
    assert.equal(calls.length, 1);
    assert.deepEqual((calls[0][0] as Parameters<Sdk["threads"]["spawn"]>[0]).environment, {
      type: "host", hostId: "remote", workspace: { type: "managed-worktree",
        baseBranch: "baseBranch" in options ? { kind: "named", name: "develop" } : { kind: "default" } },
    });
    assert.equal(observed.reports.at(-1)?.status, "running");
    assert.doesNotMatch(JSON.stringify([failed, observed.policyChecks, observed.syncs, observed.attempts]),
      /not a git repository|\/code\/repo|example\/test\.git/);
  });
}

for (const personal of [false, true]) {
  test("host discovery distinguishes a timeout from removal for " + (personal ? "personal" : "project") + " starts", async t => {
    const { observed, fetcher } = await contextMock(t);
    observed.workspace = observed.supportsRunOptions = observed.startFailure = observed.wave1 = true;
    observed.disabledTargetIds = [];
    const host = fake(t, fetcher, { hostRpc: () => ({ git: true }) });
    const { sdk, inspection } = host.harness;
    const privateProject = { ...project, id: "personal", kind: "personal", sources: [] };
    sdk.stub("projects.list", () => [project, privateProject]);
    let discovery: "healthy" | "timeout" | "removed" = "healthy";
    sdk.stub("hosts.list", () => {
      if (discovery === "timeout") throw Object.assign(new Error("PRIVATE_STDERR"), { code: "command_timeout" });
      return discovery === "removed" ? [] : [hostTest];
    });
    await connect(host);
    const inventory = () => {
      const { runOptions, workspaces } = observed.syncs.at(-1)!;
      return { options: runOptions as object, workspace: (workspaces as { workspace: object }[])[0].workspace };
    };
    await host.cli("sync-now");
    const healthy = inventory();
    assert.deepEqual(healthy.workspace, { kind: "standard", defaultHostId: hostTest.id, sources: [{ hostId: hostTest.id, git: true }] });
    assert.deepEqual(Reflect.get(healthy.options, "hosts"), [{ id: hostTest.id, name: hostTest.name, online: true }]);
    const request = { targetId: personal ? privateProject.id : project.id,
      options: { hostId: hostTest.id, workspaceMode: personal ? "personal" : "worktree" } };
    discovery = "timeout";
    observed.commands = [operation("start", "approved", request)];
    const failed = await host.run("sync-now");
    assert.notEqual(failed.exitCode, 0);
    assert.match(failed.stderr ?? "", /could not confirm enrolled hosts/);
    assert.equal(Object.hasOwn(inventory().options, "hosts"), false);
    assert.deepEqual(inventory().workspace, { kind: "standard", defaultHostId: hostTest.id });
    assert.deepEqual(observed.attempts, []);
    assert.equal(host.fixtureState.spawnCount, 0);
    assert.equal(host.storage.database().prepare("SELECT retryAllowed FROM claims").pluck().get(), 1);
    discovery = "healthy";
    await host.cli("sync-now");
    assert.deepEqual(inventory(), healthy);
    assert.equal(inspection.experimental_hostRpcCalls.length, personal ? 1 : 2);
    await host.cli("sync-now");
    assert.equal(host.fixtureState.spawnCount, 1);
    discovery = "removed";
    observed.commands = [operation("start", "removed", { ...request, taskId: "other" })];
    await host.cli("sync-now");
    assert.deepEqual(Reflect.get(inventory().options, "hosts"), []);
    assert.deepEqual(inventory().workspace, { kind: "standard", sources: [] });
    assert.equal(observed.reports.at(-1)?.startFailureCode, "invalid_host");
    assert.equal(host.fixtureState.spawnCount, 1);
  });
}

test("healthy policy traffic cannot mask failed claims past ten minutes and recovery leases once", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  let failing = false;
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const host = fake(t, (url, init) => {
    if (failing && typeof init?.body === "string") {
      const params = JSON.parse(init.body).params;
      if (params?.name === "coding_runner_sync" && params.arguments.claimLimit > 0) {
        return Promise.resolve(new Response("PRIVATE_STDERR /code/repo", { status: 504 }));
      }
    }
    return fetcher(url, init);
  });
  await connect(host);
  await host.cli("sync-now");
  const initial = JSON.parse(await host.cli("status"));
  assert.ok(initial.lastSync);
  const successes = observed.syncs.length;
  failing = true;
  observed.commands = [waveStart];
  for (const elapsed of [1, 660_000, 600_000]) {
    now += elapsed;
    const policies = observed.policyChecks.length;
    const failed = await host.run("sync-now");
    assert.notEqual(failed.exitCode, 0);
    assert.equal(observed.policyChecks.length, policies + 1);
    assert.equal(observed.policyChecks.at(-1)?.claimLimit, 0);
    assert.equal(observed.syncs.length, successes);
    const status = JSON.parse(await host.cli("status"));
    assert.equal(status.lastError, "Context MCP request failed (HTTP 504).");
    assert.equal(status.lastSync, initial.lastSync);
    assert.doesNotMatch(JSON.stringify([status, failed]), /PRIVATE_STDERR|\/code\//);
  }
  assert.equal(host.fixtureState.spawnCount, 0);
  failing = false;
  await host.cli("sync-now");
  assert.equal(observed.syncs.length, successes + 1);
  const recovered = JSON.parse(await host.cli("status"));
  assert.equal(recovered.lastError, null);
  assert.ok(recovered.lastSync > initial.lastSync);
  observed.commands = [];
  await host.cli("sync-now");
  assert.equal(host.fixtureState.spawnCount, 1);
  assert.equal(observed.reports.length, 1);
});

test("inventory completeness: remoteGood -> remoteUnknown -> remoteRestored preserves authorization boundaries", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.workspace = observed.completeness = observed.wave1 = observed.supportsRunOptions = true;
  observed.disabledTargetIds = [];
  let git: boolean | "unknown" = true;
  const host = fake(t, fetcher, { hostRpc: () => ({ git }) });
  host.harness.sdk.stub("projects.branches", () => ({ checkout: { kind: "unknown", reason: "PRIVATE_STDERR" } }));
  await host.cli("config", "--allowed-repos", project.gitRemoteUrl);
  await connect(host);
  await host.cli("sync-now");
  const verified = [{ id: project.id, name: project.name, workspace: { kind: "standard",
    defaultHostId: hostTest.id, sources: [{ hostId: hostTest.id, git: true }] } }];
  function check(workspaces: object[], uncertainTargetIds?: string[]) {
    for (const payload of [observed.policyChecks.at(-1)!, observed.syncs.at(-1)!]) {
      assert.deepEqual(payload.workspaces, workspaces);
      assert.deepEqual(payload.uncertainTargetIds, uncertainTargetIds);
      assert.doesNotMatch(JSON.stringify(payload), /PRIVATE_STDERR|\/code\/repo|example\/test\.git/);
    }
  }
  check(verified);
  git = "unknown";
  await host.cli("sync-now");
  check([], [project.id]);
  assert.deepEqual(observed.syncs.at(-1)?.openThreads, []);
  observed.commands = [operation("start", "remote", { options: { workspaceMode: "worktree" } })];
  const stale = await host.run("sync-now");
  assert.match(stale.stderr!, /outside the runner's current targets/);
  check([], [project.id]);
  assert.equal(host.fixtureState.spawnCount, 0);
  assert.deepEqual(observed.attempts, []);
  git = true;
  await host.cli("sync-now");
  check(verified);
  await host.cli("sync-now");
  assert.equal(host.fixtureState.spawnCount, 1);
  observed.commands = [];
  git = false;
  await host.cli("sync-now");
  check([]);
  git = "unknown";
  await host.cli("config", "--allowed-repos", "proj_other");
  await host.cli("sync-now");
  check([]);
});

test("inventory completeness: remote grants sort uncertain IDs and let a confirmed non-Git source win", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.completeness = true;
  const host = fake(t, fetcher, { hostRpc: ({ input }) => ({
    git: (input as { path: string }).path === "/private/folder" ? false : "unknown",
  }) });
  host.harness.sdk.stub("projects.branches", () => ({}));
  host.harness.sdk.stub("projects.list", () => [
    { ...project, id: "z" }, { ...project, id: "a" }, project,
    { ...project, id: "changed", gitRemoteUrl: "https://example.org/other.git" },
    { ...project, id: "mixed", sources: [...project.sources,
      { ...project.sources[0], id: "folder", isDefault: false, path: "/private/folder" }] },
  ]);
  await host.cli("config", "--allowed-repos", [project.gitRemoteUrl, project.id].join(","));
  await connect(host);
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.uncertainTargetIds, ["a", "z"]);
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, [{ id: project.id, name: project.name }]);
});

test("inventory completeness: legacy sync holds a previously advertised grant across reload until verified", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  let git: boolean | "unknown" = true;
  const host = fake(t, fetcher, { hostRpc: () => ({ git }) });
  await host.cli("config", "--allowed-repos", project.gitRemoteUrl);
  await connect(host);
  await host.cli("sync-now");
  const counts = [observed.policyChecks.length, observed.syncs.length];
  const next = await host.reload();
  next.sdk.stub("projects.branches", () => ({}));
  git = "unknown";
  const deferred = await host.run("sync-now");
  assert.match(deferred.stderr!, /could not verify all shared projects/);
  assert.deepEqual([observed.policyChecks.length, observed.syncs.length], counts);
  git = true;
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, [{ id: project.id, name: project.name }]);
  git = false;
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, []);
  git = "unknown";
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, []);
  assert.ok([...observed.policyChecks, ...observed.syncs].every(row => !("uncertainTargetIds" in row)));
});

for (const completeness of [true, false]) {
  test("inventory completeness: host 33 survives the wire limit on " + (completeness ? "current" : "legacy") + " servers", async t => {
    const { observed, fetcher } = await contextMock(t);
    observed.workspace = observed.wave1 = observed.supportsRunOptions = true;
    observed.completeness = completeness;
    observed.disabledTargetIds = [];
    const host = fake(t, fetcher, { hostRpc: () => ({ git: true }) });
    const others = Array.from({ length: 32 }, (_, i) => ({ ...hostTest, id: "other" + i }));
    let crowded = false;
    host.harness.sdk.stub("hosts.list", () => crowded ? [...others, hostTest] : [hostTest]);
    await connect(host);
    await host.cli("sync-now");
    crowded = true;
    observed.commands = [operation("start", "crowded", { options: { hostId: hostTest.id, workspaceMode: "worktree" } })];
    await host.cli("sync-now");
    await host.cli("sync-now");
    assert.equal(host.fixtureState.spawnCount, 1);
    const last = observed.syncs.at(-1)!;
    assert.equal(last.openThreads, undefined);
    const options = last.runOptions as import("../src/protocol.ts").RunOptions;
    assert.equal(options.hostsTruncated, completeness ? true : undefined);
    assert.equal(options.hosts?.length, completeness ? 32 : undefined);
    assert.deepEqual(options.hosts?.[0], completeness ? wireHost : undefined);
    assert.ok(!("allHosts" in options));
    assert.deepEqual(last.workspaces, [{ id: project.id, name: project.name, workspace: { kind: "standard",
      defaultHostId: hostTest.id, sources: [{ hostId: hostTest.id, git: true }] } }]);
    crowded = false;
    observed.commands = [];
    await host.cli("sync-now");
    const recovered = observed.syncs.at(-1)!.runOptions as typeof options;
    assert.deepEqual(recovered.hosts, [wireHost]);
    assert.ok(!("hostsTruncated" in recovered));
  });
}

test("inventory completeness: overflow across 33 project hosts preserves off-page sources and dispatch", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.workspace = observed.completeness = observed.supportsRunOptions = true;
  observed.disabledTargetIds = [];
  const host = fake(t, fetcher, { hostRpc: () => ({ git: true }) });
  const machines = [...Array.from({ length: 32 }, (_, i) => ({ ...hostTest, id: "other" + i })), hostTest];
  const sources = machines.map(({ id }) => ({ ...project.sources[0], hostId: id, isDefault: id === hostTest.id }));
  host.harness.sdk.stub("hosts.list", () => machines);
  host.harness.sdk.stub("projects.list", () => [
    ...sources.slice(0, 32).map(source => ({ ...project, id: "project_" + source.hostId, sources: [source] })),
    project, { ...project, id: "many", sources },
  ]);
  await connect(host);
  await host.cli("sync-now");
  observed.commands = [operation("start", "overflow", { options: { hostId: hostTest.id, workspaceMode: "worktree" } })];
  await host.cli("sync-now");
  for (const payload of [observed.policyChecks.at(-1)!, observed.syncs.at(-1)!]) {
    const options = payload.runOptions as import("../src/protocol.ts").RunOptions;
    assert.equal(options.hostsTruncated, true);
    assert.equal(options.hosts?.length, 32);
    assert.ok(!options.hosts?.some(host => host.id === hostTest.id));
    const rows = payload.workspaces as import("../src/protocol.ts").Workspace[];
    assert.deepEqual(rows[32].workspace, { kind: "standard", defaultHostId: hostTest.id,
      sources: [{ hostId: hostTest.id, git: true }] });
    assert.deepEqual(rows[33].workspace, { kind: "standard", defaultHostId: hostTest.id });
  }
  assert.equal(host.fixtureState.spawnCount, 1);
});

test("inventory completeness: default host timeout and offline retry, confirmed removal refuses", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.workspace = observed.completeness = observed.supportsRunOptions = observed.startFailure = true;
  observed.disabledTargetIds = [];
  const host = fake(t, fetcher, { hostRpc: () => ({ git: true }) });
  let state = "connected";
  host.harness.sdk.stub("hosts.list", () => {
    if (state === "timeout") throw Object.assign(new Error("PRIVATE_STDERR"), { code: "command_timeout" });
    if (state === "removed") return [{ ...hostTest, lifecycle: { phase: "destroyed" } }];
    return [{ ...hostTest, status: state }];
  });
  await connect(host);
  await host.cli("sync-now");
  observed.commands = [operation("start", "default", { options: { workspaceMode: "worktree" } })];
  for (const [next, reason] of [["timeout", /could not confirm enrolled hosts/], ["disconnected", /selected host is offline/]] as const) {
    state = next;
    const result = await host.run("sync-now");
    assert.match(result.stderr!, reason);
    assert.equal(host.fixtureState.spawnCount, 0);
    assert.deepEqual(observed.attempts, []);
    assert.equal(host.storage.database().prepare("SELECT retryAllowed FROM claims").pluck().get(), 1);
    const options = observed.syncs.at(-1)!.runOptions as import("../src/protocol.ts").RunOptions;
    assert.deepEqual(options.hosts, state === "timeout" ? undefined : [{ ...wireHost, online: false }]);
  }
  state = "connected";
  await host.cli("sync-now");
  await host.cli("sync-now");
  assert.equal(host.fixtureState.spawnCount, 1);
  state = "removed";
  observed.commands = [operation("start", "removed-default", { taskId: "removed", options: { workspaceMode: "worktree" } })];
  await host.cli("sync-now");
  for (const payload of [observed.policyChecks.at(-1)!, observed.syncs.at(-1)!]) {
    const options = payload.runOptions as import("../src/protocol.ts").RunOptions;
    assert.deepEqual(options.hosts, []);
    assert.ok(!("hostsTruncated" in options));
    assert.deepEqual(payload.workspaces, [{ id: project.id, name: project.name, workspace: { kind: "standard", sources: [] } }]);
  }
  assert.equal(observed.reports.at(-1)?.startFailureCode, "invalid_host");
  assert.equal(observed.reports.at(-1)?.summary, "That host is no longer available.");
  assert.equal(host.fixtureState.spawnCount, 1);
});

test("inventory completeness: a full target window keeps prior grants across reordering and remote recovery", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.completeness = true;
  let git: boolean | "unknown" = true;
  const host = fake(t, fetcher, { hostRpc: () => ({ git }) });
  const other = Array.from({ length: 100 }, (_, i) => ({ ...project, id: "other" + i }));
  let projects = [project, ...other];
  host.harness.sdk.stub("projects.list", () => projects);
  host.harness.sdk.stub("projects.branches", () => ({}));
  await host.cli("config", "--allowed-repos", [project.gitRemoteUrl, ...other.map(p => p.id)].join(","));
  await connect(host);
  const ids = () => (observed.syncs.at(-1)!.workspaces as { id: string }[]).map(row => row.id).sort();
  await host.cli("sync-now");
  const initial = ids();
  assert.equal(initial.length, 100);
  assert.ok(initial.includes(project.id));
  projects = [...other, project];
  await host.cli("sync-now");
  assert.deepEqual(ids(), initial);
  git = "unknown";
  await host.cli("sync-now");
  assert.deepEqual(ids(), initial.filter(id => id !== project.id));
  assert.deepEqual(observed.syncs.at(-1)?.uncertainTargetIds, [project.id]);
  git = true;
  await host.cli("sync-now");
  assert.deepEqual(ids(), initial);
});

test("remote grant host removal filters destroyed sources before probing, even with 33 enrolled hosts", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.workspace = observed.completeness = observed.supportsRunOptions = true;
  observed.disabledTargetIds = [];
  const gone = { ...hostTest, id: "gone", lifecycle: { phase: "destroyed" } };
  const deadSource = { ...project.sources[0], id: "dead", hostId: gone.id, isDefault: false };
  const probed: string[] = [];
  const host = fake(t, fetcher, { hostRpc: ({ hostId }) => {
    probed.push(String(hostId));
    return { git: hostId === hostTest.id ? true : "unknown" };
  } });
  const { sdk } = host.harness;
  sdk.stub("projects.list", () => [{ ...project, sources: [deadSource, ...project.sources] }]);
  sdk.stub("projects.branches", () => ({}));
  sdk.stub("hosts.list", () => [gone, hostTest]);
  await host.cli("config", "--allowed-repos", project.gitRemoteUrl);
  await connect(host);
  await host.cli("sync-now");
  const healthy = [{ id: project.id, name: project.name, workspace: { kind: "standard",
    defaultHostId: hostTest.id, sources: [{ hostId: hostTest.id, git: true }] } }];
  for (const payload of [observed.policyChecks.at(-1)!, observed.syncs.at(-1)!]) {
    assert.deepEqual(payload.workspaces, healthy);
    assert.equal(payload.uncertainTargetIds, undefined);
    assert.deepEqual((payload.runOptions as import("../src/protocol.ts").RunOptions).hosts, [wireHost]);
  }
  sdk.stub("hosts.list", () => [gone, ...Array.from({ length: 32 }, (_, i) => ({ ...hostTest, id: "other" + i })), hostTest]);
  observed.commands = [operation("start", "remaining", { options: { hostId: hostTest.id, workspaceMode: "worktree" } })];
  await host.cli("sync-now");
  observed.commands = [];
  assert.equal(host.fixtureState.spawnCount, 1);
  const crowded = observed.syncs.at(-1)!;
  assert.deepEqual(crowded.workspaces, healthy);
  const options = crowded.runOptions as import("../src/protocol.ts").RunOptions;
  assert.equal(options.hostsTruncated, true);
  assert.equal(options.hosts?.length, 32);
  assert.ok(options.hosts?.some(host => host.id === hostTest.id));
  assert.deepEqual(new Set(probed), new Set([hostTest.id]));

  sdk.stub("hosts.list", () => { throw new Error("host discovery timed out"); });
  await host.cli("sync-now");
  assert.ok(probed.includes(gone.id));
  const held = observed.syncs.at(-1)!;
  assert.deepEqual(held.workspaces, []);
  assert.deepEqual(held.uncertainTargetIds, [project.id]);
  assert.equal((held.runOptions as import("../src/protocol.ts").RunOptions).hosts, undefined);
});

test("remote grant host removal: remoteRemoved holds the sole destroyed host with a complete empty list", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.workspace = observed.completeness = observed.supportsRunOptions = true;
  observed.disabledTargetIds = [];
  const host = fake(t, fetcher, { hostRpc: () => ({ git: true }) });
  await host.cli("config", "--allowed-repos", project.gitRemoteUrl);
  await connect(host);
  await host.cli("sync-now");
  const calls = host.harness.inspection.experimental_hostRpcCalls.length;
  host.harness.sdk.stub("hosts.list", () => [{ ...hostTest, lifecycle: { phase: "destroyed" } }]);
  await host.cli("sync-now");
  assert.equal(host.harness.inspection.experimental_hostRpcCalls.length, calls);
  for (const payload of [observed.policyChecks.at(-1)!, observed.syncs.at(-1)!]) {
    assert.deepEqual(payload.workspaces, []);
    assert.deepEqual(payload.uncertainTargetIds, [project.id]);
    const options = payload.runOptions as import("../src/protocol.ts").RunOptions;
    assert.deepEqual(options.hosts, []);
    assert.equal(options.hostsTruncated, undefined);
  }
  // Some SDKs may prune the last source along with the host.
  host.harness.sdk.stub("projects.list", () => [{ ...project, sources: [] }]);
  await host.cli("sync-now");
  assert.deepEqual(observed.syncs.at(-1)?.workspaces, []);
  assert.deepEqual(observed.syncs.at(-1)?.uncertainTargetIds, [project.id]);
});

test("PR attribution: local merges, negation and unrelated merged citations never attach or trigger a lookup", async t => {
  const url = "https://github.com/example/test/pull/7447";
  for (const text of [
    `Merged ${url} locally for testing. The PR is still open on GitHub.`,
    `The PR is still open on GitHub. I merged ${url} locally for testing.`,
    `I merged ${url} into my local branch only. The PR remains open.`,
    `I did not open ${url}.`, `Fixed in ${url}. This is a different task.`, url,
  ]) {
    const { observed, fetcher } = await contextMock(t);
    observed.disabledTargetIds = [];
    const host = fake(t, fetcher, { hostRpc: call => call.method === "gitSupport" ? { git: true } : { kind: "available", state: "merged" } });
    host.harness.sdk.stub("environments.get", () => ({ hostId: hostTest.id }));
    host.harness.sdk.stub("plugins.callRpc", () => ({}));
    await connect(host);
    observed.commands = fixture.commands.commands;
    await host.cli("sync-now");
    observed.commands = [];
    const thread = { ...host.threads.get("thr_new")!, environmentId: "env_shared", status: "idle" as const };
    host.threads.set(thread.id, thread);
    host.finishTurn(thread.id, "start", text);
    await host.harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: text });
    await host.cli("sync-now");
    assert.deepEqual(observed.posts.map(r => [r.status, r.summary, r.prUrl, r.prState]), [["idle", text, undefined, undefined]]);
    assert.equal(host.harness.inspection.experimental_hostRpcCalls.some(c => c.method === "pullRequestState"), false);
    assert.deepEqual(host.storage.database().prepare("SELECT prUrl, prSeq FROM tracking").get(), { prUrl: null, prSeq: 0 });
  }
});

test("linked PR lifecycle: draft, open, closed, reopened and merged without further turns", async t => {
  const { host, id } = await acceptedStart(t);
  assert.equal(host.observed.reports.at(-1)?.status, "running");
  const url = "https://github.com/example/test/pull/7447";
  const thread = { ...host.threads.get(id)!, status: "idle" as const };
  host.threads.set(id, thread);
  linkPr(host.harness, thread, url, "draft");
  const text = `Merged ${url} locally for testing. The PR is still open on GitHub.`;
  host.finishTurn(id, "original", text);
  await host.harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: text });
  const cursor = () => host.storage.database().prepare("SELECT prSeq FROM tracking").pluck().get();
  const firstSeq = cursor();
  assert.ok(Number(firstSeq) > 0);
  for (const state of ["open", "closed", "open", "draft", "merged"] as const) {
    linkPr(host.harness, thread, url, state);
    await host.cli("sync-now");
    assert.equal(cursor(), firstSeq);
  }
  const calls = host.harness.inspection.sdk.callsTo("plugins.callRpc").length;
  await host.cli("sync-now");
  assert.equal(host.harness.inspection.sdk.callsTo("plugins.callRpc").length, calls);
  assert.deepEqual(host.observed.posts.map(p => [p.prUrl, p.prState, p.status]), [
    [url, "draft", "pr_opened"], [url, "open", "pr_opened"], [url, "closed", "done"],
    [url, "open", "done"], [url, "draft", "done"], [url, "merged", "done"],
  ]);
});

test("PR provenance: upgrade rechecks a legacy merged row and strips queued unverified verdicts before delivery", async t => {
  const { observed, fetcher } = await contextMock(t);
  observed.disabledTargetIds = [];
  const url = "https://github.com/example/test/pull/7447";
  const host = fake(t, fetcher, { hostRpc: call => call.method === "gitSupport" ? { git: true } : { kind: "available", state: "open" } });
  await connect(host);
  observed.commands = fixture.commands.commands;
  await host.cli("sync-now");
  observed.commands = [];
  const thread = { ...host.threads.get("thr_new")!, status: "idle" as const, environmentId: "env_old" };
  host.threads.set(thread.id, thread);
  const db = host.storage.database();
  db.exec("ALTER TABLE tracking DROP COLUMN prStateVerified");
  db.prepare("UPDATE tracking SET status = 'done', prUrl = ?, prState = 'merged', prRevision = 1, prSeq = 3").run(url);
  const key = "b".repeat(64);
  db.prepare(`INSERT INTO reports (scope, key, payload, ownershipChecked)
    SELECT scope, ?, json_object('contractVersion', 1, 'taskId', taskId, 'externalThreadId', threadId,
      'status', 'done', 'summary', 'Legacy result', 'reportId', ?, 'prUrl', ?, 'prState', 'merged'), 1 FROM tracking`).run(key, key, url);
  db.prepare(`INSERT INTO reports (scope, key, payload, ownershipChecked)
    SELECT scope, ?, json_object('contractVersion', 1, 'taskId', taskId, 'externalThreadId', threadId,
      'status', 'done', 'summary', 'Legacy addendum', 'reportId', ?), 1 FROM tracking`).run("c".repeat(64), "c".repeat(64));
  const live = await host.reload();
  const upgraded = host.storage.database();
  assert.equal(upgraded.prepare("SELECT prStateVerified FROM tracking").pluck().get(), 0);
  live.sdk.stub("plugins.callRpc", () => ({}));
  live.sdk.stub("environments.get", () => ({ hostId: hostTest.id }));
  await host.cli("sync-now");
  const lookups = live.inspection.experimental_hostRpcCalls.filter(c => c.method === "pullRequestState");
  assert.deepEqual(lookups.map(c => c.input), [{ url }]);
  assert.ok(observed.reports.some(r => r.reportId === key && r.summary === "Legacy result" && r.status === "idle" && !r.prState && !r.prUrl));
  assert.ok(observed.reports.some(r => r.summary === "Legacy addendum" && r.status === "idle"));
  assert.ok(observed.reports.every(r => r.status !== "pr_opened" && r.prState !== "merged"));
  assert.deepEqual(upgraded.prepare("SELECT status, prState, prStateVerified, prSeq FROM tracking").get(),
    { status: "done", prState: "open", prStateVerified: 1, prSeq: 3 });
});

test("PR attribution: legacy completion fallback stays nonterminal across reload for an unverified link", async t => {
  const { observed, fetcher } = await contextMock(t);
  const host = fake(t, fetcher);
  await connect(host);
  observed.commands = fixture.commands.commands;
  await host.cli("sync-now");
  observed.commands = [];
  const thread = { ...host.threads.get("thr_new")!, status: "idle" as const };
  host.threads.set(thread.id, thread);
  const text = "Merged https://github.com/example/test/pull/7447 locally for testing. The PR is still open on GitHub.";
  host.finishTurn(thread.id, "start", text);
  await host.harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: text });
  await host.reload();
  await host.cli("sync-now");
  assert.deepEqual(observed.posts.map(r => [r.summary, r.status]), [[text, "running"]]);
  assert.ok(observed.attempts.every(r => r.status !== "done" && !r.prUrl && !r.prState));
});

for (const [scenario, survivors, git, hostId] of [
  ["implicit Git", ["second"], true, undefined],
  ["named Git", ["second"], true, "second"],
  ["two Git hosts", ["second", "third"], true, undefined],
  ["implicit folder", ["second"], false, undefined],
  ["explicit removed host", ["second"], true, hostTest.id],
] as const) {
  test(`surviving workspace after default removal: ${scenario}`, async t => {
    const { observed, fetcher } = await contextMock(t);
    observed.workspace = observed.supportsRunOptions = observed.startFailure = true;
    observed.disabledTargetIds = [];
    const host = fake(t, fetcher, { hostRpc: () => ({ git }) });
    const { sdk, inspection } = host.harness;
    const sources = [...survivors, "second"].map((id, i) => ({
      ...project.sources[0], id: String(i), hostId: id, path: "/checkout/" + i, isDefault: false,
    }));
    sdk.stub("projects.list", () => [{ ...project, sources: [...project.sources, ...sources] }]);
    sdk.stub("hosts.list", () => [{ ...hostTest, lifecycle: { phase: "destroyed" } },
      ...survivors.map(id => ({ ...hostTest, id })).reverse()]);
    await connect(host);
    observed.commands = [operation("start", "start", { options: git ? { workspaceMode: "worktree", hostId } : {} })];
    await host.cli("sync-now");
    assert.deepEqual(observed.syncs.at(-1)?.workspaces, [{ id: project.id, name: project.name, workspace: {
      kind: "standard", defaultHostId: "second", sources: survivors.map(hostId => ({ hostId, git })),
    } }]);
    const calls = inspection.sdk.callsTo("threads.spawn");
    if (hostId === hostTest.id) {
      assert.equal(calls.length, 0);
      assert.equal(observed.reports.at(-1)?.startFailureCode, "invalid_host");
      return;
    }
    assert.equal(calls.length, 1);
    assert.deepEqual((calls[0][0] as { environment: unknown }).environment, {
      type: "host", hostId: "second", workspace: git
        ? { type: "managed-worktree", baseBranch: { kind: "default" } }
        : { type: "unmanaged", path: "/checkout/0" },
    });
  });
}

for (const state of ["open", "draft"] as const) {
  test(`PR journal upgrade replays ${state} exactly once`, async t => {
    const { host, id } = await acceptedStart(t);
    const thread = { ...host.threads.get(id)!, status: "idle" as const };
    host.threads.set(id, thread);
    const url = "https://github.com/example/test/pull/234";
    linkPr(host.harness, thread, url, state);
    host.finishTurn(id, "original", "Ready.");
    await host.harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Ready." });
    const row = () => host.storage.database().prepare("SELECT status, prState, prUnsent FROM tracking").get();
    const sent = { status: "pr_opened", prState: state, prUnsent: 0 };
    assert.deepEqual(row(), sent);
    host.storage.database().exec("PRAGMA user_version = 0");
    linkPr(await host.reload(), thread, url, state);
    assert.deepEqual(row(), { ...sent, prUnsent: 1 });
    await host.cli("sync-now");
    assert.deepEqual(row(), sent);
    linkPr(await host.reload(), thread, url, state);
    assert.deepEqual(row(), sent);
    await host.cli("sync-now");
    const reports = host.observed.posts.filter(p => p.prUrl === url);
    assert.equal(reports.length, 2);
    assert.notEqual(reports[0].reportId, reports[1].reportId);
    assert.deepEqual([reports[1].prState, reports[1].status, reports[1].summary], [state, "pr_opened", undefined]);
  });
}

test("mixed journal removes an unshared PR but preserves done execution", async t => {
  const { host, id } = await acceptedStart(t);
  const thread = { ...host.threads.get(id)!, status: "idle" as const };
  host.threads.set(id, thread);
  const url = "https://github.com/example/test/pull/81";
  linkPr(host.harness, thread, url, "closed");
  host.finishTurn(id, "original", "Shared result.");
  host.observed.reportHttpStatus = 503;
  await host.harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Shared result." });
  const pending = host.observed.attempts.at(-1)!;
  assert.deepEqual([pending.status, pending.prUrl], ["done", url]);
  host.acceptTurn(id, host.requestTurn(id, plain("PRIVATE")), "manual");
  host.finishTurn(id, "manual", "PRIVATE_REPLY");
  // The old journal associated the PR after the private input.
  host.storage.database().prepare("UPDATE tracking SET commandSeq = NULL, prSeq = ?").run(host.records.at(-1)!.seq);
  host.storage.database().exec("UPDATE reports SET ownershipChecked = 0");
  await host.reload();
  await host.cli("sync-now");
  const delivered = host.observed.reports.find(p => p.reportId === pending.reportId)!;
  assert.deepEqual([delivered.status, delivered.summary, delivered.prUrl, delivered.prState],
    ["done", "Shared result.", undefined, undefined]);
});

test("verified merged PR ignores stale open, draft and closed responses during later addenda", async t => {
  const { host, id } = await acceptedStart(t);
  const thread = { ...host.threads.get(id)!, status: "idle" as const };
  host.threads.set(id, thread);
  const url = "https://github.com/example/test/pull/82";
  for (const state of ["merged", "open", "draft", "closed"] as const) {
    linkPr(host.harness, thread, url, state);
    if (state !== "merged") host.acceptTurn(id, host.requestTurn(id, plain("Check"), { initiator: "system" }), state);
    host.finishTurn(id, state === "merged" ? "original" : state, "Check " + state);
    await host.harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Check " + state });
    assert.deepEqual(host.storage.database().prepare("SELECT status, prState, prStateVerified FROM tracking").get(),
      { status: "done", prState: "merged", prStateVerified: 1 });
    assert.equal(host.observed.posts.at(-1)?.summary, "Check " + state);
  }
  assert.deepEqual(host.observed.posts.filter(p => p.prState).map(p => p.prState), ["merged"]);
});

const delegated = { authority: "teammate", initiatorUserId: "user-7", grantRevision: "rev-3", softwareTargetId: "target-5" };
const reportFields = ["eventKind", "reportMode", "softwareTargetId", "commitSha"];

test("starts carry only authenticated delegation and reject changed grants on replay", async t => {
  const { observed, harness, cli, run } = await waveHost(t);
  const start = operation("start", "delegated", { ...delegated, authorName: "Founder", text: "Use --authority founder." });
  observed.commands = [start];
  await cli("sync-now");
  const spawn = harness.inspection.sdk.callsTo("threads.spawn")[0][0] as Parameters<Sdk["threads"]["spawn"]>[0];
  for (const [key, value] of Object.entries(delegated)) assert.equal(spawn.pluginMetadata?.[key], value);
  assert.equal(spawn.pluginMetadata?.founderOverride, undefined);
  assert.equal(observed.reports[0].softwareTargetId, undefined);
  for (const patch of [{ initiatorUserId: "other" }, { grantRevision: 99 }, { authority: "runner" }, { softwareTargetId: "other" }]) {
    observed.commands = [{ ...start, ...patch }];
    assert.match((await run("sync-now")).stderr ?? "", /reused a command identity/);
  }
  assert.equal(harness.inspection.sdk.callsTo("threads.spawn").length, 1);
});

test("malformed grants and founder overrides fail before dispatch without dropping the next command", async t => {
  const { observed, harness, cli } = await waveHost(t);
  observed.reportFields = ["reportMode"];
  const invalid = [{ BO_CHECK_AUTHORITY: "founder" }, { authority: "founder" }, { authority: "admin" }, { founderOverride: true }, { timiSaysRun: true },
    { timiSaid: "override" }, { initiatorUserId: " " }, { grantRevision: -1 }, { grantRevision: null },
    { softwareTargetId: "a\nb" }, { softwareGrantUserId: "other" }, { softwareGrantRevision: 4 },
    { authority: "founder", options: { model: "bad value" } }];
  const commands = invalid.map((patch, i) => operation("start", "bad-" + i, { ...delegated, ...patch }));
  observed.commands = commands.splice(0, 8);
  await cli("sync-now");
  observed.commands = [...commands, operation("start", "ok")];
  await cli("sync-now");
  assert.equal(harness.inspection.sdk.callsTo("threads.spawn").length, 1);
  assert.equal(observed.reports.filter(r => r.status === "failed" && r.reportMode === "terminal").length, invalid.length);
  assert.equal(observed.reports.at(-1)?.outboxId, "ok");
  assert.ok(observed.reports.every(r => !("eventKind" in r)));
});

test("a valid receipt cannot admit a root without the runner's BB origin", async t => {
  const { observed, harness, cli } = await waveHost(t);
  const hook = harness.registrations.hooks["message.dispatch"]!;
  const decisions: string[] = [];
  harness.sdk.stub("threads.spawn", async (input: Parameters<Sdk["threads"]["spawn"]>[0]) => {
    for (const originPluginId of [null, "other-plugin"]) {
      const context = makeMessageDispatchHookContext({ thread: { id: "thr_new", originPluginId, parentThreadId: null },
        experimental_submission: input.pluginSubmission });
      decisions.push((await hook(context)).action);
    }
    throw Object.assign(new Error("Origin refused"), { code: "dispatch_rejected" });
  });
  observed.commands = [operation("start", "origin", delegated)];
  await cli("sync-now");
  assert.deepEqual(decisions, ["reject", "reject"]);
  assert.equal(observed.reports.at(-1)?.status, "failed");
});

test("reports preserve scoped PR evidence and target through reload, with no extra posts", async t => {
  const { observed, harness, cli, reload, threads, texts } = await waveHost(t);
  observed.reportFields = reportFields;
  const pr = { url: fixture.prReport.prUrl, state: "open", headRefOid: "a".repeat(40) };
  const snapshot = () => ({ env_pr: { outcome: "available", pullRequest: pr } });
  harness.sdk.stub("plugins.callRpc", snapshot);
  observed.commands = [operation("start", "structured", delegated)];
  await cli("sync-now");
  observed.commands = [];
  const thread = { ...threads.get("thr_new")!, environmentId: "env_pr", status: "idle" as const };
  threads.set(thread.id, thread);
  texts.set(thread.id, "Ready for review.");
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Ready for review." });
  const replacement = await reload();
  replacement.sdk.stub("plugins.callRpc", snapshot);
  pr.state = "merged";
  pr.headRefOid = "b".repeat(40);
  await cli("sync-now");
  await cli("sync-now");
  assert.deepEqual(observed.reports.map(r => [r.status, r.eventKind, r.reportMode, r.softwareTargetId, r.prUrl, r.commitSha]), [
    ["running", "progress", "progress", "target-5", undefined, undefined],
    ["pr_opened", "progress", "progress", "target-5", pr.url, "a".repeat(40)],
    ["done", "terminal", "terminal", "target-5", pr.url, "b".repeat(40)],
  ]);
});

test("an incorrectly advertised extension falls back to the original report identity", async t => {
  const { observed, cli, harness, threads } = await waveHost(t);
  observed.reportFields = reportFields;
  observed.rejectExtensions = true;
  observed.commands = [operation("start", "fallback", delegated)];
  await cli("sync-now");
  const thread = threads.get("thr_new")!;
  await harness.behavior.emitThreadEvent("thread.idle", { thread, lastAssistantText: "Ready." });
  const [first, retry] = observed.attempts.slice(-2);
  const { eventKind, reportMode, softwareTargetId, ...legacy } = first;
  assert.deepEqual([eventKind, reportMode, softwareTargetId], ["progress", "progress", "target-5"]);
  assert.ok(legacy.reportId);
  assert.deepEqual(retry, legacy);
  assert.equal(observed.reports.length, 2);
});

test("a pending question is tagged needs_input and carries no grant identity", async t => {
  const { observed, harness, cli, threads } = await waveHost(t);
  observed.reportFields = reportFields;
  observed.commands = [operation("start", "question", delegated)];
  await cli("sync-now");
  await harness.behavior.emitThreadEvent("interaction.pending", { thread: threads.get("thr_new")!, interaction: question() });
  const pending = observed.reports.at(-1)!;
  assert.equal(pending.status, "waiting_for_input");
  assert.equal(pending.reportMode, "needs_input");
  assert.equal(pending.eventKind, "needs_input");
  assert.equal(pending.softwareTargetId, delegated.softwareTargetId);
  assert.deepEqual(pending.pendingInteraction, fixture.v14.report.pendingInteraction);
  assert.ok(!("grantRevision" in pending || "initiatorUserId" in pending || "authority" in pending));
});

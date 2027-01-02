import manifest from "../package.json" with { type: "json" };
import { z } from "zod";
import { refresh, request, RunnerError, type Connection, type Fetch } from "./oauth.ts";
import { parseClaimedSync, readResultInput, reportInput, reportMode, syncInput, type Report, type RunOptions } from "./protocol.ts";

const versions = ["2025-11-25", "2025-06-18", "2025-03-26"];
const rpcBase = { jsonrpc: z.literal("2.0"), id: z.number() };
const envelope = z.union([
  z.object({ ...rpcBase, result: z.unknown() }),
  z.object({ ...rpcBase, error: z.object({ code: z.number().int() }) }),
]);
const initialized = z.object({ protocolVersion: z.enum(versions) });
const toolResult = z.object({
  isError: z.boolean().optional(), structuredContent: z.unknown().optional(),
  content: z.array(z.object({ type: z.string(), text: z.string().optional() })).optional(),
});
const toolRefusal = z.object({ code: z.string() });

const runOptionsSchema = z.union([z.boolean(), z.object({
  $ref: z.string().optional(),
  additionalProperties: z.unknown().optional(),
  properties: z.record(z.string(), z.unknown()).optional(),
})]);

const runOptionFields = [
  "supportsServiceTier", "supportsWorkspaceMode", "supportsPlan", "supportsFork", "hosts", "priorityChain", "resolvedDefault",
  "models", "supportsModel", "supportsProviderId", "supportsReasoningLevel", "supportsBaseBranch",
] as const satisfies readonly (keyof RunOptions)[];

const workspaceItems = z.object({ items: z.object({ properties: z.object({ workspace: z.unknown() }) }) });
const advertised = (field: unknown) => field === true || (field !== null && typeof field === "object" && !Array.isArray(field));

const reportExtensions = ["eventKind", "reportMode", "softwareTargetId", "commitSha"] as const;
const toolsList = z.object({ tools: z.array(z.object({
  name: z.string(),
  inputSchema: z.looseObject({ properties: z.object({
    openThreads: z.object({ items: z.object({ properties: z.record(z.string(), z.unknown()) }) }).optional(),
    threadDirectoryPage: z.unknown().optional(),
    workspaces: z.unknown().optional(),
    uncertainTargetIds: z.unknown().optional(),
    startFailureCode: z.unknown().optional(),
    eventKind: z.unknown().optional(), reportMode: z.unknown().optional(),
    softwareTargetId: z.unknown().optional(), commitSha: z.unknown().optional(),
    runOptions: runOptionsSchema.optional(),
  }).optional() }).optional(),
})), nextCursor: z.string().min(1).optional() });

function resolveLocalRunOptionsSchema(root: unknown, schema: unknown): z.infer<typeof runOptionsSchema> | undefined {
  const seen = new Set<string>();
  let parsed = runOptionsSchema.safeParse(schema).data;
  while (typeof parsed === "object" && parsed.$ref) {
    const ref = parsed.$ref;
    if (!ref.startsWith("#/") || seen.has(ref) || seen.size === 16) return;
    seen.add(ref);
    let value = root;
    for (const part of ref.slice(2).split("/")) {
      const key = part.replaceAll("~1", "/").replaceAll("~0", "~");
      if (!value || typeof value !== "object" || !Object.hasOwn(value, key)) return;
      value = (value as Record<string, unknown>)[key];
    }
    parsed = runOptionsSchema.safeParse(value).data;
  }
  return parsed;
}

function invalidInput(error: unknown) {
  return error instanceof RunnerError && (error.code === "runner_input_invalid" || error.code === "-32602");
}

const reportReceipt = z.object({ contractVersion: z.literal(1), taskId: z.string().min(1).nullish(), outboxId: z.string().optional() });
const refusedReport = new Set([
  "runner_task_unavailable",
  "runner_report_unavailable",
  "runner_access_withdrawn",
  "runner_command_required",
  "runner_version_unsupported",
  "runner_tool_unavailable",
  "runner_huddle_unavailable",
  "runner_task_status_invalid",
  "runner_report_conflict",
  "runner_input_invalid",
]);
const runnerMessages = new Map([
  ["runner_access_withdrawn", "The coding agent or target is no longer enabled for this task."],
  ["runner_command_required", "Context requires the command that prompted this coding update."],
  ["runner_report_unavailable", "Context no longer accepts updates for this coding task."],
  ["runner_task_unavailable", "Report a task or claimed command belonging to this runner."],
  ["runner_sync_required", "Sync this coding runner before reporting a task."],
  ["runner_disconnected", "Reconnect the coding runner and try again."],
  ["runner_huddle_unavailable", "The original conversation is no longer available to this runner."],
  ["runner_task_status_invalid", "Report the status after the runner picked up the task."],
  ["runner_report_conflict", "Reuse a report ID only when retrying the same update."],
  ["runner_input_invalid", "Context rejected invalid runner input."],
  ["runner_version_unsupported", "Send contractVersion 1."],
  ["runner_tool_unavailable", "Choose coding_runner_sync or coding_runner_report."],
]);
const finishedReportRefusal = "Only an approved follow-up can reopen a finished coding task.";
const safeRunnerMessages = new Set([...runnerMessages.values(), finishedReportRefusal]);
const legacyRefusedReport = new Set([
  finishedReportRefusal,
  runnerMessages.get("runner_report_unavailable"),
  runnerMessages.get("runner_task_unavailable"),
  runnerMessages.get("runner_huddle_unavailable"),
  runnerMessages.get("runner_task_status_invalid"),
]);
const safeInputDiagnostics = new Set([
  "Supply a taskId or an outboxId.",
  "Supply a reportId for a task update without an outboxId.",
  "Check reportId. String must contain at least 1 character(s)",
  "Check reportId. String must contain at most 256 character(s)",
  ...["array", "boolean", "null", "number", "object"].map(type => `Check reportId. Expected string, received ${type}`),
]);

function toolPayload(result: z.infer<typeof toolResult>) {
  if (result.structuredContent !== undefined) return result.structuredContent;
  const text = result.content?.find(item => item.type === "text")?.text;
  try { return text && JSON.parse(text); } catch { return undefined; }
}

async function rpcPayload(response: Response, id: number): Promise<unknown> {
  if (!response.headers.get("content-type")?.includes("text/event-stream")) return response.json();
  const reader = response.body?.pipeThrough(new TextDecoderStream()).getReader();
  if (!reader) throw new RunnerError("Context returned an empty MCP stream.");
  let pending = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) throw new RunnerError("Context closed the MCP stream before replying.");
      pending += value;
      if (pending.length > 1_048_576) throw new RunnerError("Context MCP stream exceeded the response limit.");
      const messages = pending.split(/\r?\n\r?\n/);
      pending = messages.pop() ?? "";
      for (const message of messages) {
        const data = message.split(/\r?\n/).filter(line => line.startsWith("data:"))
          .map(line => line.slice(5).trimStart()).join("\n");
        if (!data) continue;
        const parsed = envelope.safeParse(JSON.parse(data));
        if (parsed.success && parsed.data.id === id) return parsed.data;
      }
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

export class McpClient {
  private sessionId: string | null = null;
  private version: string | undefined;
  private nextId = 0;
  private syncGeneration = 2;
  private workspace = false;
  private startFailure = false;
  private reportFields = new Set<typeof reportExtensions[number]>();

  get supportsWorkspace() { return this.workspace && this.syncGeneration === 2; }

  constructor(
    private fetcher: Fetch,
    private connection: Connection,
    private save: (connection: Connection) => Promise<void>,
  ) {}

  private async post(body: object, signal: AbortSignal, timeout?: number): Promise<Response> {
    const send = () => request(this.fetcher, this.connection.runnerUrl, {
      method: "POST",
      headers: {
        "authorization": `Bearer ${this.connection.tokens.access_token}`,
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        ...(this.sessionId ? { "mcp-session-id": this.sessionId } : {}),
        ...(this.version ? { "mcp-protocol-version": this.version } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", ...body }),
    }, signal, timeout);
    let response = await send();
    if (response.status === 401) {
      await response.body?.cancel();
      this.connection = await refresh(this.fetcher, this.connection, signal);
      await this.save(this.connection);
      response = await send();
    }
    return response;
  }

  private async rpc(method: string, params: object, signal: AbortSignal, report = false, retryParams: object | null = params): Promise<unknown> {
    const id = ++this.nextId;
    const longPoll = "arguments" in params && (params.arguments as { waitMs?: number }).waitMs;
    const response = await this.post({ id, method, params }, signal, longPoll ? 30_000 : undefined);
    if (response.status === 404 && this.sessionId && retryParams) {
      await response.body?.cancel();
      this.sessionId = null;
      this.version = undefined;
      // A replacement session has not advertised optional fields yet.
      this.workspace = this.startFailure = false;
      this.reportFields.clear();
      await this.initialize(signal);
      return this.rpc(method, retryParams, signal, report, null);
    }
    if (!response.ok) {
      await response.body?.cancel();
      const permanent = [400, 403, 404, 405, 406, 409, 410, 412, 413, 414, 415, 416, 422, 431, 451].includes(response.status);
      throw new RunnerError(`Context MCP request failed (HTTP ${response.status}).`, report && permanent, `http_${response.status}`);
    }
    if (method === "initialize") this.sessionId = response.headers.get("mcp-session-id");
    const payload = await rpcPayload(response, id).catch(error => {
      if (error instanceof RunnerError) throw error;
      throw new RunnerError("Context returned an unreadable MCP response.");
    });
    const parsed = envelope.safeParse(payload);
    if (!parsed.success || parsed.data.id !== id) throw new RunnerError("Context returned an invalid MCP response.");
    if ("error" in parsed.data) {
      const { code } = parsed.data.error;
      throw new RunnerError(`Context rejected the MCP request (JSON-RPC ${code}).`, report && [-32600, -32601, -32602].includes(code), String(code));
    }
    return parsed.data.result;
  }

  private async initialize(signal: AbortSignal) {
    try {
      const result = initialized.safeParse(await this.rpc("initialize", {
        protocolVersion: versions[0], capabilities: {}, clientInfo: { name: "BB", version: manifest.version },
      }, signal));
      if (!result.success) throw new RunnerError("Context did not negotiate a supported MCP version.");
      this.version = result.data.protocolVersion;
      const notified = await this.post({ method: "notifications/initialized" }, signal);
      await notified.body?.cancel();
      if (!notified.ok) throw new RunnerError("Context did not accept MCP initialization.");
    } catch (error) {
      this.sessionId = null;
      this.version = undefined;
      throw error;
    }
  }

  private async tool(name: string, args: object, signal: AbortSignal, retryArgs = args) {
    if (!this.version) await this.initialize(signal);
    const result = toolResult.safeParse(await this.rpc("tools/call", { name, arguments: args }, signal,
      name === "coding_runner_report", { name, arguments: retryArgs }));
    if (!result.success) throw new RunnerError(`Context returned an invalid ${name} result.`);
    if (result.data.isError) {
      const code = toolRefusal.safeParse(result.data.structuredContent).data?.code;
      const detail = result.data.content?.find(item => item.type === "text")?.text;
      let message = code === undefined ? undefined : runnerMessages.get(code);
      if (detail && (code === undefined ? safeRunnerMessages.has(detail) :
        code === "runner_input_invalid" && safeInputDiagnostics.has(detail))) message = detail;
      const definitive = name === "coding_runner_report" &&
        (code === undefined ? detail !== undefined && legacyRefusedReport.has(detail) : refusedReport.has(code));
      throw new RunnerError(message ?? `Context rejected ${name}.`, definitive, code);
    }
    return result.data;
  }

  async syncCapabilities(signal: AbortSignal) {
    if (!this.version) await this.initialize(signal);
    let cursor: string | undefined;
    const seen = new Set<string>();
    let syncTool: z.infer<typeof toolsList>["tools"][number] | undefined;
    let liveReads = false;
    let reportTool: typeof syncTool;
    do {
      const result = await this.rpc("tools/list", cursor ? { cursor } : {}, signal).catch(error => {
        if (!cursor && error instanceof RunnerError && error.code === "-32601") return { tools: [] };
        throw error;
      });
      const catalog = toolsList.safeParse(result);
      if (!catalog.success) throw new RunnerError("Context returned an invalid runner tool directory.");
      syncTool ??= catalog.data.tools.find(tool => tool.name === "coding_runner_sync");
      reportTool ??= catalog.data.tools.find(tool => tool.name === "coding_runner_report");
      liveReads ||= catalog.data.tools.some(tool => tool.name === "coding_runner_read_result");
      if (!catalog.data.nextCursor || (syncTool && reportTool && liveReads)) {
        const properties = reportTool?.inputSchema?.properties;
        this.startFailure = advertised(properties?.startFailureCode);
        this.reportFields = new Set(reportExtensions.filter(field => advertised(properties?.[field])));
        this.workspace = advertised(workspaceItems.safeParse(syncTool?.inputSchema?.properties?.workspaces).data?.items.properties.workspace);
        if (!syncTool) break;
        const tool = syncTool;
        const input = tool.inputSchema?.properties;
        const schema = resolveLocalRunOptionsSchema(tool.inputSchema, input?.runOptions);
        const supportsField = (field: string) => schema === true || (schema != null && schema !== false &&
          (schema.properties?.[field] !== undefined ? schema.properties[field] !== false : schema.additionalProperties !== false));
        const runOptions = new Set<keyof RunOptions>(runOptionFields.filter(supportsField));
        // A permissive schema alone does not promise to understand a partial list.
        if (typeof schema === "object" && advertised(schema.properties?.hostsTruncated)) runOptions.add("hostsTruncated");
        return {
          liveReads, runOptions,
          uncertainTargetIds: advertised(input?.uncertainTargetIds),
          sharingPolicy: Boolean(input?.threadDirectoryPage || input?.openThreads?.items.properties.targetId),
        };
      }
      cursor = catalog.data.nextCursor;
      if (cursor && seen.has(cursor)) throw new RunnerError("Context repeated a runner tool directory page.");
      if (cursor) seen.add(cursor);
    } while (cursor);
    return { liveReads: false, sharingPolicy: false, uncertainTargetIds: false, runOptions: new Set<keyof RunOptions>() };
  }

  async sync(input: z.input<typeof syncInput>, signal: AbortSignal) {
    const args = syncInput.safeParse({ ...input, runnerVersion: manifest.version,
      abilities: ["live_read", "steer", "interactions", "lifecycle", "queue_control", "settings_update"] });
    if (!args.success) throw new RunnerError("BB workspace or thread data does not match the Context runner contract.");
    const { workspaces, ...rest } = args.data;
    const compact = { ...rest, workspaces: workspaces?.map(({ workspace, ...target }) => target) };
    const sendWorkspace = this.supportsWorkspace && workspaces?.some(target => target.workspace);
    const { waitMs, claimOnly, abilities, runnerVersion, runOptions, ...base } = compact;
    // Strict v1 servers may reject the new abilities, wait fields or model shape.
    // Retain Wave 1 live reads and steering wherever the server accepts them.
    const older = runOptions && {
      supportsProviderId: runOptions.supportsProviderId, supportsModel: runOptions.supportsModel,
      supportsBaseBranch: runOptions.supportsBaseBranch, supportsReasoningLevel: runOptions.supportsReasoningLevel,
      models: runOptions.models?.slice(0, 32).map(({ id, providerId, name, reasoningLevels, defaultReasoningLevel }) => {
        const levels = reasoningLevels?.filter(level => ["low", "medium", "high", "xhigh"].includes(level));
        return { id, providerId, name, reasoningLevels: levels?.length ? levels : undefined,
          defaultReasoningLevel: levels?.includes(defaultReasoningLevel ?? "") ? defaultReasoningLevel : undefined };
      }),
    };
    // Strict pre-lifecycle servers also reject archive flags on inventory rows.
    const { openThreads, threadDirectoryPage } = base;
    const withoutArchive = (rows: NonNullable<typeof openThreads>) => rows.map(({ archived, ...row }) => row);
    const legacy = { ...base, openThreads: openThreads && withoutArchive(openThreads),
      threadDirectoryPage: threadDirectoryPage && { ...threadDirectoryPage, threads: withoutArchive(threadDirectoryPage.threads) } };
    const candidates = [
      ...(sendWorkspace ? [{ generation: 2, data: args.data }] : []),
      { generation: 2, data: compact },
      ...(waitMs && !claimOnly ? [{ generation: 2, data: { ...compact, waitMs: undefined } }] : []),
      { generation: 1, data: { ...legacy, runnerVersion, abilities: abilities?.slice(0, 3), runOptions: older } },
      { generation: 0, data: { ...legacy, runOptions: older } },
      ...(older ? [{ generation: 0, data: { ...legacy, runOptions: undefined } }] : []),
    ];
    for (const { generation, data } of candidates) {
      if (generation > this.syncGeneration || (claimOnly && generation !== 2)) continue;
      const result = await this.tool("coding_runner_sync", data, signal, data === args.data ? compact : data).catch(error => {
        if (!invalidInput(error) || claimOnly || (generation === 0 && !data.runOptions)) throw error;
        if (data === args.data) this.workspace = false;
      });
      if (!result) continue;
      const parsed = parseClaimedSync(toolPayload(result));
      if (!parsed) throw new RunnerError("Context returned an incompatible runner sync response.");
      this.syncGeneration = generation;
      return { ...parsed, acceptedRunOptions: !!data.runOptions, acceptedAbilities: generation > 0 };
    }
    throw new RunnerError("Context does not support this runner sync.");
  }

  async sendReadResult(input: z.input<typeof readResultInput>, signal: AbortSignal) {
    const args = readResultInput.parse(input);
    const reply = await this.tool("coding_runner_read_result", args, signal);
    const receipt = z.object({ contractVersion: z.literal(1), requestId: z.literal(args.requestId) });
    if (!receipt.safeParse(toolPayload(reply)).success) throw new RunnerError("Context returned a mismatched BB read receipt.");
  }

  async report(input: Report, signal: AbortSignal) {
    const args = reportInput.safeParse(input);
    if (!args.success) throw new RunnerError("BB progress does not match the Context runner contract.", true);
    const { startFailureCode, softwareTargetId, commitSha, reportMode: _mode, eventKind: _kind, ...compact } = args.data;
    const data = this.startFailure && startFailureCode ? { ...compact, startFailureCode } : compact;
    // Classify the final status after any legacy idle translation. A v1 server
    // rejects unknown fields, including when a session is replaced mid-report.
    const mode = reportMode(data.status);
    const extra = { eventKind: mode, reportMode: mode, softwareTargetId, commitSha };
    const fields = [...this.reportFields].filter(field => extra[field] !== undefined);
    const wire = fields.length ? { ...data, ...Object.fromEntries(fields.map(field => [field, extra[field]])) } : data;
    const { recoveredFromFailed, ...withoutRecovery } = data;
    const reply = await this.tool("coding_runner_report", wire, signal, compact).catch(async error => {
      if (!invalidInput(error)) throw error;
      if (wire !== data) {
        this.reportFields.clear();
        return this.report(data, signal);
      }
      // An older Context server rejects the unknown field before it reads the rest.
      if (data !== compact) {
        this.startFailure = false;
        return this.report(compact, signal);
      }
      if (recoveredFromFailed !== undefined) {
        await this.report(withoutRecovery, signal);
        return;
      }
      const { archived, turnStartedAt, ...wave1 } = data;
      const { turnId, pendingInteraction, ...legacy } = wave1;
      if (archived !== undefined || turnStartedAt !== undefined) {
        try { return await this.tool("coding_runner_report", wave1, signal); }
        catch (failure) { if (!invalidInput(failure) || !(turnId || pendingInteraction)) throw failure; }
      }
      if (!(turnId || pendingInteraction)) throw error;
      return this.tool("coding_runner_report", legacy, signal);
    });
    if (!reply) return;
    const receipt = reportReceipt.safeParse(toolPayload(reply));
    if (!receipt.success || (args.data.taskId && receipt.data.taskId !== args.data.taskId) ||
        (receipt.data.outboxId && receipt.data.outboxId !== args.data.outboxId)) {
      throw new RunnerError("Context returned an invalid or mismatched BB report receipt.");
    }
  }
}

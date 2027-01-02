import manifest from "../package.json" with { type: "json" };
import { randomUUID } from "node:crypto";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { setTimeout as delay } from "node:timers/promises";
import { z } from "zod";
import { activeTurn, answerInteraction, currentTurn, privateQuestionNotice, waitingProgress } from "./interactions.ts";
import { discover, fitCatalog, listHosts, type Defaults } from "./catalog.ts";
import { applyControl, planInput, retryAttemptKey, updateThread } from "./controls.ts";
import { liveRead, redactPrivateLinks } from "./reads.ts";
import { Journal, type ObservationCursor } from "./journal.ts";
import { McpClient } from "./mcp.ts";
import {
  beginAuthorization, exchange, isTimeout, loadBrowserAttempt, loadConnection, loopbackCallback, matchesBrowserState, revoke, runnerEndpoint,
  RunnerError, type Authorization, type Connection, type Fetch,
} from "./oauth.ts";
import { appendReplyGuidance, bounded, boundFullReport, boundSummary, canRecoverFailure, fingerprint, hasPrUrl, isAutomatedContinuationInitiator, isObservingTaskStatus, isPrivateLink, openStatus, pollInterval, redactSecrets, parsePrReference, projectTargets, repoAllowlist, resolvePullRequestState, threadLinkBase, threadUrl, type Progress, type Thread } from "./policy.ts";
import {
  CODING_AGENT_CONTRACT_VERSION as version, extendedThreadLimit, hostLimit, gitHubPullRequestUrl, httpsUrl, LEGACY_SUMMARY_LIMIT, legacyThreadLimit,
  commitSha, delegation, settings, type Settings, startFailureCode, SUMMARY_LIMIT, targetLimit,
  type ClaimedCommand, type CodingRunnerReadRequest, type Command, type DirectoryRequest, type OpenThread, type Report, type RunOptions, type Workspace,
} from "./protocol.ts";
import { hostContract, type RunnerStatus, type StartConnect } from "./rpc.ts";
import { Secrets } from "./secrets.ts";

export const productionRunnerUrl = "https://app.context.build/mcp/runner";
export const stagingRunnerUrl = "https://staging.context.build/mcp/runner";

function isHosted(runnerUrl: string) {
  return runnerUrl === productionRunnerUrl || runnerUrl === stagingRunnerUrl;
}

function sharedThreadLink(active: ConnectionState, url: string | null) {
  return url && isHosted(active.credentials.runnerUrl) && isPrivateLink(url) ? null : url;
}

const offPageArchiveSweepMs = 10 * 60_000;

const bbRefusals = new Map([
  ["provider_not_found", "BB could not find the configured provider. Check the runner provider in config."],
  ["provider_disabled", "The configured provider is disabled. Enable it in BB Settings or update the runner provider."],
  ["provider_unavailable", "The configured provider is unavailable. Check its BB plugin or update the runner provider."],
  ["dispatch_rejected", "A BB dispatch policy rejected this command. Check the thread and its project's dispatch settings."],
  ["dispatch_hook_failed", "A BB dispatch hook failed. Check the dispatch plugin and try again."],
  ["host_permission_ceiling_conflict", "The selected BB host does not allow the permissions configured for this thread."],
  ["thread_not_found", "BB could not find the thread for this command."],
]);

function bbError(error: unknown): RunnerError | undefined {
  if (!error || typeof error !== "object" || !("code" in error) || typeof error.code !== "string") return undefined;
  const message = bbRefusals.get(error.code);
  if (!message) return undefined;
  return new RunnerError(message, true, error.code);
}

// Extract known diagnostics without copying arbitrary provider or dispatch-hook output.
const safeDiagnostic = /\b(?:read-only file system|filesystem is read-only|no space left on device|permission denied|connection refused|connection reset|network is unreachable|operation timed out)\b/iu;
const providerFailures = new Map([
  ["unauthorized", "The coding provider needs you to sign in again in BB."],
  ["rate-limit", "The coding provider reached its rate limit. Open BB to retry."],
  ["connection-failed", "The coding provider lost its connection. Open BB to retry."],
  ["context-window-exceeded", "The coding thread reached the provider's context limit. Open BB to continue."],
  ["billing", "The coding provider reported a billing problem. Open BB for details."],
  ["budget-exceeded", "The coding thread reached its budget. Open BB for details."],
]);
const rejectedReasons = new Map([
  ["auth_required", "unauthorized"],
  ["rate_limited", "rate-limit"],
  ["acp_session_missing", "connection-failed"],
]);
const defaultThreadFailure = "The coding thread failed. Open BB for details.";

function providerFailure(category?: string) {
  if (!category || category === "unknown") return undefined;
  return providerFailures.get(category) ??
    `The coding provider reported an error (${category.replaceAll("-", " ")}). Open BB for details.`;
}

const linkedPullRequests = z.record(z.string(), z.object({
  outcome: z.string(),
  pullRequest: z.object({
    state: z.enum(["draft", "open", "merged", "closed"]), url: httpsUrl,
    headRefOid: commitSha.optional().catch(undefined), commitSha: commitSha.optional().catch(undefined),
  }).optional(),
}));

const configDefaults: Defaults & { baseUrl: string; allowedRepos: string } = {
  provider: "", model: "", reasoningLevel: "", serviceTier: "", priorityChain: [], baseUrl: "", allowedRepos: "",
};
type Config = Partial<typeof configDefaults>;
const credentialsFile = "credentials";
const pendingBrowserFile = "pendingBrowser";
type Target = ReturnType<typeof projectTargets>[number];
type TargetInventory = { projects: Target[]; uncertainTargetIds: string[]; snapshot?: Awaited<ReturnType<typeof listHosts>> };
type SyncCapabilities = Awaited<ReturnType<McpClient["syncCapabilities"]>>;
type GitSupport = boolean | "unknown";
const projectHostIds = (projects: Target[]) => new Set(projects.flatMap(project => project.sources.map(source => source.hostId)));
const needsLegacySettlement = (row: Tracking) => !row.legacyDoneSent && !row.legacyDoneBlocked && !row.prUrl;
const isLocalSource = (source: Target["sources"][number]) => source.type === "local_path";

function resolveWorkspace(target: Target, enrolled: ReadonlyMap<string, boolean> | undefined, hostId?: string) {
  const rawDefault = target.sources.find(item => item.isDefault) ?? target.sources[0];
  const ids = new Set<string>();
  for (const source of target.sources) {
    if (isLocalSource(source) && (!enrolled || enrolled.has(source.hostId))) ids.add(source.hostId);
  }
  const selected = hostId ?? (rawDefault && ids.has(rawDefault.hostId) ? rawDefault.hostId : ids.values().next().value);
  return { ids, rawDefault, source: selected === undefined ? undefined : hostSource(target, selected) };
}

function hostSource(project: Target, hostId: string) {
  const local = project.sources.filter(source => source.hostId === hostId && isLocalSource(source));
  return local.find(source => source.isDefault) ?? local[0];
}

type Interaction = Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["interactions"]["get"]>>;
type Tracking = NonNullable<ReturnType<Journal["tracked"]>>;

function reportStatusForPrState(tracked: Tracking, state: NonNullable<Report["prState"]>, stillRunning = false): Report["status"] {
  if (tracked.status === "done") return "done";
  if (stillRunning) return "running";
  return state === "merged" || state === "closed" ? "done" : "pr_opened";
}

type ThreadEvents = Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["events"]["list"]>>;
const recoveryRefusals = new Set(["runner_report_unavailable", "runner_command_required"]);
type FailurePoint = { seq: number; turnId?: string; requestId?: string };
type EventQuery = Parameters<BbPluginApi["sdk"]["threads"]["events"]["list"]>[0];
type PullRequestLookup = z.infer<typeof hostContract.pullRequestState.output>;
type TurnInput = Parameters<BbPluginApi["sdk"]["threads"]["send"]>[0]["input"];
type ConnectionState = {
  acceptsRunOptions?: boolean;
  liveReads?: boolean;
  inventory?: { key: string; sentAt: number; threads: OpenThread[]; activeBackgroundIds: Set<string>; capabilities: SyncCapabilities };
  credentials: Connection; client: McpClient; scope?: string; reportedName?: string; workspaces?: Workspace[];
  advertisedIds?: string[];
  disabledTargetIds?: string[];
  extendedSync?: boolean;
  directoryRequest?: DirectoryRequest;
};
type SyncStatus = Pick<ConnectionState, "workspaces" | "advertisedIds" | "disabledTargetIds" | "extendedSync" | "directoryRequest"> & {
  scope: string; reportedName: string; lastSync?: string; targetCount: number;
};
type PendingMode = "loopback" | "headless";
type Pending = { auth: Authorization; mode: PendingMode; close?: () => void; expiry: NodeJS.Timeout };
const authorizationTtl = 10 * 60 * 1000;
const firstSyncTimeout = 12_000;
const syncNowTimeout = 60_000;
const dispatchCommandTimeout = 60_000;

function callbackBaseOrigin(value: string | null): string | undefined {
  const url = URL.parse(value ?? "");
  if (!url || url.username || url.password) return undefined;
  if (url.protocol === "https:" ||
      (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))) return url.origin;
  return undefined;
}

function runnerName(name: string) {
  const normalized = name.trim();
  if (!normalized || normalized.length > 256) throw new RunnerError("Runner name must contain 1–256 characters.");
  return normalized;
}

function followUpReference(claimId: number, taskId: string) {
  return `Context follow-up reference: ${fingerprint(claimId, taskId).slice(0, 16)}`;
}

function approvedFollowUpText(input: TurnInput, references: ReadonlyMap<string, string>) {
  const [message, reference] = input;
  return input.length === 2 && message?.type === "text" && reference?.type === "text" &&
    message.mentions.length === 0 && reference.mentions.length === 0 &&
    references.get(reference.text) === fingerprint(message.text);
}

// Only acceptance of this request identifies the executing turn. The latest
// turn/started event may still belong to the work ahead of it in BB's queue.
function matchFollowUp(records: ThreadEvents, reference: string, followUpTextHash: string | null) {
  const approvedInput = followUpTextHash === null ? undefined : new Map([[reference, followUpTextHash]]);
  const request = records.find(record => record.type === "client/turn/requested" &&
    (record.data.input.some(item => item.type === "text" && item.text === reference &&
      (item.visibility === "agent-only" || followUpTextHash === null)) ||
      (approvedInput && (record.data.inputGroups ?? [record.data.input]).some(group => {
        const index = group.findIndex(item => item.type === "text" && item.text === reference);
        return index > 0 && approvedFollowUpText(group.slice(index - 1, index + 1), approvedInput);
      }))));
  if (request?.type !== "client/turn/requested") return;
  const { requestId } = request.data;
  const acceptance = records.find(record => record.type === "turn/input/accepted" && record.seq > request.seq &&
    record.data.clientRequestId === requestId);
  const turnId = acceptance?.scope.kind === "turn" ? acceptance.scope.turnId : undefined;
  return { approvedInput, request, acceptance, turnId };
}

export class Runner {
  private readonly secrets;
  private readonly journal;
  private readonly host;
  private readonly stop = new AbortController();
  private connectionStop = new AbortController();
  private storedCredentials?: string;
  private queued: Promise<unknown> = Promise.resolve();
  private pending?: Pending;
  private browserExpiry?: NodeJS.Timeout;
  private connection?: ConnectionState;
  private reconciledInventory?: string;
  private lastSync?: string;
  private lastError?: string;
  private reportError?: string;
  private reportRefusal?: string;
  private gitCache = new Map<string, { git: boolean; expires: number }>();
  private catalog?: Awaited<ReturnType<typeof discover>>;
  private pollEvents?: Promise<unknown>;
  private readonly pullRequestLookups = new Map<string, { checkedAt: number; result: PullRequestLookup }>();
  private readonly pendingDoneThreads = new Set<string>();
  private lastOpenThreadIds?: Set<string>;
  private offPageIdleCursor = "";
  private lastOffPageArchiveSweepAt = 0;
  private targetCount = 0;
  private activeBurstUntil = 0;
  private wake = new AbortController();

  constructor(private readonly bb: BbPluginApi, private readonly fetcher: Fetch) {
    this.secrets = new Secrets(bb.server.experimental_dataDir, bb.pluginId);
    this.journal = new Journal(bb.storage);
    this.host = bb.hosts.experimental_client({ contract: hostContract });
  }

  private async readConfig(mode?: "initialize" | "require") {
    const stored = await this.bb.storage.kv.get<typeof configDefaults>("config");
    if (stored) return { ...configDefaults, ...stored };
    if (mode === "require") {
      throw new RunnerError("Restore the previous settings with bb context-runner config before syncing this connection.");
    }
    if (mode === "initialize") await this.bb.storage.kv.set("config", configDefaults);
    return configDefaults;
  }

  private exclusive<T>(task: () => Promise<T>): Promise<T> {
    const result = this.queued.then(() => {
      this.stop.signal.throwIfAborted();
      return task();
    });
    this.queued = result.catch(() => undefined);
    return result;
  }

  // Events may report while the server holds a claim. Serialize them with each
  // other and drain them before processing the claim, without cancelling it.
  private threadEvent(task: () => Promise<void>) {
    if (!this.pollEvents) return this.exclusive(task);
    const result = this.pollEvents.then(task);
    this.pollEvents = result.catch(() => undefined);
    return result;
  }

  private wakeService() {
    this.wake.abort();
    this.wake = new AbortController();
  }

  private closePending() {
    if (!this.pending) return;
    clearTimeout(this.pending.expiry);
    this.pending.close?.();
    this.pending = undefined;
  }

  private setPending(auth: Authorization, mode: PendingMode, close?: () => void) {
    const expiry = setTimeout(() => {
      this.closePending();
      this.bb.rpc.experimental_invalidateAll();
    }, authorizationTtl);
    expiry.unref();
    this.pending = { auth, mode, close, expiry };
    this.bb.rpc.experimental_invalidateAll();
  }

  private scheduleBrowserExpiry(expiresAt: number) {
    clearTimeout(this.browserExpiry);
    this.browserExpiry = setTimeout(() => {
      this.exclusive(async () => {
        this.browserExpiry = undefined;
        await this.browserAttempt();
        this.bb.rpc.experimental_invalidateAll();
      }).catch(() => undefined);
    }, Math.max(0, expiresAt - Date.now()));
    this.browserExpiry.unref();
  }

  private async clearBrowserAttempt() {
    await this.secrets.clear(pendingBrowserFile);
    clearTimeout(this.browserExpiry);
    this.browserExpiry = undefined;
  }

  private async browserAttempt() {
    const pendingBrowser = await this.secrets.read(pendingBrowserFile);
    if (!pendingBrowser) return undefined;
    const attempt = loadBrowserAttempt(pendingBrowser);
    if (!attempt || attempt.expiresAt <= Date.now()) {
      await this.clearBrowserAttempt();
      return undefined;
    }
    if (!this.browserExpiry) this.scheduleBrowserExpiry(attempt.expiresAt);
    return attempt;
  }

  private callbackOrigins(baseUrl: string) {
    return [baseUrl, this.bb.server.experimental_appUrl, this.bb.server.loopbackBaseUrl]
      .map(callbackBaseOrigin).filter((origin): origin is string => origin !== undefined);
  }

  private async requireDisconnected() {
    await this.restoreConnection();
    if (this.connection) throw new RunnerError("BB already has a Context connection. Disconnect it before connecting again.");
  }

  private statusKey(credentials: Connection) {
    return "sync:" + fingerprint(credentials.runnerUrl, credentials.clientId);
  }

  private async attach(credentials: Connection) {
    this.activeBurstUntil = 0;
    this.lastSync = this.lastError = this.reconciledInventory = this.reportError = this.reportRefusal = undefined;
    this.pendingDoneThreads.clear();
    this.lastOpenThreadIds = undefined;
    this.offPageIdleCursor = "";
    this.lastOffPageArchiveSweepAt = 0;
    this.targetCount = 0;
    const client = new McpClient(this.fetcher, credentials, async updated => {
      if (await this.secrets.read(credentialsFile) !== this.storedCredentials) {
        throw new RunnerError("Context credentials changed on this BB server. Run sync again.");
      }
      await this.writeCredentials(updated);
      if (this.connection) this.connection.credentials = updated;
    });
    const saved = await this.bb.storage.kv.get<SyncStatus>(this.statusKey(credentials));
    this.connection = { ...saved, credentials, client, advertisedIds: saved?.advertisedIds ?? saved?.workspaces?.map(row => row.id) };
    this.lastSync = saved?.lastSync;
    this.targetCount = saved?.targetCount ?? 0;
  }

  private async writeCredentials(credentials: Connection | null) {
    const value = credentials && JSON.stringify(credentials);
    if (value === null) await this.secrets.clear(credentialsFile);
    else await this.secrets.write(credentialsFile, value);
    this.storedCredentials = value ?? undefined;
  }

  private async restoreConnection() {
    const value = await this.secrets.read(credentialsFile);
    if (this.connectionStop.signal.aborted) this.connectionStop = new AbortController();
    if (this.connection && value === this.storedCredentials) return;
    const wasConnected = Boolean(this.connection);
    this.storedCredentials = value;
    const credentials = loadConnection(value);
    if (credentials) await this.attach(credentials);
    else {
      this.connection = undefined;
      if (wasConnected) {
        this.lastSync = this.lastError = this.reconciledInventory = this.reportError = this.reportRefusal = undefined;
        this.pendingDoneThreads.clear();
        this.lastOpenThreadIds = undefined;
        this.offPageIdleCursor = "";
        this.lastOffPageArchiveSweepAt = 0;
        this.targetCount = 0;
      }
    }
  }

  connect(url: string, name: string, headless: boolean, callerSignal?: AbortSignal) {
    return this.exclusive(async () => {
      await this.requireDisconnected();
      this.closePending();
      await this.clearBrowserAttempt();
      this.lastError = undefined;
      const endpoint = runnerEndpoint(url);
      const { baseUrl } = await this.readConfig();
      const publicBase = httpsUrl.safeParse(baseUrl || this.bb.server.experimental_appUrl).data;
      const localBase = headless && !publicBase ? new URL(this.bb.server.loopbackBaseUrl) : undefined;
      const finishUrl = headless ? new URL(
        `/api/v1/plugins/${this.bb.pluginId}/http/oauth/finish`, publicBase ?? localBase?.href,
      ).href : undefined;
      const normalizedName = runnerName(name);
      const signal = callerSignal ? AbortSignal.any([callerSignal, this.stop.signal]) : this.stop.signal;
      const listener = headless ? undefined : await loopbackCallback(async callback => {
        try {
          await this.finish(callback, false);
          return true;
        } catch (error) {
          this.lastError = this.errorMessage(error, "OAuth connection failed.");
          return false;
        }
      });
      try {
        const auth = await beginAuthorization(this.fetcher, endpoint, normalizedName,
          listener?.redirectUri ?? "http://127.0.0.1:49152/callback", signal);
        await this.readConfig("initialize");
        this.setPending(auth, headless ? "headless" : "loopback", listener?.close);
        return { authorizeUrl: auth.authorizeUrl, finishUrl, forwardPort: localBase?.port };
      } catch (error) {
        listener?.close();
        throw error;
      }
    });
  }

  async callbackOrigin(origin: string | undefined) {
    const { baseUrl } = await this.readConfig();
    return origin !== undefined && this.callbackOrigins(baseUrl).includes(origin);
  }

  finish(callback: string, headless: boolean, callerSignal?: AbortSignal) {
    return this.exclusive(async () => {
      const pending = this.pending;
      if (pending?.mode !== (headless ? "headless" : "loopback")) throw new RunnerError("Start a matching Context connection attempt first.");
      const signal = callerSignal ? AbortSignal.any([callerSignal, this.stop.signal]) : this.stop.signal;
      const credentials = await exchange(this.fetcher, pending.auth, callback, headless, signal);
      await this.writeCredentials(credentials);
      this.closePending();
      await this.attach(credentials);
      this.bb.rpc.experimental_invalidateAll();
      this.wakeService();
    });
  }

  startConnect(input: StartConnect, callbackPath: string) {
    return this.exclusive(async () => {
      await this.requireDisconnected();
      const endpoint = runnerEndpoint(input.runnerUrl);
      const name = runnerName(input.runnerName ?? "BB");
      const { baseUrl } = await this.readConfig();
      const origins = this.callbackOrigins(baseUrl);
      const callbackBase = input.callbackOrigin ?? origins[0];
      if (!callbackBase || !origins.includes(callbackBase)) {
        throw new RunnerError("Open Context Runner from this BB server to connect.", false, "untrusted_callback_origin");
      }
      const redirectUri = new URL(callbackPath, callbackBase).href;
      const auth = await beginAuthorization(this.fetcher, endpoint, name, redirectUri, this.stop.signal).catch(error => {
        if (error instanceof RunnerError) throw error;
        throw new RunnerError("BB could not reach Context to start the connection. Try connecting again.");
      });
      const expiresAt = Date.now() + authorizationTtl;
      await this.readConfig("initialize");
      await this.secrets.write(pendingBrowserFile, JSON.stringify({ auth, expiresAt }));
      this.closePending();
      this.lastError = undefined;
      this.scheduleBrowserExpiry(expiresAt);
      this.bb.rpc.experimental_invalidateAll();
      return { authorizeUrl: auth.authorizeUrl };
    });
  }

  finishBrowser(query: URLSearchParams, callerSignal: AbortSignal) {
    return this.exclusive(async () => {
      const pending = await this.browserAttempt();
      if (!pending) {
        const message = "Start a Context connection in BB first.";
        if (!this.connection) this.lastError = message;
        return message;
      }
      try {
        const error = query.get("error");
        if (!matchesBrowserState(pending.auth, query)) {
          throw new RunnerError("OAuth callback does not match this BB connection attempt.");
        }
        await this.readConfig("require");
        // Consume the matching browser attempt before any network I/O. The
        // CLI paste and loopback flows retain their existing retry behavior.
        await this.clearBrowserAttempt();
        if (error) {
          throw new RunnerError(error === "access_denied" ? "Connection cancelled in Context."
            : "Context did not grant authorization.");
        }
        const signal = AbortSignal.any([callerSignal, this.stop.signal]);
        const credentials = await exchange(this.fetcher, pending.auth, query, false, signal);
        await this.writeCredentials(credentials);
        await this.attach(credentials);
      } catch (error) {
        this.lastError = this.errorMessage(error, "Context Runner could not complete the connection.");
        return this.lastError;
      }

      // A failed or slow sync leaves a valid connection in place. Its error
      // is visible in status and the background service retries it.
      await this.syncOnce(AbortSignal.timeout(firstSyncTimeout), { claimLimit: 0 })
        .catch(() => undefined).finally(() => this.wakeService());
      return null;
    });
  }

  disconnect(callerSignal?: AbortSignal) {
    this.connectionStop.abort();
    return this.exclusive(async () => {
      this.closePending();
      await this.clearBrowserAttempt();
      await this.restoreConnection();
      const active = this.connection;
      await this.writeCredentials(null);
      this.connection = undefined;
      this.connectionStop = new AbortController();
      if (active) await this.bb.storage.kv.delete(this.statusKey(active.credentials));
      this.lastSync = this.lastError = this.reconciledInventory = this.reportError = this.reportRefusal = undefined;
      this.pendingDoneThreads.clear();
      this.lastOpenThreadIds = undefined;
      this.offPageIdleCursor = "";
      this.lastOffPageArchiveSweepAt = 0;
      this.targetCount = 0;
      this.wakeService();
      if (!active) {
        this.bb.rpc.experimental_invalidateAll();
        return "BB has no Context connection.";
      }
      const signal = callerSignal ? AbortSignal.any([callerSignal, this.stop.signal]) : this.stop.signal;
      const revoked = await revoke(this.fetcher, active.credentials, signal).catch(() => false);
      if (!revoked) {
        this.lastError = "Disconnected from Context on BB. To revoke the grant on Context, disconnect BB in Context Integrations.";
      }
      this.bb.rpc.experimental_invalidateAll();
      return this.lastError ?? "Disconnected from Context and revoked the OAuth grant.";
    });
  }

  config(values: Config) {
    return this.exclusive(() => this.saveConfig(values));
  }

  updateConfig(values: Settings) {
    return this.exclusive(() => this.applySettings(values));
  }

  private async applySettings(values: Settings) {
    const patch = Object.fromEntries(Object.entries(values).map(([key, value]) =>
      [key, value ?? (key === "priorityChain" ? [] : "")]));
    return this.saveConfig(patch);
  }

  private async saveConfig(values: Config) {
    if (values.baseUrl && !httpsUrl.safeParse(values.baseUrl).success) {
      throw new RunnerError("Use an HTTPS BB URL without a username or password.");
    }
    const stored = await this.bb.storage.kv.get<typeof configDefaults>("config");
    const previous = { ...configDefaults, ...stored };
    const { baseUrl, allowedRepos, ...defaults } = values;
    if (!settings.safeParse(Object.fromEntries(Object.entries(defaults).filter(([, value]) => value !== ""))).success) {
      throw new RunnerError("Check the provider, model, reasoning level, service tier and priority rules.");
    }
    const next = { ...previous, ...values };
    if (Object.keys(values).length) {
      if (!stored && values.allowedRepos === undefined &&
          (await this.secrets.read(credentialsFile) || await this.secrets.read(pendingBrowserFile))) {
        throw new RunnerError("Include the previous --allowed-repos value when restoring Context Runner config.");
      }
      await this.bb.storage.kv.set("config", next);
      if (next.allowedRepos !== previous.allowedRepos) {
        this.reconciledInventory = undefined;
        this.connectionStop.abort();
      }
      this.catalog = undefined;
      if (this.connection) this.connection.inventory = undefined;
      this.wakeService();
    }
    return next;
  }

  status() {
    return this.exclusive(async () => {
      await this.restoreConnection();
      const active = this.connection;
      const tracked = active?.scope ? this.journal.countThreads(active.scope) : 0;
      return {
        runnerVersion: manifest.version,
        runnerUrl: active?.credentials.runnerUrl ?? null,
        runnerName: active?.reportedName ?? active?.credentials.name ?? null,
        authorizationPending: Boolean(this.pending || await this.browserAttempt()),
        lastSync: this.lastSync ?? null,
        advertisedTargets: active ? this.targetCount : 0,
        trackedThreads: tracked,
        lastError: this.lastError ?? this.reportError ?? null,
      };
    });
  }

  uiStatus(): Promise<RunnerStatus> {
    return this.exclusive(async () => {
      await this.restoreConnection();
      const active = this.connection;
      const config = await this.readConfig();
      const { baseUrl, priorityChain } = config;
      const linkBase = baseUrl || this.bb.server.experimental_appUrl;
      const threadLinkBaseUrl = active && httpsUrl.safeParse(threadLinkBase(linkBase)?.href).data;
      const signal = this.stop.signal;
      const advertisedTargets = active?.workspaces ?? [];
      const trackedThreads: RunnerStatus["trackedThreads"] = [];
      if (active?.scope) {
        for (let offset = 0; trackedThreads.length < 100; offset += 100) {
          const tracked = this.journal.recentThreads(active.scope, offset);
          if (!tracked.length) break;
          const threadIds = tracked.map(row => row.threadId);
          const [open, archived] = await Promise.all([false, true].map(archived =>
            this.bb.sdk.threads.list({ threadIds, archived, limit: threadIds.length, signal })));
          const byId = new Map([...open, ...archived].map(thread => [thread.id, thread]));
          for (const row of tracked) {
            const thread = byId.get(row.threadId);
            if (!thread || thread.visibility !== "visible") continue;
            const url = threadUrl(linkBase, thread.id);
            trackedThreads.push({
              taskId: row.taskId, externalThreadId: thread.id, status: row.status,
              title: bounded(this.redact(thread.title ?? thread.titleFallback ?? ""), 256) || "Untitled thread",
              ...(url ? { url } : {}),
            });
            if (trackedThreads.length === 100) break;
          }
          if (tracked.length < 100) break;
        }
      }
      return {
        connected: Boolean(active), priorityChain,
        ...(threadLinkBaseUrl && { threadLinkBaseUrl }),
        resolvedDefault: active ? (await this.getCatalog(config, signal)).resolvedDefault : {},
        runnerUrl: active?.credentials.runnerUrl ?? null,
        runnerName: active ? this.redact(active.reportedName ?? active.credentials.name) : null,
        authorizationPending: Boolean(this.pending || await this.browserAttempt()),
        // Older receipts contain only a count. Wait for a fresh inventory.
        lastSync: active?.workspaces ? this.lastSync ?? null : null,
        lastError: this.lastError ?? this.reportError ?? null,
        defaultOrigin: this.callbackOrigins(baseUrl)[0] ?? null,
        advertisedTargets: advertisedTargets.map(target => ({ ...target, name: this.redact(target.name) })),
        trackedThreads,
      };
    });
  }

  private redact(text: string): string {
    return this.redactCredentials(this.connection && isHosted(this.connection.credentials.runnerUrl) ? redactPrivateLinks(text) : text);
  }

  private redactCredentials(text: string): string {
    const tokens = this.connection?.credentials.tokens;
    for (const value of [tokens?.access_token, tokens?.refresh_token]) {
      if (value) text = text.replaceAll(value, "[redacted]");
    }
    return redactSecrets(text);
  }

  private errorMessage(error: unknown, fallback: string): string {
    const message = (error instanceof RunnerError ? error : bbError(error))?.message;
    return message ? bounded(this.redact(message), 4000) : fallback;
  }

  private async targets(allowedRepos: string, signal: AbortSignal): Promise<TargetInventory> {
    const projects = [...await this.bb.sdk.projects.list({ includePersonal: true, signal })];
    const allow = repoAllowlist(allowedRepos);
    const verified = new Set<string>();
    const uncertain = new Set<string>();
    let snapshot: TargetInventory["snapshot"];
    let enrolled: Set<string> | undefined;
    // A remote-only grant covers the project's threads across hosts, so every
    // source must be a Git checkout. An aggregate workspace needs its own ID.
    for (const project of projects) {
      if (project.kind !== "standard" || allow.includes(project.id) ||
          !project.gitRemoteUrl || !allow.includes(project.gitRemoteUrl)) continue;
      // Rank hosts only after the granted projects are known. A failed listing
      // proves no removals, while a complete empty listing proves all of them.
      if (!snapshot) {
        snapshot = await listHosts(this.bb.sdk, signal);
        enrolled = snapshot.allHosts && new Set(snapshot.allHosts.map(host => host.id));
      }
      const ids = enrolled;
      const remaining = ids ? project.sources.filter(source => ids.has(source.hostId)) : project.sources;
      if (!remaining.length) {
        uncertain.add(project.id);
        continue;
      }
      const checkouts = await Promise.all(remaining.map(source => {
        // A remote grant needs positive verification of every source, even on the same host.
        return source === hostSource(project, source.hostId)
          ? this.gitSupport(project, source.hostId, signal)
          : this.hostGitSupport(source, signal);
      }));
      if (checkouts.every(git => git === true)) verified.add(project.id);
      else if (!checkouts.includes(false) && checkouts.includes("unknown")) uncertain.add(project.id);
    }
    // Keep an existing grant inside the wire window when SDK order changes.
    const previous = new Set(this.connection?.advertisedIds);
    const byPrevious = (a: Target, b: Target) => Number(previous.has(b.id)) - Number(previous.has(a.id));
    if (projects.length > targetLimit) projects.sort(byPrevious);
    const standard = projectTargets(projects, allow, verified);
    // Personal is its own target. A grant for a repository cannot authorize it.
    const personal = projects.filter(p => p.kind === "personal" && (!allow.length || allow.includes(p.id)));
    const eligible = [...standard, ...personal];
    const uncertainTargetIds = [...uncertain].sort();
    const capacity = targetLimit - uncertainTargetIds.filter(id => previous.has(id)).length;
    if (eligible.length > capacity) eligible.sort(byPrevious);
    return { projects: eligible.slice(0, capacity), uncertainTargetIds, snapshot };
  }

  private async hostGitSupport(source: Target["sources"][number], signal: AbortSignal): Promise<GitSupport> {
    try {
      const { git } = await this.host.call("gitSupport", { path: source.path }, { hostId: source.hostId, signal });
      return git;
    } catch {
      signal.throwIfAborted();
      return "unknown";
    }
  }

  private async gitSupport(project: Target, hostId: string, signal: AbortSignal): Promise<GitSupport> {
    const source = hostSource(project, hostId);
    const git = source ? await this.hostGitSupport(source, signal) : "unknown";
    if (typeof git === "boolean") return git;
    try {
      const { defaultWorktreeBaseBranch, checkout } = await this.bb.sdk.projects.branches({
        projectId: project.id, hostId, limit: "1", signal,
      });
      if (defaultWorktreeBaseBranch || checkout?.kind === "branch" || checkout?.kind === "detached" ||
          checkout?.kind === "unborn") return true;
      return "unknown";
    } catch (error) {
      signal.throwIfAborted();
      return (error as { code?: string })?.code === "not_git_repo" ? false : "unknown";
    }
  }

  private workspaces(projects: Target[]): Workspace[] {
    return projects.map(project => ({ id: project.id, name: bounded(project.name, 256) || project.id }));
  }

  private async advertisedWorkspaces(active: ConnectionState, projects: Target[], config: Defaults, signal: AbortSignal) {
    const rows = this.workspaces(projects);
    if (!active.client.supportsWorkspace) return rows;
    const { allHosts } = await this.getCatalog(config, signal);
    const enrolled = allHosts && new Map(allHosts.map(host => [host.id, host.online]));
    const next = new Map<string, { git: boolean; expires: number }>();
    const deadline = AbortSignal.any([signal, AbortSignal.timeout(4_000)]);
    const probes: (() => Promise<void>)[] = [];
    let budget = 192 * 1024 - Buffer.byteLength(JSON.stringify(rows));
    for (const [i, project] of projects.entries()) {
      const workspace: NonNullable<Workspace["workspace"]> = { kind: project.kind };
      rows[i].workspace = workspace;
      if (project.kind === "personal") continue;
      const { ids, source } = resolveWorkspace(project, enrolled);
      if (source) workspace.defaultHostId = source.hostId;
      if (!enrolled) continue;
      const inventory = fingerprint(project.id, project.updatedAt, project.sources);
      // Missing sources means unknown. A partial (or spuriously empty) array would assert removal.
      if (ids.size > hostLimit) continue;
      const sources = [...ids].map(hostId => ({ hostId, git: "unknown" as GitSupport }));
      const bytes = Buffer.byteLength(JSON.stringify(sources));
      if (sources.length && bytes > budget) continue;
      budget -= bytes;
      workspace.sources = sources;
      for (const row of sources) {
        const { hostId } = row;
        if (!enrolled.get(hostId)) continue;
        const key = fingerprint(inventory, hostId);
        const cached = this.gitCache.get(key);
        if (cached && cached.expires > Date.now()) {
          row.git = cached.git;
          next.set(key, cached);
          continue;
        }
        probes.push(async () => {
          if (deadline.aborted) return;
          const git = await this.gitSupport(project, hostId, deadline).catch(() => "unknown" as const);
          if (deadline.aborted || git === "unknown") return;
          row.git = git;
          next.set(key, { git, expires: Date.now() + 300_000 });
        });
      }
    }
    // Limit concurrent host calls even when a large inventory arrives at once.
    const pending = probes.values();
    await Promise.all(Array.from({ length: Math.min(8, probes.length) }, async () => {
      for (const probe of pending) await probe();
    }));
    signal.throwIfAborted();
    if (enrolled) this.gitCache = next;
    return rows;
  }

  private async threadPage(
    targets: ReadonlyMap<string, Target>, baseUrl: string | null, signal: AbortSignal,
    limit: number, byteBudget: number, request?: DirectoryRequest,
  ) {
    const threads: OpenThread[] = [];
    const activeBackgroundIds = new Set<string>();
    const query = request?.query?.toLowerCase();
    let offset = request?.offset ?? 0;
    let bytes = 0;
    for (;;) {
      const page = await this.bb.sdk.threads.list({ archived: false, limit: 100, offset, signal });
      for (const [index, thread] of page.entries()) {
        const project = targets.get(thread.projectId);
        if (!project || thread.deletedAt !== null || thread.visibility !== "visible" || !/^thr_[\w-]+$/.test(thread.id)) continue;
        if (thread.originPluginId === this.bb.pluginId && thread.status === "pending" &&
            !(this.connection?.scope && this.journal.tracked(this.connection.scope, thread.id))) continue;
        const title = bounded(this.redact(thread.title ?? thread.titleFallback ?? ""), 256) || "Untitled thread";
        if (query && !title.toLowerCase().includes(query)) continue;
        const row: OpenThread = {
          externalThreadId: thread.id, title, targetId: project.id, archived: false,
          targetName: bounded(project.name, 256) || project.id,
          url: threadUrl(baseUrl, thread.id), status: openStatus(thread), updatedAt: thread.updatedAt,
        };
        bytes += Buffer.byteLength(JSON.stringify(row)) + 1;
        if (bytes > byteBudget) return { threads, activeBackgroundIds, nextOffset: offset + index };
        if ((thread.activity?.activeBackgroundAgentCount ?? 0) > 0) activeBackgroundIds.add(thread.id);
        threads.push(row);
        if (threads.length === limit) {
          const nextOffset = page.length === 100 || index + 1 < page.length ? offset + index + 1 : undefined;
          return { threads, activeBackgroundIds, nextOffset };
        }
      }
      if (page.length < 100) return { threads, activeBackgroundIds };
      offset += page.length;
    }
  }

  private enabledTargets(projects: Target[], disabledTargetIds: readonly string[] = []) {
    const disabled = new Set(disabledTargetIds);
    return new Map(projects.filter(project => !disabled.has(project.id)).map(project => [project.id, project]));
  }

  private async recoverStart(scope: string, claimId: number, projectId: string, signal: AbortSignal) {
    for (const archived of [false, true]) {
      let offset = 0;
      for (;;) {
        const threads = await this.bb.sdk.threads.list({ originPluginId: this.bb.pluginId, projectId, archived, limit: 100, offset, signal });
        if (!threads.length) break;
        const all = await this.bb.sdk.threads.experimental_listPluginMetadata({ threadIds: threads.map(thread => thread.id), signal });
        const match = all.threads.find(row => row.metadata.contextClaim === fingerprint(scope, claimId));
        if (match) return match.threadId;
        if (threads.length < 100) break;
        offset += threads.length;
      }
    }
    return undefined;
  }

  private async spawn(command: Extract<Command, { kind: "start" }>, target: Target, scope: string, claimId: number, replacing: boolean, signal: AbortSignal) {
    const config = await this.readConfig("require");
    const { resolvedDefault, models, allHosts } = await this.getCatalog(config, signal);
    const { providerId: provider, model, reasoningLevel, serviceTier } = resolvedDefault;
    const options = command.options ?? {};
    const explicitModel = options.model && models.find(m => m.id === options.model && m.providerId === provider);
    const namedProvider = options.model && !explicitModel ? models.find(m => m.id === options.model)?.providerId : undefined;
    const providerId = options.providerId || namedProvider || provider;
    const changesProvider = Boolean(providerId && providerId !== provider);
    const selectedModel = options.model ?? (changesProvider ? undefined : model);
    const changesModel = Boolean(options.model && options.model !== model);
    const advertisedModel = providerId ? models.find(entry =>
      entry.id === selectedModel && entry.providerId === providerId) : undefined;
    const inheritedReasoning = changesModel || changesProvider
      ? reasoningLevel && advertisedModel?.reasoningLevels?.includes(reasoningLevel)
        ? reasoningLevel : advertisedModel?.defaultReasoningLevel
      : reasoningLevel || undefined;
    const execution = {
      providerId, model: selectedModel, reasoningLevel: options.reasoningLevel ?? inheritedReasoning,
      serviceTier: options.serviceTier ?? (changesModel || changesProvider ? advertisedModel?.defaultServiceTier : serviceTier),
      sessionOptions: options.sessionOptions,
    };
    const { workspaceMode, hostId, baseBranch, forkFrom } = options;
    const personal = target.kind === "personal";
    if (personal !== (workspaceMode === "personal")) {
      throw new RunnerError("Choose the personal project and personal workspace together.", true, "invalid_workspace");
    }
    if (baseBranch && (personal || workspaceMode === "checkout")) {
      throw new RunnerError("A Git worktree is required to use a base branch.", true, "invalid_workspace");
    }
    if ((!personal || hostId) && !allHosts) {
      throw new RunnerError("BB could not confirm enrolled hosts right now. BB will retry the start.");
    }
    const workspace = personal ? undefined : resolveWorkspace(target, new Map(allHosts?.map(h => [h.id, h.online])), hostId);
    const source = workspace?.source;
    if (!personal && !source) {
      throw new RunnerError(hostId === undefined ? "That host is no longer available." : "The project has no checkout on that host.", true, "invalid_host");
    }
    const effectiveHostId = personal ? hostId : source!.hostId;
    if (effectiveHostId) {
      const host = allHosts?.find(h => h.id === effectiveHostId);
      if (!host) {
        throw new RunnerError(personal ? "Choose a host enrolled in BB." : "That host is no longer available.", true, "invalid_host");
      }
      if (!host.online) throw new RunnerError("The selected host is offline right now. BB will retry the start.");
    }
    const checkGit = !personal && workspaceMode !== "checkout" && (!forkFrom || Boolean(workspaceMode || hostId || baseBranch));
    const git = checkGit ? await this.gitSupport(target, source!.hostId, signal) : undefined;
    signal.throwIfAborted();
    if (git === "unknown") {
      throw new RunnerError("BB could not confirm whether the checkout uses Git right now. BB will retry the start.");
    }
    if (baseBranch && git === false) {
      throw new RunnerError("A Git checkout is required to use a base branch.", true, "branch_requires_git");
    }
    if (workspaceMode === "worktree" && git === false) {
      throw new RunnerError("A Git checkout is required to use a Git worktree.", true, "worktree_requires_git");
    }
    const environment: Parameters<BbPluginApi["sdk"]["threads"]["spawn"]>[0]["environment"] = personal
      ? { type: "host", hostId, workspace: { type: "personal" } }
      : git === true ? { type: "host", hostId: source!.hostId, workspace: {
        type: "managed-worktree", baseBranch: baseBranch ? { kind: "named", name: baseBranch } : { kind: "default" },
      } } : hostId || workspaceMode === "checkout" || source !== workspace?.rawDefault
        ? { type: "host", hostId: source!.hostId, workspace: { type: "unmanaged", path: source!.path } }
        : { type: "project-default" };
    const pluginMetadata = {
      ...delegation(command),
      contextTaskId: command.taskId, workUrl: command.workUrl, runnerUrl: this.connection!.credentials.runnerUrl,
      targetId: target.id, contextClaim: fingerprint(scope, claimId),
    };
    if (forkFrom) {
      const original = await this.bb.sdk.threads.get({ threadId: forkFrom.externalThreadId, signal });
      if (!original || original.id !== forkFrom.externalThreadId || original.projectId !== target.id ||
          original.visibility !== "visible" || original.deletedAt !== null || original.archivedAt !== null) {
        throw new RunnerError("The fork source is outside the enabled BB project.", true);
      }
      if (providerId && original.providerId && providerId !== original.providerId) {
        throw new RunnerError("BB forks must use the source thread's provider.", true, "invalid_run_option");
      }
      // A fork has no dispatch hook until its first message. Record the new
      // thread before sending, so a lost response cannot duplicate the fork.
      const attemptToken = randomUUID();
      if (!this.journal.prepareSpawn(claimId, attemptToken)) throw new RunnerError("BB is recovering the previous fork.");
      const saved = this.journal.forkThread(claimId);
      const fork = saved ? await this.bb.sdk.threads.get({ threadId: saved, signal }) : await this.bb.sdk.threads.fork({
        sourceThreadId: original.id, sourceSeqEnd: forkFrom.upToSeq, title: command.title, pluginMetadata,
        ...(workspaceMode || hostId || baseBranch ? { environment } : {}),
      });
      if (fork.originPluginId !== this.bb.pluginId || fork.projectId !== target.id || fork.id === original.id || fork.visibility !== "visible" ||
          fork.deletedAt !== null || fork.archivedAt !== null) throw new RunnerError("BB returned an unexpected fork.", true);
      this.journal.saveFork(claimId, fork.id);
      signal.throwIfAborted();
      if (selectedModel || execution.reasoningLevel || execution.sessionOptions || execution.serviceTier) {
        await this.bb.sdk.threads.update({ threadId: fork.id, ...execution });
      }
      if (command.text.trim()) {
        await this.bb.sdk.threads.send({ threadId: fork.id, mode: "auto", ...execution,
          pluginSubmission: { pluginId: this.bb.pluginId, data: { scope, claimId, attemptToken } },
          input: options.plan ? planInput(command.text) : [{ type: "text", text: command.text, mentions: [] }] });
      }
      this.journal.saveThreadSettings(scope, fork.id, undefined, execution.serviceTier);
      return fork.id;
    }
    const attemptToken = randomUUID();
    // BB's dispatch hook records the winning thread before a turn can run.
    if (!this.journal.prepareSpawn(claimId, attemptToken)) {
      throw new RunnerError("BB already admitted this start. BB will recover its receipt on the next sync.");
    }
    if (replacing) {
      const oldId = await this.recoverStart(scope, claimId, target.id, signal);
      if (oldId) {
        const old = await this.bb.sdk.threads.get({ threadId: oldId, signal });
        if (old.status === "pending" && old.archivedAt === null) {
          const children = await this.bb.sdk.threads.childSummary({ threadId: old.id, signal });
          if (!children.nonDeletedChildCount) await this.bb.sdk.threads.archive({ threadId: old.id, signal });
        }
      }
    }
    signal.throwIfAborted();
    const prompt = `${command.title ? `Context task: ${command.title}\n` : ""}Context Huddle: ${command.workUrl}\nRequested by: ${command.authorName}\n\n${appendReplyGuidance(command.text)}`;
    const thread = await this.bb.sdk.threads.spawn({
      projectId: target.id, environment, title: command.title, ...execution,
      ...(options.plan ? { input: planInput(prompt) } : { prompt }),
      pluginSubmission: { pluginId: this.bb.pluginId, data: { scope, claimId, attemptToken } },
      pluginMetadata,
    });
    return thread.id;
  }

  private async followUpEvidence(threadId: string, reference: string, baseline: number | null, signal: AbortSignal) {
    const queue = await this.bb.sdk.threads.queuedMessages.list({ threadId, signal });
    const queued = queue.find(row => row.content.some(item => item.type === "text" && item.text === reference));
    if (queued) return queued.id;
    let beforeSeq: string | undefined;
    for (;;) {
      const events = await this.bb.sdk.threads.events.list({
        threadId, types: ["client/turn/requested"], afterSeq: baseline === null ? undefined : String(baseline),
        beforeSeq, limit: "100", order: "desc", signal,
      });
      if (events.some(event => event.type === "client/turn/requested" &&
          event.data.input.some(item => item.type === "text" && item.text === reference))) return true;
      if (events.length < 100) return false;
      beforeSeq = String(events[events.length - 1].seq);
    }
  }

  private async latestEvent(threadId: string, type: "turn/started" | "client/turn/requested", signal: AbortSignal) {
    const [event] = await this.bb.sdk.threads.events.list({
      threadId, types: [type], limit: "1", order: "desc", signal,
    });
    return event;
  }

  private async sendFollowUp(thread: Thread, command: Extract<Command, { kind: "message" }>, claimId: number, first: boolean, baseline: number | null, signal: AbortSignal) {
    const threadId = thread.id;
    const reference = followUpReference(claimId, command.taskId);
    const evidence = !first && await this.followUpEvidence(threadId, reference, baseline, signal);
    if (typeof evidence === "string") return { queuedMessageId: evidence };
    if (!evidence) {
      signal.throwIfAborted();
      const { model, reasoningLevel, serviceTier } = command.options ?? {};
      if (command.compactFirst && command.sendAt !== undefined) {
        throw new RunnerError("BB cannot compact and schedule the same message.", true);
      }
      if (command.options && Object.keys(command.options).length) {
        await updateThread(this.bb.sdk.threads, thread, command.options);
      }
      const result = await this.bb.sdk.threads.send({
        model, reasoningLevel, serviceTier: serviceTier ?? this.journal.threadSettings(this.connection!.scope!, threadId)?.serviceTier ?? undefined,
        compactFirst: command.compactFirst || undefined, sendAt: command.sendAt,
        threadId, mode: command.delivery === "steer" ? "steer-if-active" : command.delivery === "auto" ? "auto" : "queue-if-active",
        input: [{ type: "text", text: command.text, mentions: [] },
          { type: "text", text: reference, mentions: [], visibility: "agent-only" }],
      });
      if (result.delivery === "queued") return { queuedMessageId: result.queuedMessage.id };
    }
    // A sent request may also be awaiting provider acceptance. Never delay
    // journalling delivery if BB cannot supply the event yet.
    const records = await this.followUpEvents(threadId, baseline, signal).catch(() => []);
    return { turnId: matchFollowUp(records, reference, fingerprint(command.text))?.turnId };
  }

  private async pendingDeletion(thread: Thread, tracked: Tracking, claimId: number, id: string, signal: AbortSignal) {
    const pending = this.journal.queuedFollowUp(claimId);
    if (pending) {
      if (pending.queuedMessageId !== id) return;
    } else {
      // Pre-upgrade claims have only the hidden reference. Match before BB removes the entry.
      const reference = followUpReference(claimId, tracked.taskId);
      const queue = await this.bb.sdk.threads.queuedMessages.list({ threadId: thread.id, signal });
      if (!queue.some(row => row.threadId === thread.id && row.id === id && row.content.some(part =>
        part.type === "text" && part.text === reference))) return;
    }
    if (thread.status !== "idle" && thread.status !== "error") {
      const live = await currentTurn(this.bb.sdk.threads, thread.id, signal);
      // The prior execution may be active before BB has published its first turn event.
      if ((!live || !tracked.turnId || live === tracked.turnId) && (tracked.turnId || pending?.commandId || pending?.answerId)) {
        return { claimId, turn: tracked.turn, running: true, turnId: live ?? tracked.turnId ?? undefined, idleSeq: 0 };
      }
    }
    const [last] = await this.bb.sdk.threads.events.list({ threadId: thread.id, limit: "1", order: "desc", signal });
    // Zero means unresolved. An empty history must not replay the old failure after deletion.
    return { claimId, turn: tracked.turn, running: false, idleSeq: Math.max(1, last?.seq ?? 0) };
  }

  private async dispatch(
    command: ClaimedCommand, active: ConnectionState & { scope: string }, targets: Map<string, Target>,
    advertised: ReadonlySet<string>, base: string | null, signal: AbortSignal,
  ) {
    const { scope } = active;
    if (command.kind === "update_settings") {
      const { claim } = this.journal.claim(scope, command, null);
      if (!claim.status) await this.applySettings(command.settings);
      this.journal.acknowledgeSettings(claim, { contractVersion: version, outboxId: command.outboxId,
        taskId: command.taskId, status: "done", summary: "Updated the default model settings." });
      await this.flush(active, scope, targets, signal);
      return;
    }
    const target = targets.get(command.targetId);
    if (!target) throw new RunnerError("Context requested a BB project that is outside the runner's current targets.");
    const known = this.journal.lookup(scope, command);
    let existing: Thread | undefined;
    let tracked: Tracking | undefined;
    let nativeAnswer = false;
    if (command.kind !== "start" && !(known?.status && known.threadId)) {
      tracked = this.journal.tracked(scope, command.externalThreadId);
      if (tracked?.commandSeq === null) throw new RunnerError("BB could not check the thread history.");
      const sameTask = tracked?.taskId === command.taskId;
      // A first native answer or stop must be verified against live BB state below.
      nativeAnswer = !tracked && command.kind === "answer_interaction";
      const nativeControl = active.extendedSync && (command.kind === "control" || (!tracked && command.kind === "cancel"));
      const wasOffered = advertised.has(command.externalThreadId) ||
        this.journal.wasInDirectory(scope, command.externalThreadId, target.id);
      const stillNeedsThread = tracked && (tracked.status === "queued" || tracked.status === "running" || tracked.status === "waiting_for_input");
      if (!sameTask && stillNeedsThread && active.extendedSync) {
        throw new RunnerError("A Context command from another conversation still needs this BB thread.");
      }
      if (!sameTask && ((command.kind !== "message" && !nativeAnswer && !nativeControl) || !wasOffered || (tracked && !active.extendedSync))) {
        throw new RunnerError("Context requested a BB thread outside this task's scope.");
      }
      existing = await this.bb.sdk.threads.get({ threadId: command.externalThreadId, signal });
      if (!existing || existing.id !== command.externalThreadId || existing.projectId !== target.id ||
          (existing.archivedAt !== null && !(command.kind === "control" && command.action === "unarchive")) || existing.deletedAt !== null || existing.visibility !== "visible") {
        throw new RunnerError("Context requested a BB thread outside the advertised project.");
      }
      if (!sameTask && tracked && active.extendedSync && tracked.status === "idle" && tracked.idleSeq === 0 &&
          (existing.status !== "error" || (existing.activeBackgroundAgentCount ?? 0) > 0 || await this.threadOutputAllowed(existing.id, signal))) {
        throw new RunnerError("A Context command from another conversation still needs this BB thread.");
      }
      if (!sameTask && tracked && active.extendedSync && (tracked.status === "idle" || tracked.status === "pr_opened") &&
          ((existing.status !== "idle" && existing.status !== "error") || (existing.activeBackgroundAgentCount ?? 0) > 0)) {
        throw new RunnerError("A Context command from another conversation still needs this BB thread.");
      }
      if (!sameTask && tracked && active.extendedSync &&
          ((tracked.status === "idle" && tracked.idleSeq > 0) || tracked.status === "pr_opened") &&
          tracked.followUpClaimId === null) {
        if (existing.status === "idle") {
          let forwardedInteraction = false;
          if (tracked.status === "idle") {
            const [summary] = await this.bb.sdk.threads.list({ threadIds: [existing.id], archived: false, signal });
            if (summary?.hasPendingInteraction) {
              const interactions = await this.bb.sdk.threads.interactions.list({ threadId: existing.id, signal });
              for (const interaction of interactions.filter(row => row.status === "pending")) {
                if (await this.interactionAllowed(existing.id, tracked, interaction, signal)) {
                  if (await this.interaction(existing, interaction)) forwardedInteraction = true;
                }
              }
            }
          }
          if (!forwardedInteraction) {
            await this.reconcileAutomatedContinuations(scope, existing, tracked, signal);
          }
        } else if (existing.status === "error" && tracked.status === "idle") {
          await this.failure(existing, tracked);
        }
        const refreshed = this.journal.tracked(scope, existing.id, tracked.taskId);
        if (this.pendingDoneThreads.has(existing.id) ||
            (refreshed && (refreshed.status === "running" || refreshed.status === "waiting_for_input"))) {
          throw new RunnerError("A Context command from another conversation still needs this BB thread.");
        }
      }
    }

    const startEvent = existing && command.kind === "cancel"
      ? await this.latestEvent(existing.id, "turn/started", signal) : undefined;
    const baseline = command.kind === "cancel" ? startEvent?.seq ?? 0
      : existing && command.kind === "message" && !known
        ? (await this.latestEvent(existing.id, "client/turn/requested", signal))?.seq ?? 0 : null;
    const { claim, first } = this.journal.claim(scope, command, baseline);
    const reportCommandFailure = async (summary: string, rejectedAfterAdmission = false, code?: Report["startFailureCode"]) => {
      if (!this.journal.failCommand(claim, target.id, {
        contractVersion: version, outboxId: command.outboxId, taskId: command.taskId, status: "failed", summary,
        startFailureCode: code,
        externalThreadId: command.kind === "start" ? undefined : existing?.id ?? claim.threadId ?? undefined,
      }, rejectedAfterAdmission)) {
        throw new RunnerError("BB admitted this start. BB will recover its receipt on the next sync.");
      }
      await this.flush(active, scope, targets, signal);

    };
    if (claim.failureSummary) return reportCommandFailure(claim.failureSummary, false, claim.startFailureCode ?? undefined);
    if (command.kind !== "start" && command.optionRefusal && !claim.threadId) return reportCommandFailure(command.optionRefusal);

    let externalThreadId = claim.threadId;
    let status = claim.status;
    const completed = Boolean(status && externalThreadId);
    let control: Awaited<ReturnType<typeof answerInteraction>> | undefined;
    let acceptedTurnId: string | undefined;
    let precedingId: string | undefined;
    let queuedMessageId: string | undefined;
    let deleted: Awaited<ReturnType<Runner["pendingDeletion"]>>;
    let awaitingStart = false;
    let executionBaseline: number | undefined;
    let privateBeforeRetry = false;
    let retryKey: string | undefined;
    let dispatchedAt: number | undefined;
    if (!completed) {
      try {
        if (command.kind === "start") {
          if (!first) {
            // New attempts can only be recovered by their admission receipt.
            // An unadmitted pending BB row has never run the Context brief.
            externalThreadId = claim.threadObserved ??
              (claim.attemptToken ? null : await this.recoverStart(scope, claim.id, target.id, signal) ?? null);
          }
          if (!externalThreadId && claim.spawnRequested && !claim.attemptToken) {
            throw new RunnerError("BB cannot confirm an earlier start. Check the project and original command before starting another thread.");
          }
          if (!externalThreadId) {
            if (command.optionRefusal) throw new RunnerError(command.optionRefusal, true, "invalid_run_option");
            dispatchedAt = Date.now();
            externalThreadId = await this.spawn(command, target, scope, claim.id, Boolean(claim.attemptToken), signal);
          }
          status = command.options?.forkFrom && !command.text.trim() ? "idle" : "running";
          if (claim.threadObserved) {
            const original = await this.bb.sdk.threads.get({ threadId: claim.threadObserved, signal }).catch(error => {
              if (error?.code === "thread_not_found") return undefined;
              throw error;
            });
            if (!original || original.deletedAt !== null) status = "failed";
          }
        } else if (existing) {
          externalThreadId = existing.id;
          // Native answers and retries attach to an existing thread. Never
          // replay its earlier history as a result of this command.
          if (nativeAnswer || (command.kind === "control" && command.action === "retry")) {
            const [last] = await this.bb.sdk.threads.events.list({ threadId: existing.id, order: "desc", limit: "1", signal });
            executionBaseline = last?.seq;
            if (!nativeAnswer && tracked?.taskId === command.taskId && tracked.status === "failed") {
              privateBeforeRetry = await this.privateInputSeq(tracked, signal, tracked.failedSeq ?? undefined) !== undefined;
            }
          }
          if (command.kind === "control") {
            if (command.action === "queue_delete" && tracked?.taskId === command.taskId && tracked.awaitingTurnStart) {
              const claimId = this.journal.queuedClaimId(scope, tracked);
              if (claimId !== undefined) deleted = await this.pendingDeletion(existing, tracked, claimId,
                command.controlParams!.queuedMessageId!, signal);
            }
            const { skipped, queuedMessageId: retryId, retryKey: queuedRetryKey, ...progress } = await applyControl(this.bb.sdk.threads, existing, command, signal);
            if (skipped) deleted = undefined;
            if (deleted) {
              progress.status = deleted.running ? "running" : "idle";
              progress.turnId = deleted.turnId;
            } else if (!skipped && command.action === "queue_delete" && tracked?.awaitingTurnStart) {
              // The preceding turn may still be running, but this follow-up remains queued.
              progress.status = "queued";
            }
            status = progress.status;
            if (command.action === "retry" && (progress.turnStartedAt !== undefined || status === "queued")) {
              queuedMessageId = retryId;
              retryKey = queuedRetryKey;
              acceptedTurnId = progress.turnId;
              dispatchedAt = progress.turnStartedAt;
              awaitingStart = status === "queued";
            } else {
              // Lifecycle and queue receipts never replace the execution being observed.
              control = { applied: false, progress };
              this.journal.saveThreadSettings(scope, existing.id, progress.archived,
                command.action === "update" && !skipped ? command.controlParams?.serviceTier : undefined);
            }
          } else if (command.kind === "answer_interaction") {
            dispatchedAt = Date.now();
            if (nativeAnswer && !command.expectedTurnId) {
              return reportCommandFailure("Read the current BB question and include its turn ID.");
            }
            control = await answerInteraction(this.bb.sdk.threads, existing, command, text => this.redact(text), signal);
            status = control.progress.status;
          } else if (command.kind === "cancel") {
            const live = await activeTurn(this.bb.sdk.threads, existing.id, signal);
            const startedAt = live.startedAt ?? (startEvent?.scope?.kind === "turn" &&
              startEvent.scope.turnId === live.turnId ? startEvent.createdAt : undefined) ??
              (live.turnId && tracked?.turnId === live.turnId ? tracked.turnStartedAt : undefined);
            const settled = tracked && (tracked.status === "idle" || tracked.status === "done" || tracked.status === "failed");
            const newerThanStop = command.createdAt !== undefined && startedAt != null && startedAt > command.createdAt;
            const changed = command.expectedTurnId ? command.expectedTurnId !== live.turnId
              : newerThanStop || settled || (live.turnId && tracked?.turnId && tracked.turnId !== live.turnId);
            // Without prior tracking, a matching ID cannot override the stop's timestamp.
            const unverified = !tracked && (command.createdAt === undefined ? !command.expectedTurnId : startedAt == null);
            if (!tracked && (existing.status !== "active" || !live.turnId)) {
              status = "idle";
            } else if (existing.status === "idle" || existing.status === "error" || existing.status === "stopping") {
              status = "cancelled";
            } else if (changed || (!tracked && newerThanStop) || unverified || claim.baseline !== baseline) {
              status = "running";
              control = { applied: false, progress: { status, turnId: live.turnId,
                summary: unverified ? "Skipped stop because BB could not verify the requested turn."
                  : "Skipped stop because the thread moved on to a newer turn." } };
            } else {
              signal.throwIfAborted();
              await this.bb.sdk.threads.stop({ threadId: existing.id, signal });
              status = "cancelled";
            }
          } else {
            const inFlight = existing.status !== "idle" && existing.status !== "error";
            const turnId = inFlight ? await currentTurn(this.bb.sdk.threads, existing.id, signal) : undefined;
            if (command.expectedTurnId && inFlight && command.expectedTurnId !== turnId) {
              status = "failed";
              control = { applied: false, progress: { status, turnId,
                summary: "Skipped message because the coding thread had already moved on to a newer turn." } };
            } else {
              dispatchedAt = Date.now();
              const sent = await this.sendFollowUp(existing, command, claim.id, first, claim.baseline, signal);
              acceptedTurnId = sent.turnId;
              queuedMessageId = sent.queuedMessageId;
              this.journal.saveThreadSettings(scope, existing.id, undefined, command.options?.serviceTier);
              if (!acceptedTurnId && (queuedMessageId || inFlight || command.sendAt !== undefined || command.compactFirst)) {
                awaitingStart = true;
                precedingId = turnId;
              }
              status = command.sendAt !== undefined && !inFlight && awaitingStart ? "queued" : "running";
            }
          }
        }
      } catch (error) {
        const refusal = error instanceof RunnerError ? error : bbError(error);
        if (!refusal?.definitive) {
          if (command.kind === "start") this.journal.retryPreflight(claim.id);
          throw error;
        }
        if (command.kind === "answer_interaction" || command.kind === "control" || command.kind === "message") return reportCommandFailure(refusal.message);
        const code = startFailureCode.safeParse(refusal.code).data;
        if (command.kind === "start" && !externalThreadId && (code || active.extendedSync || active.acceptsRunOptions)) {
          const rejectedAfterAdmission = refusal.code === "dispatch_rejected" || refusal.code === "dispatch_hook_failed";
          await reportCommandFailure(refusal.message, rejectedAfterAdmission, code);
          return;
        }
        this.journal.release(claim);
        throw refusal;
      }
      if (!externalThreadId || !status) {
        throw new RunnerError("A BB command was interrupted before its result could be confirmed. Check the thread in BB.");
      }
      if (!first) this.reconciledInventory = undefined;
    }
    if (!externalThreadId || !status) throw new RunnerError("BB could not confirm delivery of a Context command.");
    // Turn IDs live on BB events, not on the thread DTO. A delayed event must
    // never prevent journalling an already dispatched command.
    const initial = !completed && (command.kind === "start" || acceptedTurnId || control?.applied) && status === "running"
      ? await activeTurn(this.bb.sdk.threads, externalThreadId, signal).catch(() => undefined) : undefined;
    const turnId = acceptedTurnId ?? control?.progress.turnId ?? initial?.turnId;
    const turnStartedAt = status === "running" && !awaitingStart && !completed
      ? (initial?.turnId === turnId ? initial?.startedAt : undefined) ??
        (tracked?.turnId === turnId ? tracked?.turnStartedAt ?? undefined : undefined) ?? dispatchedAt : undefined;
    const report = {
      contractVersion: version, outboxId: command.outboxId, taskId: command.taskId, status, turnId, turnStartedAt, ...control?.progress,
      externalThreadId, externalThreadUrl: threadUrl(base, externalThreadId),
      // A retry, message or answer from Context restarts a failed task explicitly.
      ...(!completed && tracked?.taskId === command.taskId && tracked.status === "failed" && status === "running" &&
        command.kind !== "cancel" && (!control || control.applied) ? { recoveredFromFailed: true } : {}),
    } as const;
    if (completed) this.journal.enqueue(scope, `ack:${command.outboxId}`,
      { ...report, ...this.journal.receiptDetails(claim.id) }, target.id);
    else if ((control && (!nativeAnswer || !control.applied)) || command.kind === "cancel") {
      this.journal.acknowledgeControl(claim, target.id, report, control?.applied || status === "cancelled", deleted);
    } else this.journal.complete(claim, target.id, report, command.kind === "message" ? fingerprint(command.text) : null,
      !active.extendedSync, { startedAt: turnStartedAt,
        precedingId, awaitingStart, queuedMessageId, nativeAnswer, executionBaseline, retryKey, privateBeforeRetry });
    await this.flush(active, scope, targets, signal);
    return externalThreadId;
  }

  private refuseLegacyReplays(
    scope: string, commands: readonly ClaimedCommand[], targets: ReadonlyMap<string, Target>,
  ): Set<ClaimedCommand> {
    const refused = new Set<ClaimedCommand>();
    for (const command of commands) {
      if (command.kind === "update_settings" || !targets.has(command.targetId)) continue;
      let known: ReturnType<Journal["lookup"]>;
      try {
        known = this.journal.lookup(scope, command);
      } catch {
        continue; // Normal dispatch reports identity conflicts.
      }
      if (!known?.legacyRunOptionsRefused) continue;
      refused.add(command);
      const summary = command.optionRefusal ??
        "An earlier BB runner already handled this start without recording run options. Start a new task to apply them.";
      const queued = this.journal.refuseLegacyReplay(scope, command, known.baseline, {
        contractVersion: version, outboxId: command.outboxId, taskId: command.taskId, status: "failed",
        externalThreadId: known.threadId ?? known.threadObserved ?? undefined, summary,
      });
      if (!queued) this.lastError = summary;
    }
    return refused;
  }

  private async flush(active: ConnectionState, scope: string, targets: Map<string, Target>, signal: AbortSignal) {
    const blockedThreads = new Set<string>();
    let after = 0;
    let lastError: string | undefined;
    for (;;) {
      const page = this.journal.pending(scope, after);
      if (!page.length) break;
      for (const { id, acknowledgement, ownershipChecked, projectId: reportedProjectId, legacyCommand, legacyStatus, trackingTurn, trackingIdleSeq, report } of page) {
        after = id;
        signal.throwIfAborted();
        // A live event can flush another thread before its first upgraded sync.
        if (!acknowledgement && !ownershipChecked) {
          if (!report.externalThreadId || !report.taskId || !this.journal.tracked(scope, report.externalThreadId, report.taskId)) {
            this.journal.confirm(id);
          }
          continue;
        }
        const connectionAck = !reportedProjectId && !report.externalThreadId && !!report.outboxId && report.status === "done";
        if (!connectionAck && !active.extendedSync && ((report.status === "idle" && !legacyStatus) || (!report.externalThreadId && !report.startFailureCode && !active.acceptsRunOptions))) continue;
        const deliveryReport = !active.extendedSync && report.status === "idle" && legacyStatus
          ? { ...report, status: legacyStatus }
          : report;
        const tracked = report.externalThreadId ? this.journal.tracked(scope, report.externalThreadId, report.taskId) : undefined;
        let projectId = reportedProjectId ?? tracked?.projectId;
        if (tracked && !projectId) {
          const thread = await this.bb.sdk.threads.get({ threadId: tracked.threadId, signal }).catch(() => undefined);
          if (!thread) continue;
          projectId = thread.projectId;
          this.journal.setProject(scope, thread.id, projectId);
        }
        if (!connectionAck && (!projectId || !targets.has(projectId))) continue;
        const deliveryKey = report.externalThreadId ?? report.outboxId!;
        if (blockedThreads.has(deliveryKey)) continue;
        try {
          await this.sendReport(active, deliveryReport, tracked?.answerId ?? tracked?.commandId, Boolean(legacyCommand), acknowledgement, signal);
          const legacyDone = (deliveryReport.status === "done" || deliveryReport.status === "idle") &&
            report.externalThreadId && report.taskId
            ? {
              scope,
              threadId: report.externalThreadId,
              taskId: report.taskId,
              trackingTurn,
              trackingIdleSeq,
              outboxId: report.outboxId,
              sent: deliveryReport.status === "done",
            }
            : undefined;
          if (report.recoveredFromFailed) this.journal.settleRecovery(scope, report.externalThreadId!, report.taskId!, true);
          this.journal.confirm(id, legacyDone);
        } catch (error) {
          if (error instanceof RunnerError && error.definitive) {
            this.journal.confirm(id);
            if (report.recoveredFromFailed) this.journal.settleRecovery(scope, report.externalThreadId!, report.taskId!, false, !!report.prUrl);
            // Older Context servers keep failed tasks closed. Nothing was lost, so the sync stays healthy.
            if (!report.recoveredFromFailed || acknowledgement || !recoveryRefusals.has(error.code ?? "")) {
              this.reportRefusal = error.message;
            }
          } else {
            blockedThreads.add(deliveryKey);
            lastError = this.errorMessage(error, "A BB thread update failed. BB will retry it.");
          }
        }
      }
    }
    this.reportError = this.reportRefusal ?? lastError;
  }

  private async deliverReport(active: ConnectionState, report: Report, signal: AbortSignal) {
    try {
      await active.client.report(report, signal);
    } catch (error) {
      // An older Context server rejects an unrecognized fullReport before it judges summary length.
      // Remove fullReport and keep the same reportId. Shrink the summary only if that retry is also refused.
      const withoutFullReport = this.rejectedFullReport(report, error);
      if (withoutFullReport) {
        try {
          await active.client.report(withoutFullReport, signal);
          return;
        } catch (retryError) {
          await this.deliverLegacySummary(active, withoutFullReport, retryError, signal);
          return;
        }
      }
      await this.deliverLegacySummary(active, report, error, signal);
    }
  }

  private rejectedFullReport(report: Report, error: unknown): Report | undefined {
    if (!report.fullReport || !(error instanceof RunnerError)) return;
    const unrecognized = error.code === "runner_input_invalid" || error.code === "-32602";
    if (!unrecognized && error.code !== "http_413") return;
    const { fullReport: _fullReport, ...withoutFullReport } = report;
    return withoutFullReport;
  }

  private async deliverLegacySummary(active: ConnectionState, report: Report, error: unknown, signal: AbortSignal) {
    if (!(error instanceof RunnerError) || (error.code !== "runner_input_invalid" && error.code !== "-32602") ||
        !report.summary || report.summary.length <= LEGACY_SUMMARY_LIMIT) throw error;
    const { fullReport: _fullReport, ...withoutFullReport } = report;
    await active.client.report({ ...withoutFullReport, summary: boundSummary(report.summary, LEGACY_SUMMARY_LIMIT) }, signal);
  }

  private async sendReport(active: ConnectionState, report: Report, savedCommandId: string | null | undefined, legacyCommand: boolean, acknowledgement: boolean, signal: AbortSignal) {
    // Include reports queued before the upgrade, and filter before all compatibility retries.
    if (report.externalThreadUrl && (!httpsUrl.safeParse(report.externalThreadUrl).success ||
        !sharedThreadLink(active, report.externalThreadUrl))) {
      report = { ...report, externalThreadUrl: undefined };
    }
    if (acknowledgement || !report.reportId || !report.taskId) return this.deliverReport(active, report, signal);
    const { outboxId, ...taskReport } = report;
    if (!active.extendedSync) return this.deliverReport(active, taskReport, signal);
    const commandId = outboxId ?? savedCommandId;
    if (!commandId) return this.deliverReport(active, taskReport, signal);
    try {
      await this.deliverReport(active, { ...taskReport, outboxId: commandId }, signal);
    } catch (error) {
      if ((outboxId && !legacyCommand) || !(error instanceof RunnerError) || error.code !== "runner_task_unavailable") throw error;
      await this.deliverReport(active, taskReport, signal);
    }
  }

  private async observe(
    thread: Pick<Thread, "id" | "projectId"> & { updatedAt?: number; archivedAt?: number | null },
    progress: Progress,
    observation: string,
    extraObservation?: string,
    taskId?: string,
    cursor?: ObservationCursor,
    legacyStatus?: Report["status"],
    failure?: FailurePoint,
  ): Promise<boolean> {
    await this.restoreConnection();
    const active = this.connection;
    if (!active?.scope) return false;
    const tracked = this.journal.tracked(active.scope, thread.id, taskId);
    // An archive changes visibility independently of execution and PR state.
    if (thread.archivedAt != null) {
      progress = { ...progress, archived: true };
      if (progress.status === "idle" || progress.status === "pr_opened") {
        extraObservation ??= `archived:${thread.archivedAt}`;
      }
    }
    if (!tracked || tracked.commandSeq === null) return false;
    if (!isObservingTaskStatus(tracked.status)) {
      if (tracked.status !== "done") return false;
      const legacyDoneUpgrade = (!tracked.prUrl || !tracked.prStateVerified) &&
        (progress.status === "idle" || progress.status === "running");
      if (progress.status !== "done" && !legacyDoneUpgrade) return false;
    }
    const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    const settings = await this.readConfig("require");
    const inventory = await this.targets(settings.allowedRepos, signal);
    const scope = active.scope;
    await this.readSharingPolicy(active, inventory, settings, signal);
    if (active.scope !== scope) return false;
    const targets = this.enabledTargets(inventory.projects, active.disabledTargetIds);
    const projectId = tracked.projectId ?? thread.projectId;
    if (projectId !== thread.projectId) return false;
    this.journal.setProject(active.scope, thread.id, projectId);
    if (!targets.has(projectId)) {
      // A remote-only grant may be skipped while its host is unavailable.
      // Re-read the thread on the next sync even if the host is back by then.
      this.reconciledInventory = undefined;
      return false;
    }
    const key = fingerprint(thread.id, tracked.taskId, observation);
    const extraKey = extraObservation && fingerprint(thread.id, tracked.taskId, extraObservation);
    const base = settings.baseUrl || this.bb.server.experimental_appUrl;
    if (progress.status === "running" || progress.status === "waiting_for_input") this.activeBurstUntil = Date.now() + 60_000;
    if (progress.status === "running" && (progress.turnId || tracked.followUpClaimId === null)) {
      const live = await activeTurn(this.bb.sdk.threads, thread.id, signal).catch(() => undefined);
      progress.turnId ??= live?.turnId;
      progress.turnStartedAt ??= (live?.turnId === progress.turnId ? live?.startedAt : undefined) ??
        (tracked.turnId === progress.turnId ? tracked.turnStartedAt ?? undefined : undefined) ??
        (progress.turnId && progress.turnId !== tracked.turnId ? Date.now() : undefined);
    }
    const effectiveLegacyStatus = legacyStatus ?? (progress.status === "idle" && !active.extendedSync ? "running" : null);
    this.journal.observe(active.scope, key, {
      contractVersion: version,
      taskId: tracked.taskId, externalThreadId: thread.id, externalThreadUrl: threadUrl(base, thread.id),
      outboxId: tracked.answerId ?? tracked.commandId ?? undefined, ...progress,
      ...(tracked.recovering && progress.status !== "failed" ? { recoveredFromFailed: true } : {}),
    }, Boolean(tracked.legacyCommand), extraKey, progress.status, cursor, effectiveLegacyStatus, failure);
    await this.flush(active, active.scope, targets, signal);
    return true;
  }

  private async linkedPullRequest(environmentId: string | null) {
    if (!environmentId) return undefined;
    try {
      const rows = await this.bb.sdk.plugins.callRpc({
        pluginId: "bb--github-pr-status", method: "pullRequests", input: { keys: [environmentId] },
        outputSchema: linkedPullRequests, signal: AbortSignal.any([this.stop.signal, AbortSignal.timeout(5_000)]),
      });
      const row = linkedPullRequests.parse(rows)[environmentId];
      const pr = row?.outcome === "available" ? row.pullRequest : undefined;
      if (pr && gitHubPullRequestUrl.safeParse(pr.url).success) {
        const key = `${environmentId}:${pr.url}`;
        const commitSha = pr.headRefOid ?? pr.commitSha;
        if (this.pullRequestLookups.has(key)) {
          this.pullRequestLookups.set(key, { checkedAt: Date.now(), result: { kind: "available", state: pr.state, commitSha } });
        }
        return { url: pr.url, state: pr.state, commitSha };
      }
    } catch {
      // A BB installation can omit GitHub PR Status, or its workspace can be offline.
    }
  }

  private async hasQueuedFollowUp(thread: Thread, signal: AbortSignal, reference?: string) {
    try {
      const queued = await this.bb.sdk.threads.queuedMessages.list({ threadId: thread.id, signal });
      return queued.some(message => message.originPluginId === this.bb.pluginId && message.content.some(item =>
        item.type === "text" && (reference ? item.text === reference : /^Context follow-up reference: [0-9a-f]{16}$/.test(item.text))));
    } catch (error) {
      if ((error as { code?: string } | null)?.code === "thread_not_found") {
        await this.observe(thread, { status: "failed", summary: "The coding thread is no longer available in BB." }, "thread-removed");
        return true;
      }
      throw error;
    }
  }

  private async *eventPages(query: EventQuery, order: "asc" | "desc") {
    let { afterSeq, beforeSeq } = query;
    for (;;) {
      query.signal?.throwIfAborted();
      const records = await this.bb.sdk.threads.events.list({ ...query, afterSeq, beforeSeq, order, limit: "100" });
      if (!records.length) return;
      yield records;
      if (records.length < 100) return;
      const cursor = String(records[records.length - 1].seq);
      if (order === "asc") {
        if (afterSeq !== undefined && Number(cursor) <= Number(afterSeq)) throw new RunnerError("BB event history did not advance.");
        afterSeq = cursor;
      } else {
        if (beforeSeq !== undefined && Number(cursor) >= Number(beforeSeq)) throw new RunnerError("BB event history did not advance.");
        beforeSeq = cursor;
      }
    }
  }

  private async followUpEvents(threadId: string, baseline: number | null, signal: AbortSignal) {
    const records: ThreadEvents = [];
    for await (const page of this.eventPages({
      threadId, afterSeq: baseline === null ? undefined : String(baseline), signal,
      types: ["client/turn/requested", "client/turn/rejected", "turn/input/accepted", "turn/completed", "system/error", "provider/error"],
    }, "asc")) records.push(...page);
    return records;
  }

  private async observeFollowUp(
    thread: Thread, tracked: Tracking, event?: { requestId: string; category?: string } | { interaction: Interaction } | { active: true },
  ): Promise<boolean> {
    const { followUpClaimId, followUpBaseline, followUpTextHash } = tracked;
    if (followUpClaimId === null || followUpBaseline === null) return false;
    const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    let records: ThreadEvents;
    try {
      records = await this.followUpEvents(thread.id, followUpBaseline, signal);
    } catch (error) {
      if ((error as { code?: string })?.code !== "thread_not_found") throw error;
      await this.observe(thread, { status: "failed", summary: "The coding thread is no longer available in BB." }, "thread-removed");
      return false;
    }
    const reference = followUpReference(followUpClaimId, tracked.taskId);
    const match = matchFollowUp(records, reference, followUpTextHash);
    // The preceding turn can block the queue on a question. Forward only
    // its live interaction, leaving acceptance and output tied to the reference.
    if (!match?.acceptance && event && "interaction" in event && tracked.awaitingTurnStart) {
      const { interaction } = event;
      if (interaction.status === "pending" && interaction.threadId === thread.id &&
          interaction.turnId && (!tracked.turnId || interaction.turnId === tracked.turnId) &&
          (interaction.expiresAt == null || interaction.expiresAt > Date.now()) &&
          (await activeTurn(this.bb.sdk.threads, thread.id, signal)).turnId === interaction.turnId) {
        return this.interaction(thread, interaction);
      }
    }
    if (!match) return false;
    const { approvedInput, request, acceptance, turnId } = match;
    const { requestId } = request.data;
    if (event && "requestId" in event && event.requestId !== requestId) return false;
    const completion = acceptance && turnId !== undefined ? records.find(record => record.type === "turn/completed" &&
      record.scope.kind === "turn" && record.scope.turnId === turnId && record.seq > acceptance.seq) : undefined;
    const rejected = records.find(record => record.type === "client/turn/rejected" && record.seq > request.seq &&
      record.data.requestId === requestId);
    const lastRequest = records.findLast(record => record.type === "client/turn/requested");
    const soleFailureCandidate = thread.status === "error" && lastRequest === request;
    const exited = acceptance && !completion
      ? records.findLast(record => record.type === "system/error" && record.seq > acceptance.seq &&
        record.data.code === "provider_process_exited" &&
        (record.scope.kind === "turn" ? record.scope.turnId === turnId : soleFailureCandidate))
      : undefined;
    const observation = `follow-up:${followUpClaimId}:${requestId}`;
    const reportedTurn = this.connection?.liveReads ? turnId : undefined;
    // BB can group queued messages or steer new input into a running turn.
    const { inputGroups, target } = request.data;
    const mixedInput = (inputGroups && inputGroups.length > 1
        ? !this.approvedFollowUpGroups(thread.id, tracked, followUpClaimId, inputGroups)
        : approvedInput && !approvedFollowUpText(inputGroups?.[0] ?? request.data.input, approvedInput)) ||
      (turnId !== undefined && (target.kind === "auto" || target.kind === "steer") && target.expectedTurnId === turnId) ||
      records.some(record => record.type === "turn/input/accepted" && record.scope.kind === "turn" &&
        record.scope.turnId === turnId && record.data.clientRequestId !== requestId);
    if ((event && "requestId" in event) || rejected || exited ||
        (completion?.type === "turn/completed" && completion.data.status !== "completed")) {
      const reason = rejected?.type === "client/turn/rejected" ? rejected.data.reason : undefined;
      const turnErrors = acceptance ? records.filter(record => (record.type === "provider/error" || record.type === "system/error") &&
        record.scope.kind === "turn" && record.scope.turnId === turnId && record.seq > acceptance.seq &&
        (!completion || record.seq <= completion.seq)) : [];
      const recordedError = turnErrors.at(-1);
      const providerError = turnErrors.findLast(record => record.type === "provider/error" && record.data.errorInfo &&
        record.data.errorInfo.category !== "unknown");
      const liveCategory = event && "category" in event ? event.category : undefined;
      const recordedCategory = providerError?.type === "provider/error" ? providerError.data.errorInfo?.category : undefined;
      const category = liveCategory && liveCategory !== "unknown" ? liveCategory : recordedCategory;
      const knownReason = providerFailure(reason ? rejectedReasons.get(reason) ?? category : category);
      const summary = knownReason ?? (exited ? "The coding provider stopped before the turn finished. Open BB to retry." : defaultThreadFailure);
      const detail = mixedInput ? undefined
        : rejected?.type === "client/turn/rejected" ? rejected.data.message
        : recordedError?.type === "provider/error" || recordedError?.type === "system/error" ? recordedError.data.message
        : exited?.type === "system/error" && exited.scope.kind === "turn" ? exited.data.message : undefined;
      const diagnostic = this.failureSummary(detail, summary);
      const described = knownReason && diagnostic !== summary ? `${summary} ${diagnostic}` : diagnostic;
      const failedSeq = (completion ?? rejected ?? exited ?? recordedError)?.seq;
      const failure = failedSeq === undefined ? undefined
        : await this.failurePoint(thread.id, tracked, signal, { seq: failedSeq, turnId, requestId });
      await this.observe(thread, { status: "failed", summary: described, turnId: reportedTurn }, observation,
        undefined, undefined, undefined, undefined, failure);
      return false;
    }
    if (!acceptance || !turnId) return thread.status !== "error";
    if (tracked.awaitingTurnStart) this.journal.acceptFollowUp(followUpClaimId, turnId);
    const hasBackgroundAgents = (thread.activeBackgroundAgentCount ?? 0) > 0;
    if (completion && hasBackgroundAgents) {
      if (mixedInput) {
        const scope = this.connection?.scope;
        if (tracked.status === "waiting_for_input") {
          await this.observe(thread, { status: "running", turnId: reportedTurn }, `${observation}:running`, undefined, tracked.taskId, { idleSeq: completion.seq, waitingBackground: true });
        } else if (scope) {
          this.journal.setWaitingBackground(scope, thread.id, tracked.taskId, true, completion.seq);
        }
        return false;
      }
      let text: string | null = null;
      for await (const items of this.eventPages({
        threadId: thread.id, types: ["item/completed"], afterSeq: String(acceptance.seq),
        beforeSeq: String(completion.seq), signal,
      }, "desc")) {
        const item = items.find(record => record.type === "item/completed" && record.scope.kind === "turn" &&
          record.scope.turnId === turnId && record.data.item.type === "agentMessage" && !record.data.item.parentToolCallId &&
          record.data.item.text.trim());
        if (item?.type === "item/completed" && item.data.item.type === "agentMessage") {
          text = item.data.item.text;
          break;
        }
      }
      await this.reportIdle(thread, tracked, text, `${observation}:running`, false, completion.seq, true, reportedTurn);
      return false;
    }
    if (completion && mixedInput) {
      await this.observe(thread, { status: "idle", turnId: reportedTurn }, observation, undefined, tracked.taskId, { idleSeq: completion.seq, waitingBackground: false }, "done");
      return false;
    } else if (completion) {
      let text: string | null = null;
      for await (const items of this.eventPages({
        threadId: thread.id, types: ["item/completed"], afterSeq: String(acceptance.seq),
        beforeSeq: String(completion.seq), signal,
      }, "desc")) {
        const item = items.find(record => record.type === "item/completed" && record.scope.kind === "turn" &&
          record.scope.turnId === turnId && record.data.item.type === "agentMessage" && !record.data.item.parentToolCallId &&
          record.data.item.text.trim());
        if (item?.type === "item/completed" && item.data.item.type === "agentMessage") {
          text = item.data.item.text;
          break;
        }
      }
      await this.reportIdle(thread, tracked, text, observation, true, completion.seq, false, reportedTurn);
      return false;
    } else if (event && "active" in event) {
      await this.observe(thread, { status: "running", turnId }, `${observation}:active`);
    } else if (event && "interaction" in event && event.interaction.turnId === turnId) {
      await this.interaction(thread, event.interaction, mixedInput);
    }
    return thread.status !== "error";
  }

  private approvedFollowUpGroups(
    threadId: string, tracked: Tracking, claimId: number, groups: TurnInput[],
  ) {
    const scope = this.connection?.scope;
    if (!scope) return false;
    const approvals = this.journal.approvedFollowUps(scope, threadId, claimId);
    const texts = new Map(approvals.map(approval => [followUpReference(approval.id, tracked.taskId), approval.followUpTextHash]));
    return groups.every(group => approvedFollowUpText(group, texts));
  }

  private async resolveAutomatedRequests(
    threadId: string,
    initialIds: ReadonlySet<string>,
    beforeSeq: string | undefined,
    signal: AbortSignal,
  ): Promise<boolean> {
    if (initialIds.size === 0) return false;
    const needed = new Set(initialIds);
    const resolved = new Map<string, { initiator: string; retryOf?: string }>();
    let hops = 0;
    for await (const page of this.eventPages({
      threadId, types: ["client/turn/requested"], beforeSeq, signal,
    }, "desc")) {
      for (const record of page) {
        if (record.type === "client/turn/requested" && needed.has(record.data.requestId)) {
          const retryOf = record.data.retryOfRequestId;
          resolved.set(record.data.requestId, { initiator: record.data.initiator, retryOf });
          needed.delete(record.data.requestId);
          if (retryOf && !resolved.has(retryOf)) {
            if (++hops > 20) return false;
            needed.add(retryOf);
          }
        }
      }
      if (needed.size === 0) break;
    }
    if (needed.size > 0) return false;
    for (const startId of initialIds) {
      const seen = new Set<string>();
      let currentId: string | undefined = startId;
      let rootInitiator: string | undefined;
      while (currentId) {
        if (seen.has(currentId)) return false;
        seen.add(currentId);
        const entry = resolved.get(currentId);
        if (!entry) return false;
        if (!entry.retryOf) {
          rootInitiator = entry.initiator;
          break;
        }
        currentId = entry.retryOf;
      }
      if (!isAutomatedContinuationInitiator(rootInitiator)) return false;
    }
    return true;
  }

  // BB retries a failed turn as a system request that points at the original
  // one. Accept a retry of Context's own request on the turn already tracked.
  private async turnInputAllowed(
    threadId: string, turnId: string, requestIds: ReadonlySet<string>, beforeSeq: string | undefined, signal: AbortSignal,
  ): Promise<boolean> {
    if (await this.resolveAutomatedRequests(threadId, requestIds, beforeSeq, signal)) return true;
    const scope = this.connection?.scope;
    const tracked = scope ? this.journal.tracked(scope, threadId) : undefined;
    if (!tracked || tracked.turnId !== turnId) return false;
    for (const requestId of requestIds) {
      if (!await this.resolveAutomatedRequests(threadId, new Set([requestId]), beforeSeq, signal) &&
          !await this.isContextRetry(threadId, tracked.taskId, requestId, signal)) return false;
    }
    return true;
  }

  private async isContextRetry(threadId: string, taskId: string, requestId: string, signal: AbortSignal, original?: string | null): Promise<boolean> {
    const request = await this.findRequest(threadId, requestId, signal);
    return isAutomatedContinuationInitiator(request?.initiator) && !!request?.retryOfRequestId &&
      // The original was already checked when it failed.
      (original ? request.retryOfRequestId === original
        : await this.contextOwnsRequests(threadId, taskId, new Set([request.retryOfRequestId]), signal, 0));
  }

  private async automatedContinuation(
    threadId: string,
    completion: { seq: number; scope: { kind: string; turnId?: string } } | undefined,
    signal: AbortSignal,
    initialTaskId?: string,
  ): Promise<boolean> {
    const beforeSeq = completion ? String(completion.seq) : undefined;
    const turnId = completion?.scope.kind === "turn" ? completion.scope.turnId : undefined;
    if (turnId && beforeSeq) {
      const accepted: Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["events"]["list"]>> = [];
      for await (const page of this.eventPages({
        threadId, types: ["turn/input/accepted"], beforeSeq, signal,
      }, "desc")) {
        for (const record of page) {
          if (record.type === "turn/input/accepted" && record.scope.kind === "turn" && record.scope.turnId === turnId) {
            accepted.push(record);
          }
        }
        if (page.some(record => record.scope.kind === "turn" && record.scope.turnId !== turnId)) break;
      }
      if (accepted.length > 0) {
        if (accepted.some(record => record.type === "turn/input/accepted" && !record.data.clientRequestId)) return false;
        const requestIds = new Set(accepted.flatMap(record =>
          record.type === "turn/input/accepted" && record.data.clientRequestId ? [record.data.clientRequestId] : []));
        if (initialTaskId) return this.contextOwnsRequests(threadId, initialTaskId, requestIds, signal);
        return this.turnInputAllowed(threadId, turnId, requestIds, beforeSeq, signal);
      }
    }
    const [latest] = await this.bb.sdk.threads.events.list({
      threadId, types: ["client/turn/requested", "client/turn/start"], beforeSeq, limit: "1", order: "desc", signal,
    });
    if (latest?.type === "client/turn/requested") {
      if (latest.data.retryOfRequestId) {
        return this.resolveAutomatedRequests(threadId, new Set([latest.data.retryOfRequestId]), String(latest.seq), signal);
      }
      return isAutomatedContinuationInitiator(latest.data.initiator);
    }
    return latest?.type === "client/turn/start" && isAutomatedContinuationInitiator(latest.data.initiator);
  }

  private async turnAssistantText(
    threadId: string,
    completion: { seq: number; scope: { kind: string; turnId?: string } } | undefined,
    signal: AbortSignal,
    afterSeq?: number,
  ): Promise<string | null> {
    if (!completion || completion.scope.kind !== "turn" || !completion.scope.turnId) return null;
    const { turnId } = completion.scope;
    for await (const items of this.eventPages({
      threadId, types: ["item/completed", "system/manager/user_message"], beforeSeq: String(completion.seq),
      afterSeq: afterSeq ? String(afterSeq) : undefined, signal,
    }, "desc")) {
      const item = items.find(record =>
        (record.type === "item/completed" && record.scope.kind === "turn" && record.scope.turnId === turnId &&
          record.data.item.type === "agentMessage" && !record.data.item.parentToolCallId && record.data.item.text.trim()) ||
        (record.type === "system/manager/user_message" &&
          ((record.scope.kind === "turn" && record.scope.turnId === turnId) || record.data.turnId === turnId) &&
          record.data.text.trim()));
      if (item?.type === "item/completed" && item.data.item.type === "agentMessage") return item.data.item.text;
      if (item?.type === "system/manager/user_message") return item.data.text;
      if (items.some(record => record.scope.kind === "turn" && record.scope.turnId !== turnId)) return null;
    }
    return null;
  }

  private async idleTurnAllowed(
    threadId: string,
    tracked: Tracking,
    completion: { seq: number; scope: { kind: string; turnId?: string } } | undefined,
    signal: AbortSignal,
  ): Promise<boolean> {
    if (!completion) return true;
    if (tracked.idleSeq > 0 && completion.seq > tracked.idleSeq) {
      return this.automatedContinuation(threadId, completion, signal);
    }
    const turnId = completion.scope.kind === "turn" ? completion.scope.turnId : undefined;
    if (turnId) {
      for await (const page of this.eventPages({
        threadId, types: ["turn/input/accepted"], beforeSeq: String(completion.seq), signal,
      }, "desc")) {
        if (page.some(record => record.type === "turn/input/accepted" && record.scope.kind === "turn" && record.scope.turnId === turnId)) {
          return this.automatedContinuation(threadId, completion, signal);
        }
        if (page.some(record => record.scope.kind === "turn" && record.scope.turnId !== turnId)) break;
      }
    }
    if (!await this.hasAnyTurnEvents(threadId, signal, String(completion.seq))) return true;
    return this.automatedContinuation(threadId, completion, signal);
  }

  private async threadOutputAllowed(threadId: string, signal: AbortSignal): Promise<boolean> {
    const requestInitiators = new Map<string, { initiator: string | undefined; retryOf: string | undefined }>();
    const acceptedRequestIds: string[] = [];
    for await (const page of this.eventPages({
      threadId, types: ["client/turn/requested", "client/turn/start", "turn/input/accepted"], signal,
    }, "desc")) {
      for (const record of page) {
        if (record.type === "client/turn/start") {
          if (!isAutomatedContinuationInitiator(record.data.initiator)) return false;
        } else if (record.type === "client/turn/requested") {
          requestInitiators.set(record.data.requestId, {
            initiator: record.data.initiator,
            retryOf: record.data.retryOfRequestId ?? undefined,
          });
        } else if (record.type === "turn/input/accepted") {
          if (!record.data.clientRequestId) return false;
          acceptedRequestIds.push(record.data.clientRequestId);
        }
      }
    }
    for (const [requestId] of requestInitiators) {
      let currentId: string | undefined = requestId;
      const seen = new Set<string>();
      let rootInitiator: string | undefined;
      while (currentId) {
        if (seen.has(currentId)) return false;
        seen.add(currentId);
        const entry = requestInitiators.get(currentId);
        if (!entry) return false;
        if (!entry.retryOf) {
          rootInitiator = entry.initiator;
          break;
        }
        currentId = entry.retryOf;
      }
      if (!isAutomatedContinuationInitiator(rootInitiator)) return false;
    }
    for (const requestId of acceptedRequestIds) {
      if (!requestInitiators.has(requestId)) return false;
    }
    return true;
  }

  private async safeThreadOutput(threadId: string, signal: AbortSignal): Promise<string | null> {
    if (!await this.threadOutputAllowed(threadId, signal)) return null;
    const { output } = await this.bb.sdk.threads.output({ threadId, signal });
    if (!output?.trim()) return null;
    if (!await this.threadOutputAllowed(threadId, signal)) return null;
    const [completed] = await this.bb.sdk.threads.events.list({
      threadId, types: ["turn/completed"], limit: "1", order: "desc", signal,
    });
    if (completed) return null;
    return output;
  }

  private async clearWithoutPrivateText(
    thread: Thread,
    tracked: Tracking,
    seq: number | undefined,
    completed: boolean,
    tag: "bg-cleared" | "private-cleared",
    // Persist a proven privacy boundary in the same transaction as
    // settlement. If a host read fails, retry both together.
    keepLaterTurnsInBb = tracked.failedSeq !== null,
  ) {
    const pr = tracked.prUrl && resolvePullRequestState(tracked, await this.linkedPullRequest(thread.environmentId), "", false);
    if (pr) {
      const { state: prState, changed } = pr;
      const status = reportStatusForPrState(tracked, prState);
      const revision = changed ? `pr:${tracked.prRevision + 1}` : undefined;
      return this.observe(
        thread,
        { status, prUrl: changed ? pr.url : undefined, commitSha: changed ? pr.commitSha : undefined, prState },
        `${status}:${seq ?? tracked.turn}:${tag}`,
        revision,
        tracked.taskId,
        { waitingBackground: false, keepLaterTurnsInBb },
      );
    }
    const status = "idle";
    const legacyStatus: Report["status"] | undefined =
      tracked.legacyDoneBlocked || tracked.prUrl ? "running" : completed || tracked.idleSeq > 0 ? "done" : undefined;
    return this.observe(
      thread,
      { status },
      `${status}:${seq ?? tracked.turn}:${tag}`,
      undefined,
      tracked.taskId,
      { ...(completed ? { idleSeq: seq } : {}), waitingBackground: false, keepLaterTurnsInBb },
      legacyStatus,
    );
  }

  private async hasAnyTurnEvents(threadId: string, signal: AbortSignal, beforeSeq?: string): Promise<boolean> {
    const rejectedIds = new Set<string>();
    for await (const page of this.eventPages({
      threadId,
      types: ["client/turn/requested", "client/turn/rejected", "client/turn/start", "turn/input/accepted"],
      beforeSeq,
      signal,
    }, "desc")) {
      for (const record of page) {
        if (record.type === "client/turn/rejected") {
          rejectedIds.add(record.data.requestId);
        } else if (record.type === "client/turn/requested") {
          if (!rejectedIds.has(record.data.requestId)) return true;
        } else {
          return true;
        }
      }
    }
    return false;
  }

  private async turnOwnedByAutomatedContinuation(
    threadId: string,
    turnId: string | null | undefined,
    signal: AbortSignal,
    minSeq = 0,
    createdAt?: number,
  ): Promise<boolean> {
    if (!turnId) return false;
    const accepted: Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["events"]["list"]>> = [];
    for await (const page of this.eventPages({
      threadId, types: ["turn/input/accepted"], signal,
    }, "desc")) {
      for (const record of page) {
        if (record.type === "turn/input/accepted" && record.scope.kind === "turn" && record.scope.turnId === turnId) {
          accepted.push(record);
        }
      }
      if (accepted.length > 0 && page.some(record => record.scope.kind === "turn" && record.scope.turnId !== turnId)) break;
    }
    if (accepted.length > 0) {
      if (accepted.some(record => record.type === "turn/input/accepted" && !record.data.clientRequestId)) return false;
      const requestIds = new Set(accepted.flatMap(record =>
        record.type === "turn/input/accepted" && record.data.clientRequestId ? [record.data.clientRequestId] : []));
      return this.turnInputAllowed(threadId, turnId, requestIds, undefined, signal);
    }
    const [latest] = await this.bb.sdk.threads.events.list({
      threadId,
      types: ["client/turn/requested", "client/turn/start"],
      afterSeq: minSeq > 0 ? String(minSeq) : undefined,
      limit: "1",
      order: "desc",
      signal,
    });
    if (latest?.type !== "client/turn/start" || !isAutomatedContinuationInitiator(latest.data.initiator)) return false;
    if (createdAt !== undefined && createdAt < latest.createdAt) return false;
    let sawTurnStarted = false;
    const rejectedAfter = new Set<string>();
    for await (const page of this.eventPages({
      threadId,
      types: ["turn/completed", "turn/input/accepted", "turn/started", "client/turn/rejected"],
      afterSeq: String(latest.seq),
      signal,
    }, "desc")) {
      for (const ev of page) {
        if (ev.type === "client/turn/rejected") {
          rejectedAfter.add(ev.data.requestId);
          continue;
        }
        if (ev.type === "turn/completed" || ev.type === "turn/input/accepted") return false;
        if (ev.type === "turn/started" && ev.scope.kind === "turn") {
          if (ev.scope.turnId !== turnId) return false;
          sawTurnStarted = true;
        }
      }
    }
    if (!sawTurnStarted) return false;
    for await (const page of this.eventPages({
      threadId,
      types: ["turn/started", "turn/completed"],
      beforeSeq: String(latest.seq),
      signal,
    }, "desc")) {
      if (page.some(ev => ev.scope.kind === "turn" && ev.scope.turnId === turnId)) return false;
    }
    const [prevCompleted] = await this.bb.sdk.threads.events.list({
      threadId, types: ["turn/completed"], beforeSeq: String(latest.seq), limit: "1", order: "desc", signal,
    });
    const floorSeq = Math.max(minSeq, prevCompleted?.seq ?? 0);
    const rejectedBefore = new Set<string>(rejectedAfter);
    const priorRequests: string[] = [];
    for await (const page of this.eventPages({
      threadId,
      types: ["client/turn/requested", "client/turn/rejected", "client/turn/start", "item/started", "item/completed", "system/error", "provider/error"],
      afterSeq: floorSeq > 0 ? String(floorSeq) : undefined,
      beforeSeq: String(latest.seq),
      signal,
    }, "desc")) {
      for (const ev of page) {
        if (ev.scope.kind === "turn" && ev.scope.turnId === turnId) return false;
        if (ev.type === "client/turn/rejected") {
          rejectedBefore.add(ev.data.requestId);
        } else if (ev.type === "client/turn/requested") {
          priorRequests.push(ev.data.requestId);
        } else if (ev.type === "client/turn/start" && !isAutomatedContinuationInitiator(ev.data.initiator)) {
          return false;
        }
      }
    }
    for (const requestId of priorRequests) {
      if (rejectedBefore.has(requestId)) continue;
      if (!await this.resolveAutomatedRequests(threadId, new Set([requestId]), undefined, signal)) return false;
    }
    return true;
  }

  private async activeAutomatedContinuationSeq(
    threadId: string,
    minSeq: number,
    signal: AbortSignal,
  ): Promise<number | undefined> {
    const [lastCompleted] = await this.bb.sdk.threads.events.list({
      threadId,
      types: ["turn/completed"],
      afterSeq: minSeq > 0 ? String(minSeq) : undefined,
      limit: "1",
      order: "desc",
      signal,
    });
    const floorSeq = Math.max(minSeq, lastCompleted?.seq ?? 0);
    const windowEvents: Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["events"]["list"]>> = [];
    for await (const page of this.eventPages({
      threadId,
      types: ["client/turn/requested", "client/turn/rejected", "client/turn/start", "turn/input/accepted"],
      afterSeq: floorSeq > 0 ? String(floorSeq) : undefined,
      signal,
    }, "asc")) {
      windowEvents.push(...page);
    }
    if (windowEvents.length === 0) return undefined;
    const rejectedIds = new Set(windowEvents.flatMap(ev =>
      ev.type === "client/turn/rejected" ? [ev.data.requestId] : []));
    const accepted = windowEvents.filter(ev => ev.type === "turn/input/accepted");
    const liveStarts = windowEvents.filter(ev =>
      ev.type === "client/turn/start" ||
      (ev.type === "client/turn/requested" && !rejectedIds.has(ev.data.requestId)));
    for (const ev of liveStarts) {
      if (ev.type === "client/turn/requested") {
        if (!await this.resolveAutomatedRequests(threadId, new Set([ev.data.requestId]), undefined, signal)) return undefined;
      } else if (ev.type === "client/turn/start" && !isAutomatedContinuationInitiator(ev.data.initiator)) {
        return undefined;
      }
    }
    if (accepted.length > 0) {
      if (accepted.some(ev => ev.type === "turn/input/accepted" && !ev.data.clientRequestId)) return undefined;
      const turnIds = new Set(accepted.flatMap(ev => ev.scope.kind === "turn" ? [ev.scope.turnId] : []));
      if (turnIds.size === 0) return undefined;
      for (const turnId of turnIds) {
        if (!await this.turnOwnedByAutomatedContinuation(threadId, turnId, signal, minSeq)) return undefined;
      }
      return accepted.at(-1)!.seq;
    }
    return liveStarts.at(-1)?.seq;
  }

  // A start owns the thread from spawn. Answers and explicit retries can
  // attach much later, so anchor those to the first event of their own turn.
  private async turnBaseline(threadId: string, turnId: string, signal: AbortSignal) {
    for await (const page of this.eventPages({
      threadId, types: ["turn/started", "turn/input/accepted", "turn/completed"], signal,
    }, "asc")) {
      const first = page.find(event => event.scope.kind === "turn" && event.scope.turnId === turnId);
      if (first) return first.seq - 1;
    }
  }

  private async validateLegacy(scope: string, signal: AbortSignal, threadId?: string, targets?: ReadonlyMap<string, Target>) {
    for (const row of this.journal.uncheckedTracking(scope, threadId)) {
      if (targets && row.projectId && !targets.has(row.projectId)) continue;
      this.reconciledInventory = undefined;
      const pending = this.journal.uncheckedReports(scope, row);
      const removed = fingerprint(row.threadId, row.taskId, "thread-removed");
      try {
        const attached = !row.followUpTextHash && !this.journal.isStartCommand(scope, row.commandId);
        const followUp = row.followUpClaimId && row.followUpTextHash
          ? matchFollowUp(await this.followUpEvents(row.threadId, row.followUpBaseline ?? 0, signal),
              followUpReference(row.followUpClaimId, row.taskId), row.followUpTextHash) : undefined;
        // An answer/retry cursor before its first completion is the dispatch
        // point. A native question can already contain accepted BB input.
        const dispatch = attached && !row.failedSeq && (!row.idleSeq || row.reconcileSeq < row.idleSeq) && row.reconcileSeq;
        const baseline = dispatch || (attached && row.turnId ? await this.turnBaseline(row.threadId, row.turnId, signal) : undefined);
        const commandSeq = baseline ?? followUp?.request.seq ?? row.followUpBaseline ?? 0;
        const firstPrivate = await this.privateInputSeq(row, signal, 0);
        const privateBefore = firstPrivate !== undefined && firstPrivate <= commandSeq;
        const privateSeq = privateBefore ? await this.privateInputSeq(row, signal, commandSeq) : firstPrivate;
        const { decisions, settlement } = firstPrivate === undefined ? { decisions: pending, settlement: undefined } :
          await this.verifyMixedReports(scope, row, pending, commandSeq, firstPrivate, privateSeq, followUp, signal);
        const scoped = attached && (privateBefore || Boolean(!row.commandId && row.answerId));
        // An accepted message already has its own mixed-input checks. Leave
        // its foreground completion pending until BB's background work ends.
        const waiting = row.waitingBackground && followUp?.acceptance;
        this.journal.validateOwnership(scope, row, commandSeq, waiting ? undefined : privateSeq,
          scoped, decisions, waiting ? undefined : settlement);
      } catch (error) {
        signal.throwIfAborted();
        if ((error as { code?: string })?.code === "thread_not_found") {
          // Only the fixed missing-thread notification needs no BB history.
          const missing = pending.length > 0 || ["queued", "running", "waiting_for_input"].includes(row.status) || row.waitingBackground;
          this.journal.validateOwnership(scope, row, 0, 0, false,
            pending.map(({ id, key, report }) => ({ id, report: key === removed ? report : undefined })),
            missing ? { contractVersion: version, taskId: row.taskId, externalThreadId: row.threadId,
              outboxId: row.answerId ?? row.commandId ?? undefined, reportId: removed, status: "failed",
              summary: "The coding thread is no longer available in BB." } : undefined);
        } else if (threadId) {
          throw error;
        }
        // A sync skips unchecked history and its outbox until the next pass.
        // Other threads still receive their leased commands and receipts.
      }
    }
  }

  // A report can inherit another turn's idle cursor (questions, PR refreshes
  // and addenda). Rebuild the actual observation keys for the shared interval.
  private async verifyMixedReports(
    scope: string, row: Tracking, pending: ReturnType<Journal["uncheckedReports"]>, commandSeq: number,
    firstPrivate: number, privateSeq: number | undefined, followUp: ReturnType<typeof matchFollowUp>, signal: AbortSignal,
  ) {
    const { threadId, taskId } = row;
    const keyFor = (observation: string) => fingerprint(threadId, taskId, observation);
    const replies = new Set<string>();
    const sharedPrs = new Set<string>();
    const boundTurn = followUp?.turnId ?? row.turnId;
    const scoped = firstPrivate <= commandSeq;
    // A later command replaces the tracking row, but each approved message
    // retains its own claim and BB request. Only accept that exact pair.
    const claims = pending.length ? this.journal.legacyFollowUps(scope, row) : [];
    if (claims.length) {
      const events = await this.followUpEvents(threadId, 0, signal);
      for (const claim of claims) {
        const match = matchFollowUp(events, followUpReference(claim.id, taskId), claim.followUpTextHash);
        if (!match) continue;
        const observation = `follow-up:${claim.id}:${match.request.data.requestId}`;
        // The follow-up observer already removes mixed-turn text and
        // diagnostics, including when the turn failed without a recovery ID.
        for (const suffix of ["", ":running", ":active"]) {
          const key = keyFor(observation + suffix);
          replies.add(key);
          const report = pending.find(entry => entry.key === key)?.report;
          const pr = report && parsePrReference(report.fullReport ?? report.summary ?? "", [row.prUrl]);
          if (pr) sharedPrs.add(pr);
        }
      }
    }
    const earlierExecutions = new Map(pending.flatMap(({ report, trackingTurn }) => {
      if (!report.outboxId || trackingTurn === row.turn) return [];
      const turn = this.journal.legacyExecution(scope, row, report.outboxId);
      return turn ? [[turn, report.outboxId] as const] : [];
    }));
    const earlierKeys = new Map<string, string>();
    let priorFailure = false;
    let lastShared = 0;
    let settled = false;
    if (pending.length) for await (const page of this.eventPages({
      threadId, types: ["turn/completed", "turn/input/accepted", "turn/started", "provider/error", "system/error", "item/completed", "system/manager/user_message"],
      beforeSeq: privateSeq ? String(privateSeq) : undefined, signal,
    }, "asc")) {
      for (const end of page) {
        if ((end.type === "turn/started" || end.type === "turn/input/accepted") && end.scope.kind === "turn" &&
            (end.seq < firstPrivate || end.scope.turnId === boundTurn)) {
          replies.add(keyFor(`active:${end.scope.turnId}`));
          if (row.failedSeq !== null && end.seq > row.failedSeq && end.scope.turnId === row.turnId) {
            replies.add(keyFor(`recovered:${end.scope.turnId}`));
          }
        }
        if (end.seq < firstPrivate && (end.type === "provider/error" || end.type === "system/error" ||
            (end.type === "turn/completed" && end.data.status === "failed"))) priorFailure = true;
        if (end.seq < firstPrivate && (end.type === "item/completed" || end.type === "system/manager/user_message")) {
          // An idle event can precede turn/completed. Require BB to have
          // recorded the same top-level reply before the private input.
          const text = end.type === "system/manager/user_message" ? end.data.text :
            end.data.item.type === "agentMessage" && !end.data.item.parentToolCallId ? end.data.item.text : undefined;
          if (text) for (const { trackingTurn } of pending) {
            replies.add(keyFor(`idle-pending:${trackingTurn}:${fingerprint(text)}`));
          }
        }
        if (end.type !== "turn/completed" || end.data.status !== "completed" || end.scope.kind !== "turn") continue;
        const bound = end.seq > commandSeq && end.scope.turnId === boundTurn;
        const earlier = earlierExecutions.get(end.scope.turnId);
        // Older runners only emitted text from native answers when their
        // accepted input was automated. A user-started question settled
        // without text, which the metadata-only check below preserves.
        if (end.seq >= firstPrivate && !bound && !(earlier && await this.automatedContinuation(threadId, end, signal))) continue;
        const text = await this.turnAssistantText(threadId, end, signal, bound ? commandSeq : undefined);
        const pr = parsePrReference(text ?? "", [row.prUrl]);
        if (pr) sharedPrs.add(pr);
        for (const status of ["idle", "done", "running"]) {
          const key = keyFor(`${status}:${end.seq}:${fingerprint(text)}`);
          if (end.seq >= firstPrivate && !bound && earlier) earlierKeys.set(key, earlier);
          else replies.add(key);
          const id = end.seq > commandSeq ? this.journal.observationId(scope, key) : undefined;
          if (id && id > lastShared) {
            lastShared = id;
            settled = status !== "running";
          }
        }
      }
    }
    // A live question can block the turn ahead of an unaccepted message.
    // Recheck the question itself and use a BB-only prompt for private work.
    const blocking = row.awaitingTurnStart && row.followUpClaimId && !followUp?.acceptance &&
      pending.some(entry => entry.report.status === "waiting_for_input") ?
      (await this.bb.sdk.threads.interactions.list({ threadId, signal })).filter(interaction =>
        interaction.status === "pending" && interaction.turnId && (!row.turnId || interaction.turnId === row.turnId) &&
        (interaction.expiresAt == null || interaction.expiresAt > Date.now())) : [];
    const liveTurn = blocking.length ? (await activeTurn(this.bb.sdk.threads, threadId, signal)).turnId : undefined;
    const decisions = pending.map<{ id: number; report?: Report }>(({ id, key, report, trackingTurn, trackingIdleSeq: seq }) => {
      const current = trackingTurn === row.turn;
      const metadataOnly = !report.summary && !report.fullReport && !report.question && !report.pendingInteraction && !report.turnId;
      // Settling a shared task can be independent of any assistant reply.
      // In particular, bg-cleared and private-cleared can use a different
      // sequence from the last shared idle cursor.
      const knownPr = row.prSeq > 0 && row.prSeq < firstPrivate && row.prUrl;
      if (metadataOnly && !report.prUrl && (!report.prState || knownPr || (row.prUrl && sharedPrs.has(row.prUrl))) &&
          (report.status === "idle" || report.status === "pr_opened" || report.status === "done")) return { id, report };
      if (key === keyFor("thread-removed")) return { id, report };
      if (report.status === "failed" && metadataOnly && !report.prUrl) return { id, report };
      if (report.status === "failed" && ((current && row.failedSeq !== null && (privateSeq === undefined || row.failedSeq < privateSeq)) ||
          ((trackingTurn === null || trackingTurn <= row.turn) && priorFailure && (!seq || seq < firstPrivate) &&
            !report.fullReport && !report.prUrl && !report.turnId && !report.question &&
            (report.summary === defaultThreadFailure || [...providerFailures.values()].includes(report.summary ?? "") ||
              (report.summary && this.failureSummary(report.summary) === report.summary))))) return { id, report };
      if (report.status === "failed" && current && row.status === "failed" && !replies.has(key)) {
        // The failure itself is authoritative, but mixed input invalidates
        // every diagnostic and any linked recovery.
        return { id, report: { contractVersion: version, taskId, externalThreadId: threadId,
          status: "failed" as const, reportId: key, outboxId: report.outboxId } };
      }
      if (current && report.status === "waiting_for_input" && liveTurn && report.turnId === liveTurn) {
        const question = blocking.find(interaction => interaction.turnId === liveTurn && key === keyFor(`interaction:${interaction.id}`));
        if (question) return { id, report: { ...report, ...waitingProgress(question, text => this.redact(text), true) } };
      }
      // A mixed follow-up can only have a BB-only notification. Keep
      // its fixed wording and identifiers without trusting any queued text.
      if (current && report.status === "waiting_for_input" && followUp?.acceptance && report.turnId && report.turnId === followUp.turnId &&
          report.pendingInteraction && !report.pendingInteraction.answerableFromContext &&
          key === keyFor(`interaction:${report.pendingInteraction.interactionId}`)) {
        return { id, report: { contractVersion: version, taskId, externalThreadId: threadId,
          outboxId: report.outboxId, reportId: key, ...privateQuestionNotice(report.pendingInteraction.interactionId, report.turnId) } };
      }
      if (report.status === "waiting_for_input" && current && scoped && !privateSeq &&
          report.turnId && report.turnId === boundTurn && (!row.followUpClaimId || followUp?.acceptance)) return { id, report };
      if (report.prUrl && metadataOnly) {
        // A refresh can also refer to an environment-linked PR announced
        // before private work. A pending first announcement is not proof.
        const announced = report.prUrl === row.prUrl && row.prSeq > 0 && row.prSeq < firstPrivate &&
          !pending.some(entry => entry.id < id && entry.report.prUrl === report.prUrl);
        if (announced && row.prRevision > 1 && this.journal.hasReport(scope, keyFor(`pr:${row.prRevision - 1}`)) &&
            (report.status === "done" || report.status === "pr_opened")) return { id, report };
        for (let revision = 1; revision <= row.prRevision; revision++) {
          if (key !== keyFor(`pr:${revision}`)) continue;
          if (sharedPrs.has(report.prUrl) || (announced && revision > 1 &&
              this.journal.hasReport(scope, keyFor(`pr:${revision - 1}`)))) return { id, report };
        }
      }
      if (!replies.has(key) && !(report.outboxId && earlierKeys.get(key) === report.outboxId)) return { id };
      if (report.prUrl && report.prUrl === knownPr && seq === row.prSeq && seq < firstPrivate) {
        sharedPrs.add(report.prUrl);
        return { id, report };
      }
      // An ambient PR can belong to a different, private turn.
      return { id, report: report.prUrl && !sharedPrs.has(report.prUrl)
        ? { ...report, prUrl: undefined, prState: undefined, commitSha: undefined, status: report.status === "running" ? "running" : row.status === "done" ? "done" : "idle" }
        : report };
    });
    // Append settlement after every retained report, including a shared
    // background result queued behind an earlier active notification.
    const crossed = privateSeq && privateSeq <= Math.max(row.idleSeq, row.reconcileSeq, row.prSeq);
    const needsIdle = row.status === "running" || row.status === "waiting_for_input" || row.waitingBackground ||
      (!settled && pending.some((entry, i) => !decisions[i].report && entry.trackingTurn === row.turn &&
        ["idle", "running", "done", "pr_opened"].includes(entry.report.status)));
    const terminal = decisions.some(entry => entry.id >= lastShared && entry.report &&
      ["idle", "failed", "done", "pr_opened"].includes(entry.report.status));
    const settlement = crossed && needsIdle && !terminal ? {
      contractVersion: version, taskId, externalThreadId: threadId, status: "idle",
      outboxId: row.answerId ?? row.commandId ?? undefined, reportId: keyFor(`idle:${privateSeq}:private-cleared`),
    } as const : undefined;
    return { decisions, settlement };
  }

  // Check the whole interval since the last shared turn. A system or agent
  // request can be continuing an earlier private turn, even if its own input
  // looks automated. Unaccepted requests (including rejections) do not count.
  private async privateInputSeq(tracked: Tracking, signal: AbortSignal, afterSeq = tracked.idleSeq || tracked.reconcileSeq): Promise<number | undefined> {
    const accepted = new Map<string, number>();
    let boundary: number | undefined;
    scan: for await (const page of this.eventPages({
      threadId: tracked.threadId, afterSeq: String(afterSeq),
      types: ["client/turn/start", "turn/input/accepted"], signal,
    }, "asc")) {
      for (const event of page) {
        if (event.type === "turn/input/accepted" && event.data.clientRequestId) {
          if (!accepted.has(event.data.clientRequestId)) accepted.set(event.data.clientRequestId, event.seq);
        } else if (event.type === "turn/input/accepted" ||
            (event.type === "client/turn/start" && !isAutomatedContinuationInitiator(event.data.initiator))) {
          boundary = event.seq;
          break scan;
        }
      }
    }
    if (accepted.size) {
      const owned = await this.contextOwnedRequests(tracked.threadId, tracked.taskId, new Set(accepted.keys()), signal);
      for (const [id, seq] of accepted) if (!owned.has(id)) return seq;
    }
    return boundary;
  }

  private keepLaterTurnsInBb(tracked: Tracking) {
    const scope = this.connection?.scope;
    if (scope) this.journal.keepLaterTurnsInBb(scope, tracked.threadId, tracked.taskId);
    this.pendingDoneThreads.delete(tracked.threadId);
  }

  private async privateContinuation(tracked: Tracking, signal: AbortSignal) {
    if (tracked.followUpClaimId !== null) return false;
    const privateSeq = await this.privateInputSeq(tracked, signal);
    if (privateSeq === undefined) return false;
    const scope = this.connection?.scope;
    if (scope && tracked.idleSeq && tracked.status === "idle") {
      const thread = await this.bb.sdk.threads.get({ threadId: tracked.threadId, signal });
      await this.reconcileAutomatedContinuations(scope, thread, tracked, signal, privateSeq);
    }
    return true;
  }

  // A retry receipt may precede BB assigning the turn ID. Bind it before
  // handling the very first event, which can itself be a pending question.
  private async execution(scope: string, tracked: Tracking, signal: AbortSignal) {
    if (tracked.followUpClaimId === null) {
      if (tracked.status === "queued") return this.startQueuedRetry(scope, tracked, signal);
      if (tracked.recoveredFollowUp && !tracked.turnId && tracked.status === "running") {
        return this.bindAcceptedRetry(scope, tracked, signal, null);
      }
    }
    return tracked;
  }

  // A scheduled retry can wait behind private work. Only its own accepted
  // request opens the new execution window, never an unrelated active/idle event.
  private async startQueuedRetry(scope: string, tracked: Tracking, signal: AbortSignal) {
    const threadId = tracked.threadId;
    const claimId = this.journal.queuedClaimId(scope, tracked);
    if (claimId === undefined) return;
    const queued = this.journal.queuedFollowUp(claimId);
    if (!queued) return;
    // Snapshot before checking the queue. Earlier attempts can lack a
    // retryAttempt number, but cannot belong to a still-pending entry.
    const prior = !queued.retryKey ? await this.latestEvent(threadId, "client/turn/requested", signal) : undefined;
    const pending = (await this.bb.sdk.threads.queuedMessages.list({ threadId, signal })).find(row => row.id === queued.queuedMessageId);
    if (pending) {
      // Older journals only stored the queue ID. Recover the attempt while
      // BB can still identify it, never guess from unrelated retry history.
      if (!queued.retryKey && pending.payload.kind === "retry") {
        const key = retryAttemptKey(pending.payload.retryOfTurnRequestId, pending.payload.attempt);
        this.journal.rememberQueuedRetry(claimId, key, prior?.seq ?? 0);
      }
      return;
    }
    return this.bindAcceptedRetry(scope, tracked, signal, queued.retryKey, queued.retryAfterSeq);
  }

  private async bindAcceptedRetry(scope: string, tracked: Tracking, signal: AbortSignal, retryKey: string | null, retryAfterSeq = 0) {
    const { threadId, taskId } = tracked;
    // 1.6.4 stored neither attempt nor dispatch time for queued retries.
    // Match the retry request directly. A later failure could belong to
    // private work, so a legacy queued retry needs a Context-owned root.
    const legacyQueued = !retryKey && tracked.status === "queued";
    const boundary = legacyQueued ? await this.privateInputSeq(tracked, signal) : undefined;
    let request: { id: string; seq: number } | undefined;
    scan: for await (const page of this.eventPages({
      threadId, afterSeq: String(Math.max(tracked.commandSeq ?? 0, tracked.reconcileSeq, retryAfterSeq)), types: ["client/turn/requested"], signal,
    }, legacyQueued ? "desc" : "asc")) {
      for (const event of page) {
        if (event.type !== "client/turn/requested") continue;
        if (!retryKey && tracked.status !== "queued") {
          if (!tracked.commandSeq && (tracked.turnStartedAt === null || event.createdAt < tracked.turnStartedAt)) continue;
          if (!event.data.retryOfRequestId) return;
        }
        if (!event.data.retryOfRequestId) continue;
        const { requestId, retryOfRequestId, retryAttempt } = event.data;
        if (retryKey) {
          const key = retryAttemptKey(retryOfRequestId, retryAttempt);
          if (retryAttempt === undefined ? !retryKey.startsWith(key) : key !== retryKey) continue;
        } else if (legacyQueued) {
          // Check the original request's position. The retry itself can
          // start much later, after the user has done private work.
          const automatedBefore = this.journal.startedThread(scope, threadId, taskId) ? boundary : 0;
          if (!await this.contextOwnsRequests(threadId, taskId, new Set([requestId]), signal, automatedBefore)) continue;
        } else if (!await this.contextOwnsRequests(threadId, taskId, new Set([requestId]), signal)) return;
        request = { id: requestId, seq: event.seq };
        break scan;
      }
    }
    if (!request) return;
    for await (const page of this.eventPages({
      threadId, afterSeq: String(request.seq), types: ["client/turn/rejected", "turn/input/accepted"], signal,
    }, "asc")) {
      for (const event of page) {
        if (event.type === "client/turn/rejected" && event.data.requestId === request.id) {
          const thread = await this.bb.sdk.threads.get({ threadId, signal });
          const summary = providerFailure(rejectedReasons.get(event.data.reason)) ?? defaultThreadFailure;
          const failure = !retryKey || await this.privateInputSeq(tracked, signal) !== undefined ? undefined
            : await this.failurePoint(threadId, tracked, signal, { seq: event.seq, requestId: request.id });
          await this.observe(thread, { status: "failed", summary }, `retry-rejected:${request.id}`,
            undefined, taskId, undefined, undefined, failure);
          return;
        }
        if (event.type !== "turn/input/accepted" || event.scope.kind !== "turn" ||
            event.data.clientRequestId !== request.id) continue;
        const { turnId } = event.scope;
        const privateSeq = await this.privateInputSeq(tracked, signal);
        const retry = { baseline: event.seq - 1, privateBefore: !retryKey || (privateSeq !== undefined && privateSeq < event.seq) };
        const thread = await this.bb.sdk.threads.get({ threadId, signal });
        if (await this.observe(thread, { status: "running", turnId }, `active:${turnId}`, undefined, tracked.taskId, { retry })) {
          return this.journal.tracked(scope, threadId, tracked.taskId);
        }
        return;
      }
    }
  }

  private async idle(thread: Thread, tracked: Tracking, text: string | null, skipPrRefresh = false) {
    const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    const activeScope = this.connection?.scope;
    if (!activeScope) return;
    // Pre-upgrade native answers and explicit retries had no dispatch cursor.
    // Anchor these to the bound turn, regardless of who created the thread.
    if (!tracked.idleSeq && !tracked.reconcileSeq && tracked.followUpClaimId === null &&
        !this.journal.isStartCommand(activeScope, tracked.commandId)) {
      if (!tracked.turnId) {
        if (!tracked.commandId || tracked.status !== "running") return;
        const retry = await this.bindAcceptedRetry(activeScope, tracked, signal, null);
        if (retry) await this.finishRecoveredTurn(thread, retry, signal);
        return;
      }
      const baseline = await this.turnBaseline(thread.id, tracked.turnId, signal);
      if (baseline === undefined) return;
      tracked = { ...tracked, reconcileSeq: baseline };
      this.journal.advanceReconcileCursor(activeScope, thread.id, tracked.taskId, tracked.reconcileSeq, 0);
    }
    const [record] = tracked.followUpClaimId !== null ? [] : await this.bb.sdk.threads.events.list({
      threadId: thread.id, types: ["turn/completed"], limit: "1", order: "desc", signal,
      afterSeq: !tracked.idleSeq && tracked.reconcileSeq ? String(tracked.reconcileSeq) : undefined,
    });
    if (!record && !tracked.idleSeq && tracked.reconcileSeq && !tracked.waitingBackground) return;
    const privateSeq = tracked.followUpClaimId === null ? await this.privateInputSeq(tracked, signal) : undefined;
    if (privateSeq !== undefined) {
      const scope = this.connection?.scope;
      if (!scope) return;
      const settled = tracked.status === "done" || tracked.status === "pr_opened" || (tracked.status === "idle" && tracked.idleSeq > 0);
      const waiting = tracked.waitingBackground || tracked.idleSeq > 0;
      if (!settled && thread.activeBackgroundAgentCount) {
        this.journal.setWaitingBackground(scope, thread.id, tracked.taskId, true, tracked.idleSeq);
        return;
      }
      if (!settled && !waiting && !(record?.type === "turn/completed" && record.data.status === "completed")) {
        const [earlier] = await this.bb.sdk.threads.events.list({
          threadId: thread.id, types: ["turn/completed"], afterSeq: String(tracked.reconcileSeq),
          beforeSeq: String(privateSeq), limit: "1", order: "desc", signal,
        });
        if (!earlier) return;
      }
      await this.reconcileAutomatedContinuations(scope, thread, tracked, signal, privateSeq);
      const after = this.journal.tracked(scope, thread.id, tracked.taskId);
      if (thread.archivedAt !== null && after && after.status !== "done") await this.reportArchived(thread, after);
      return;
    }
    if (tracked.status === "pr_opened") {
      if (!skipPrRefresh) await this.refreshPullRequest(thread, tracked);
      const scope = this.connection?.scope;
      const current = scope ? this.journal.tracked(scope, thread.id, tracked.taskId) : undefined;
      if (!scope || !current) return;
      if (current.followUpClaimId === null && this.journal.tracked(scope, thread.id)?.taskId === current.taskId) {
        const hasBackgroundAgents = (thread.activeBackgroundAgentCount ?? 0) > 0;
        const completed = record?.type === "turn/completed" && record.data.status === "completed" && !hasBackgroundAgents;
        if (record && record.type === "turn/completed" && record.data.status === "completed" &&
          await this.automatedContinuation(thread.id, record, signal)) {
          const turnText = await this.turnAssistantText(thread.id, record, signal);
          if (current.status === "done") {
            if (turnText) await this.reportAddendum(thread, current, turnText, record.seq, completed);
          } else if (current.status === "pr_opened") {
            if (hasBackgroundAgents) {
              const observation = `running:${record.seq}:${fingerprint(turnText)}`;
              await this.reportIdle(thread, current, turnText, observation, false, record.seq, true);
              return;
            }
            if (turnText) {
              const doneObs = `done:${record.seq}:${fingerprint(turnText)}`;
              const idleObs = `idle:${record.seq}:${fingerprint(turnText)}`;
              if (!this.journal.hasReport(scope, fingerprint(thread.id, current.taskId, doneObs)) &&
                !this.journal.hasReport(scope, fingerprint(thread.id, current.taskId, idleObs))) {
                const observation = thread.archivedAt !== null ? doneObs : idleObs;
                await this.reportIdle(thread, current, turnText, observation, completed, record.seq);
              }
            }
          }
        }
      }
      const after = this.journal.tracked(scope, thread.id, tracked.taskId);
      if (after && after.status === "pr_opened" && thread.archivedAt !== null) {
        await this.reportArchived(thread, after);
      }
      return;
    }
    if (tracked.status === "done") {
      const scope = this.connection?.scope;
      if (!scope || tracked.followUpClaimId !== null) return;
      if (this.journal.tracked(scope, thread.id)?.taskId !== tracked.taskId) return;
      const hasBackgroundAgents = (thread.activeBackgroundAgentCount ?? 0) > 0;
      const completed = record?.type === "turn/completed" && record.data.status === "completed" && !hasBackgroundAgents;
      if (!record || record.type !== "turn/completed" || record.data.status !== "completed") return;
      if (!await this.automatedContinuation(thread.id, record, signal)) return;
      const turnText = await this.turnAssistantText(thread.id, record, signal);
      if (tracked.prUrl) {
        if (!completed || !turnText) return;
        await this.reportAddendum(thread, tracked, turnText, record.seq, completed);
        return;
      }
      if (hasBackgroundAgents) {
        await this.reportIdle(thread, tracked, turnText, `running:${record.seq}:${fingerprint(turnText)}`, false, record.seq, true);
        return;
      }
      if (!completed) return;
      const doneObs = `done:${record.seq}:${fingerprint(turnText)}`;
      const idleObs = `idle:${record.seq}:${fingerprint(turnText)}`;
      if (!this.journal.hasReport(scope, fingerprint(thread.id, tracked.taskId, idleObs))) {
        if (this.journal.hasReport(scope, fingerprint(thread.id, tracked.taskId, doneObs))) {
          await this.observe(thread, { status: "idle" }, idleObs, undefined, tracked.taskId, { idleSeq: record.seq, waitingBackground: false });
        } else {
          await this.reportIdle(thread, tracked, turnText, idleObs, true, record.seq);
        }
      }
      return;
    }
    if (tracked.followUpClaimId !== null) {
      if (tracked.status === "idle" && tracked.idleSeq > 0) {
        if (thread.archivedAt !== null) await this.reportArchived(thread, tracked);
        return;
      }
      await this.observeFollowUp(thread, tracked);
      return;
    }
    if (tracked.status === "idle" && tracked.idleSeq > 0) {
      const scope = this.connection?.scope;
      if (!scope || this.journal.tracked(scope, thread.id)?.taskId !== tracked.taskId) return;
      if (await this.hasQueuedFollowUp(thread, signal)) return;
      const hasBackgroundAgents = (thread.activeBackgroundAgentCount ?? 0) > 0;
      const completed = record?.type === "turn/completed" && record.data.status === "completed" && !hasBackgroundAgents;
      if (record && record.type === "turn/completed" && record.data.status === "completed" && record.seq > tracked.idleSeq &&
        await this.automatedContinuation(thread.id, record, signal)) {
        const turnText = await this.turnAssistantText(thread.id, record, signal);
        if (hasBackgroundAgents) {
          const observation = `running:${record.seq}:${fingerprint(turnText)}`;
          await this.reportIdle(thread, tracked, turnText, observation, false, record.seq, true);
          return;
        }
        if (completed && turnText) {
          const doneObs = `done:${record.seq}:${fingerprint(turnText)}`;
          const idleObs = `idle:${record.seq}:${fingerprint(turnText)}`;
          if (!this.journal.hasReport(scope, fingerprint(thread.id, tracked.taskId, doneObs)) &&
            !this.journal.hasReport(scope, fingerprint(thread.id, tracked.taskId, idleObs))) {
            const observation = thread.archivedAt !== null ? doneObs : idleObs;
            await this.reportIdle(thread, tracked, turnText, observation, true, record.seq);
          }
        }
      }
      const after = this.journal.tracked(scope, thread.id, tracked.taskId);
      if (after && after.status === "idle" && thread.archivedAt !== null) {
        await this.reportArchived(thread, after);
      }
      return;
    }
    if (await this.hasQueuedFollowUp(thread, signal)) return;
    const hasBackgroundAgents = (thread.activeBackgroundAgentCount ?? 0) > 0;
    const completed = record?.type === "turn/completed" && record.data.status === "completed" && !hasBackgroundAgents;
    const waitingBg = Boolean(tracked.waitingBackground) || tracked.idleSeq > 0;
    if (hasBackgroundAgents) {
      const allowed = record?.scope.kind === "turn"
        ? await this.idleTurnAllowed(thread.id, tracked, record, signal)
        : await this.threadOutputAllowed(thread.id, signal);
      if (!allowed) {
        if (tracked.status !== "idle") {
          const scope = this.connection?.scope;
          if (scope) this.journal.setWaitingBackground(scope, thread.id, tracked.taskId, true, tracked.idleSeq);
        }
        return;
      }
      const turnText = record?.scope.kind === "turn"
        ? await this.turnAssistantText(thread.id, record, signal)
        : (waitingBg || tracked.status === "idle" ? null : text);
      const observation = `running:${record?.seq ?? tracked.turn}:${fingerprint(turnText)}`;
      await this.reportIdle(thread, tracked, turnText, observation, false, record?.seq, true);
      return;
    }
    if (waitingBg || tracked.status === "idle") {
      if (!completed) {
        if (thread.archivedAt !== null) {
          await this.reportArchived(thread, tracked);
          return;
        }
        if (waitingBg) {
          if (!record && await this.threadOutputAllowed(thread.id, signal)) {
            const output = text ?? await this.safeThreadOutput(thread.id, signal);
            if (output !== null || await this.threadOutputAllowed(thread.id, signal)) {
              const observation = `idle-pending:${tracked.turn}:${fingerprint(output)}`;
              await this.reportIdle(thread, tracked, output, observation, false);
              return;
            }
          }
          await this.clearWithoutPrivateText(thread, tracked, record?.seq, false, "bg-cleared");
          return;
        }
        if (tracked.status === "idle" && tracked.idleSeq === 0 && !record && text === null) {
          const output = await this.safeThreadOutput(thread.id, signal);
          if (output) {
            const observation = `idle-pending:${tracked.turn}:${fingerprint(output)}`;
            await this.reportIdle(thread, tracked, output, observation, false);
          }
        }
        return;
      }
      const scope = this.connection?.scope;
      let currentTracked = tracked;
      const deliverCompletedTurn = async (row: Tracking, textValue: string | null, seq: number | undefined): Promise<boolean> => {
        if (row.status === "done" && row.prUrl) {
          return textValue ? this.reportAddendum(thread, row, textValue, seq, true) : true;
        }
        const obs = `${thread.archivedAt !== null ? "done" : "idle"}:${seq ?? row.turn}:${fingerprint(textValue)}`;
        return this.reportIdle(thread, row, textValue, obs, true, seq);
      };
      if (waitingBg && scope && record?.seq && tracked.followUpClaimId === null &&
        this.journal.tracked(scope, thread.id)?.taskId === tracked.taskId) {
        const baseline = tracked.reconcileSeq;
        for await (const page of this.eventPages({
          threadId: thread.id, types: ["turn/completed"],
          afterSeq: baseline > 0 ? String(baseline) : undefined, beforeSeq: String(record.seq), signal,
        }, "asc")) {
          for (const ev of page) {
            if (ev.type !== "turn/completed" || ev.data.status !== "completed" || ev.seq >= record.seq) continue;
            if (!await this.automatedContinuation(thread.id, ev, signal)) continue;
            const evText = await this.turnAssistantText(thread.id, ev, signal);
            if (!evText) continue;
            const latestRow = this.journal.tracked(scope, thread.id, tracked.taskId);
            if (!latestRow) return;
            currentTracked = latestRow;
            const doneObs = `done:${ev.seq}:${fingerprint(evText)}`;
            const idleObs = `idle:${ev.seq}:${fingerprint(evText)}`;
            if (this.journal.hasReport(scope, fingerprint(thread.id, currentTracked.taskId, doneObs)) ||
              this.journal.hasReport(scope, fingerprint(thread.id, currentTracked.taskId, idleObs))) continue;
            const ok = await deliverCompletedTurn(currentTracked, evText, ev.seq);
            if (!ok) return;
          }
        }
        const refreshed = this.journal.tracked(scope, thread.id, tracked.taskId);
        if (!refreshed) return;
        currentTracked = refreshed;
      }
      if (!await this.idleTurnAllowed(thread.id, currentTracked, record, signal)) {
        await this.clearWithoutPrivateText(thread, currentTracked, record?.seq, true, "private-cleared");
        if (record?.seq && scope) {
          this.journal.advanceReconcileCursor(scope, thread.id, currentTracked.taskId, record.seq, thread.updatedAt);
          this.pendingDoneThreads.delete(thread.id);
        }
        return;
      }
      const turnText = record?.scope.kind === "turn"
        ? await this.turnAssistantText(thread.id, record, signal)
        : (waitingBg ? null : text);
      const ok = await deliverCompletedTurn(currentTracked, turnText, record?.seq);
      if (ok && record?.seq && scope) {
        this.journal.advanceReconcileCursor(scope, thread.id, currentTracked.taskId, record.seq, thread.updatedAt);
        this.pendingDoneThreads.delete(thread.id);
      }
      return;
    }
    let resolvedText = text;
    if (record?.scope.kind === "turn") {
      if (!await this.idleTurnAllowed(thread.id, tracked, record, signal)) {
        if (completed) await this.clearWithoutPrivateText(thread, tracked, record.seq, true, "private-cleared");
        else if (thread.archivedAt !== null) await this.reportArchived(thread, tracked);
        return;
      }
      resolvedText = await this.turnAssistantText(thread.id, record, signal);
    } else if (resolvedText === null) {
      resolvedText = await this.safeThreadOutput(thread.id, signal);
    }
    const observation = completed
      ? `${thread.archivedAt !== null ? "done" : "idle"}:${record?.seq ?? tracked.turn}:${fingerprint(resolvedText)}`
      : thread.archivedAt !== null
        ? `done:${record?.seq ?? tracked.turn}:${fingerprint(resolvedText)}`
        : `idle-pending:${record?.seq ?? tracked.turn}:${fingerprint(resolvedText)}`;
    await this.reportIdle(thread, tracked, resolvedText, observation, completed, record?.seq);
  }

  private async reportArchived(thread: Pick<Thread, "id" | "projectId" | "archivedAt" | "updatedAt">, tracked: Tracking): Promise<boolean> {
    if (thread.archivedAt === null) return true;
    const status = tracked.status === "pr_opened" ? "pr_opened" : "idle";
    return this.observe(thread, { status, archived: true }, `archived:${thread.archivedAt}`, undefined, tracked.taskId);
  }

  private async archived(thread: Thread, tracked: Tracking) {
    if (thread.archivedAt === null) return;
    const scope = this.connection?.scope;
    if (!scope) return;
    const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    if (tracked.followUpClaimId !== null) {
      const queued = tracked.idleSeq === 0 &&
        await this.hasQueuedFollowUp(thread, signal, followUpReference(tracked.followUpClaimId, tracked.taskId));
      const inFlight = (tracked.status !== "idle" || tracked.idleSeq === 0)
        ? await this.observeFollowUp(thread, tracked)
        : false;
      const current = this.journal.tracked(scope, thread.id, tracked.taskId);
      if (!current || !isObservingTaskStatus(current.status)) return;
      if (inFlight || queued || (current.status !== "idle" && (thread.activeBackgroundAgentCount ?? 0) > 0)) {
        this.journal.setWaitingBackground(scope, thread.id, tracked.taskId, true, current.idleSeq);
        this.pendingDoneThreads.add(tracked.threadId);
        return;
      }
      await this.reportArchived(thread, current);
      return;
    }
    if (tracked.status === "pr_opened") {
      await this.refreshPullRequest(thread, tracked);
      const current = this.journal.tracked(scope, thread.id, tracked.taskId);
      if (current && current.status === "pr_opened") {
        if (thread.status !== "idle" && thread.status !== "error") {
          this.pendingDoneThreads.add(tracked.threadId);
          return;
        }
        if (thread.status === "idle") await this.reconcileAutomatedContinuations(scope, thread, current, signal);
        const after = this.journal.tracked(scope, thread.id, tracked.taskId);
        if (after && after.status === "pr_opened" && !this.pendingDoneThreads.has(tracked.threadId) &&
          (thread.activeBackgroundAgentCount ?? 0) === 0) {
          await this.reportArchived(thread, after);
        }
      }
      return;
    }
    if (tracked.status === "idle" && tracked.idleSeq > 0) {
      if (thread.status !== "idle" && thread.status !== "error") {
        this.pendingDoneThreads.add(tracked.threadId);
        return;
      }
      if (thread.status === "idle") {
        await this.reconcileAutomatedContinuations(scope, thread, tracked, signal);
        if (this.pendingDoneThreads.has(tracked.threadId) || (thread.activeBackgroundAgentCount ?? 0) > 0) {
          this.pendingDoneThreads.add(tracked.threadId);
          return;
        }
      } else if (thread.status === "error") {
        await this.failure(thread, tracked);
      }
      const after = this.journal.tracked(scope, thread.id, tracked.taskId);
      if (after && after.status === "idle") await this.reportArchived(thread, after);
      return;
    }
    if (thread.status === "idle") {
      await this.idle(thread, tracked, null);
    } else if (thread.status === "error") {
      await this.failure(thread, tracked);
    }
    if ((thread.activeBackgroundAgentCount ?? 0) > 0 || (thread.status !== "idle" && thread.status !== "error")) {
      this.journal.setWaitingBackground(scope, thread.id, tracked.taskId, true, tracked.idleSeq);
      this.pendingDoneThreads.add(tracked.threadId);
      return;
    }
    const after = this.journal.tracked(scope, thread.id, tracked.taskId);
    if (after && isObservingTaskStatus(after.status)) {
      await this.reportArchived(thread, after);
    }
  }

  private async reportAddendum(thread: Thread, tracked: Tracking, text: string, seq: number | undefined, completed: boolean): Promise<boolean> {
    if (!completed) return true;
    const scope = this.connection?.scope;
    if (!scope) return false;
    const redacted = this.redact(text).trim();
    if (!redacted) return true;
    const observation = `done:${seq ?? tracked.turn}:${fingerprint(text)}`;
    const legacyObservation = `idle:${seq ?? tracked.turn}:${fingerprint(text)}`;
    if (this.journal.hasReport(scope, fingerprint(thread.id, tracked.taskId, observation)) ||
      this.journal.hasReport(scope, fingerprint(thread.id, tracked.taskId, legacyObservation))) return true;
    const candidate = await this.linkedPullRequest(thread.environmentId);
    const pr = resolvePullRequestState(tracked, candidate, redacted, tracked.followUpClaimId === null && !tracked.recoveredFollowUp, seq);
    const changed = pr?.changed;
    const summary = changed && redacted === pr.url ? undefined : boundSummary(redacted, SUMMARY_LIMIT);
    const fullReport = summary ? boundFullReport(redacted) : undefined;
    const report: Progress = {
      status: pr ? reportStatusForPrState(tracked, pr.state) : "idle",
      ...(summary ? { summary, ...(fullReport ? { fullReport } : {}) } : {}),
      ...(changed ? { prUrl: pr.url, prState: pr.state, commitSha: pr.commitSha } : {}),
    };
    const revision = changed ? `pr:${tracked.prRevision + 1}` : undefined;
    return this.observe(thread, report, observation, revision, tracked.taskId, pr?.advancesPrSeq ? { prSeq: seq } : undefined);
  }

  private async reportIdle(
    thread: Thread,
    tracked: Tracking,
    text: string | null,
    observation: string,
    completed: boolean,
    eventSeq?: number,
    stillRunning = false,
    turnId?: string,
  ): Promise<boolean> {
    const scope = this.connection?.scope;
    if (!scope) return false;
    const seen = this.journal.hasReport(scope, fingerprint(thread.id, tracked.taskId, observation));
    const redacted = text === null ? null : this.redact(text);
    const trimmed = redacted?.trim() ?? "";
    const targetStatus = stillRunning ? "running" : "idle";
    // Only the scoped reply or the task's journal can associate a PR with
    // a follow-up. The environment can already be in use by a later turn.
    const ownsEnvironment = tracked.followUpClaimId === null && !tracked.recoveredFollowUp;
    const shouldCheckLinked = ownsEnvironment || Boolean(tracked.prUrl || trimmed.includes("https://github.com/"));
    const candidate = shouldCheckLinked ? await this.linkedPullRequest(thread.environmentId) : undefined;
    const pr = resolvePullRequestState(tracked, candidate, trimmed, ownsEnvironment, eventSeq);
    const summary = trimmed ? boundSummary(trimmed) : undefined;
    const fullReport = summary ? boundFullReport(trimmed) : undefined;
    const reply = summary ? { summary, ...(fullReport ? { fullReport } : {}) } : {};
    if (pr) {
      const { url: prUrl, state: prState, changed, advancesPrSeq } = pr;
      const nextStatus = reportStatusForPrState(tracked, prState, stillRunning);
      const cursor = {
        ...(advancesPrSeq ? { prSeq: eventSeq } : {}),
        ...(stillRunning
          ? { idleSeq: eventSeq, waitingBackground: true }
          : completed
            ? { idleSeq: eventSeq, waitingBackground: false }
            : { waitingBackground: false }),
      };
      if (!seen || changed) {
        const report: Progress = {
          status: nextStatus, turnId,
          prUrl: changed ? prUrl : undefined, commitSha: changed ? pr.commitSha : undefined, prState, ...(seen ? {} : reply),
        };
        const revision = `pr:${tracked.prRevision + 1}`;
        if (seen) return this.observe(thread, report, revision, undefined, tracked.taskId, cursor);
        return this.observe(thread, report, observation, changed ? revision : undefined, tracked.taskId, cursor);
      }
      if (stillRunning) {
        this.journal.setWaitingBackground(scope, thread.id, tracked.taskId, true, eventSeq ?? 0);
      } else if (tracked.status === "running" || tracked.waitingBackground) {
        return this.observe(thread, { status: nextStatus, prState, turnId }, `${observation}:settled:${tracked.turn}`, undefined, tracked.taskId, cursor);
      }
      return true;
    }
    const progress: Progress = { status: targetStatus, turnId, ...reply };
    // Old servers have no idle state. Do not translate an unverified link into
    // a completion, even on replay or downgrade. Never retain the cited URL.
    const legacyDoneBlocked = Boolean(tracked.prUrl) || hasPrUrl(trimmed);
    const legacyStatus = legacyDoneBlocked ? "running" : progress.status === "idle" && completed ? "done" : undefined;
    if (!seen) {
      const cursor = stillRunning
        ? { idleSeq: eventSeq, waitingBackground: true }
        : completed
          ? { idleSeq: eventSeq, waitingBackground: false }
          : { waitingBackground: false };
      return this.observe(thread, progress, observation, undefined, tracked.taskId, { ...cursor, legacyDoneBlocked }, legacyStatus);
    }
    if (stillRunning) {
      this.journal.setWaitingBackground(scope, thread.id, tracked.taskId, true, eventSeq ?? 0);
    } else if (tracked.status === "running" || tracked.waitingBackground) {
      return this.observe(thread, { status: progress.status, turnId }, `${observation}:settled:${tracked.turn}`, undefined, tracked.taskId, { ...(completed ? { idleSeq: eventSeq } : {}), waitingBackground: false, legacyDoneBlocked }, legacyStatus);
    }
    return true;
  }

  private async refreshPullRequest(
    thread: Pick<Thread, "environmentId" | "id" | "projectId"> & {
      updatedAt?: number;
      activeBackgroundAgentCount?: number;
      activity?: { activeBackgroundAgentCount?: number };
    },
    tracked: Tracking,
  ) {
    if (!tracked.prUrl) return;
    const pr = await this.linkedPullRequest(thread.environmentId);
    const evidence = pr?.url === tracked.prUrl ? pr : await this.exactPullRequestState(thread.environmentId, tracked.prUrl);
    const state = evidence?.state;
    if (!state || (tracked.prStateVerified && state === tracked.prState && !tracked.prUnsent)) return;
    const scope = this.connection?.scope;
    const isLatestTask = Boolean(scope && this.journal.tracked(scope, thread.id)?.taskId === tracked.taskId);
    const hasBackgroundAgents = isLatestTask && tracked.followUpClaimId === null &&
      ((thread.activeBackgroundAgentCount ?? thread.activity?.activeBackgroundAgentCount) ?? 0) > 0;
    const status = reportStatusForPrState(tracked, state, hasBackgroundAgents);
    await this.observe(thread, {
      prUrl: tracked.prUrl, prState: state, commitSha: evidence.commitSha, status,
    }, `pr:${tracked.prRevision + 1}`, undefined, tracked.taskId, status === "running" ? { waitingBackground: true } : undefined);
  }

  private async exactPullRequestState(environmentId: string | null, url: string) {
    if (!environmentId) return;
    const now = Date.now();
    for (const [key, cached] of this.pullRequestLookups) {
      if (now - cached.checkedAt >= 60_000) this.pullRequestLookups.delete(key);
    }
    const key = `${environmentId}:${url}`;
    let cached = this.pullRequestLookups.get(key);
    if (!cached) {
      const result = await this.lookupPullRequest(environmentId, url);
      cached = { checkedAt: Date.now(), result };
      this.pullRequestLookups.set(key, cached);
    }
    const { result } = cached;
    if (result.kind === "available") return result;
    this.reportError ??= result.kind === "missing_cli" ? "GitHub CLI is unavailable on the BB project host."
      : result.kind === "auth_required" ? "GitHub CLI needs you to sign in on the BB project host."
      : result.kind === "timeout" ? "BB timed out checking the original pull request."
      : "BB could not check the original pull request on GitHub.";
  }

  private async lookupPullRequest(environmentId: string, url: string): Promise<PullRequestLookup> {
    const connectionSignal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    const signal = AbortSignal.any([connectionSignal, AbortSignal.timeout(7_000)]);
    try {
      const environment = await this.bb.sdk.environments.get({ environmentId, signal });
      if (environment.hostId) return await this.host.call("pullRequestState", { url }, { hostId: environment.hostId, signal });
    } catch (error) {
      connectionSignal.throwIfAborted();
      if (isTimeout(signal.reason) || isTimeout(error)) return { kind: "timeout" };
    }
    return { kind: "unavailable" };
  }

  private failureSummary(detail: string | null | undefined, fallback = "The coding thread failed. Open BB for details.") {
    const diagnostic = detail?.match(safeDiagnostic)?.[0];
    return diagnostic ? `${diagnostic[0].toUpperCase()}${diagnostic.slice(1)}.` : fallback;
  }

  private async failure(thread: Thread, tracked: Tracking, detail?: string | null): Promise<boolean> {
    if (tracked.status === "pr_opened" || (tracked.status === "idle" && tracked.idleSeq > 0 && tracked.followUpClaimId !== null)) return false;
    if (tracked.followUpClaimId !== null) {
      await this.observeFollowUp(thread, tracked);
      return true;
    }
    const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    if (await this.hasQueuedFollowUp(thread, signal)) return false;
    const [record] = await this.bb.sdk.threads.events.list({
      threadId: thread.id, types: ["system/error", "provider/error"], limit: "1", order: "desc", signal,
    });
    if (tracked.idleSeq && await this.privateContinuation(tracked, signal)) return false;
    if (!tracked.idleSeq && !tracked.waitingBackground) {
      const boundary = await this.privateInputSeq(tracked, signal);
      if (boundary !== undefined) {
        const scope = this.connection?.scope;
        if (!scope) return false;
        // A steer can change the diagnostic, but a failed Context turn
        // still needs to settle as failed. Never attach a recovery window.
        const [shared] = await this.bb.sdk.threads.events.list({
          threadId: thread.id, types: ["turn/input/accepted", "turn/completed"], afterSeq: String(tracked.commandSeq ?? 0),
          beforeSeq: String(boundary), limit: "1", order: "desc", signal,
        });
        const [last] = await this.bb.sdk.threads.events.list({
          threadId: thread.id, types: ["turn/input/accepted", "turn/started", "turn/completed"],
          afterSeq: String(boundary - 1), limit: "1", order: "desc", signal,
        });
        const failedTurn = last?.scope.kind === "turn" && (last.type !== "turn/completed" || last.data.status === "failed")
          ? last.scope.turnId : undefined;
        const boundFailure = tracked.recoveredFollowUp && tracked.turnId && tracked.turnId === failedTurn;
        const missedFailure = shared?.type === "turn/completed" && shared.data.status === "failed";
        if (missedFailure || boundFailure || (shared?.type === "turn/input/accepted" && shared.scope.kind === "turn" && shared.scope.turnId === failedTurn)) {
          return this.observe(thread, { status: "failed" }, `failed:${thread.latestAttentionAt}`,
            undefined, tracked.taskId, { keepLaterTurnsInBb: true });
        }
        if (thread.activeBackgroundAgentCount) {
          this.journal.setWaitingBackground(scope, thread.id, tracked.taskId, true, 0);
        } else {
          await this.reconcileAutomatedContinuations(scope, thread, tracked, signal, boundary);
        }
        return true;
      }
    }
    if (tracked.waitingBackground || tracked.idleSeq > 0) {
      let turnId = record?.scope.kind === "turn" ? record.scope.turnId : undefined;
      if (record && !turnId && tracked.turnId && await this.unfinishedTurn(thread.id, record.seq, signal) === tracked.turnId) {
        turnId = tracked.turnId;
      }
      let allowed = false;
      if (record && turnId && record.seq > tracked.idleSeq) {
        let staleError = false;
        for await (const page of this.eventPages({
          threadId: thread.id,
          types: ["client/turn/requested", "client/turn/start", "turn/input/accepted", "turn/completed"],
          afterSeq: String(record.seq), signal,
        }, "desc")) {
          if (page.some(ev =>
            ev.type === "client/turn/requested" || ev.type === "client/turn/start" ||
            (ev.scope.kind === "turn" && ev.scope.turnId !== turnId) ||
            (ev.type === "turn/completed" && ev.data.status === "completed"))) {
            staleError = true;
            break;
          }
        }
        if (!staleError) {
          allowed = await this.turnOwnedByAutomatedContinuation(thread.id, turnId, signal, tracked.idleSeq, record.createdAt) ||
            (tracked.idleSeq === 0 && !await this.hasAnyTurnEvents(thread.id, signal));
        }
      } else if (tracked.idleSeq === 0 && (!record || !turnId)) {
        allowed = !await this.hasAnyTurnEvents(thread.id, signal);
      }
      if (!allowed) return false;
    }
    if (record?.type === "system/error" || record?.type === "provider/error") detail ??= record.data.message;
    const category = record?.type === "provider/error" ? record.data.errorInfo?.category : undefined;
    const summary = providerFailure(category) ?? this.failureSummary(detail);
    return this.observe(thread, { status: "failed", summary }, `failed:${thread.latestAttentionAt}`,
      undefined, undefined, undefined, undefined, await this.failurePoint(thread.id, tracked, signal));
  }

  // Find the event that ended a turn made only of Context's own input. Anything
  // else, such as a private steer, makes what follows impossible to attribute.
  private async failurePoint(
    threadId: string, tracked: Tracking, signal: AbortSignal, known?: FailurePoint & { requestId: string },
  ): Promise<FailurePoint | undefined> {
    let point: FailurePoint;
    const requestIds = new Set<string>();
    if (known) {
      point = { seq: known.seq, turnId: known.turnId };
      requestIds.add(known.requestId);
    } else {
      const [ended] = await this.bb.sdk.threads.events.list({
        threadId, types: ["turn/completed", "system/error", "provider/error", "client/turn/rejected"],
        limit: "1", order: "desc", signal,
      });
      if (!ended || (ended.type === "turn/completed" && ended.data.status === "completed")) return;
      point = { seq: ended.seq, turnId: ended.scope.kind === "turn" ? ended.scope.turnId : undefined };
      if (ended.type === "client/turn/rejected") requestIds.add(ended.data.requestId);
      else if (!point.turnId) {
        point.turnId = await this.unfinishedTurn(threadId, ended.seq, signal);
      }
    }
    if (point.turnId) {
      for await (const page of this.eventPages({
        threadId, types: ["turn/input/accepted"], beforeSeq: String(point.seq), signal,
      }, "desc")) {
        for (const record of page) {
          if (record.type !== "turn/input/accepted" || record.scope.kind !== "turn" || record.scope.turnId !== point.turnId) continue;
          if (!record.data.clientRequestId) return;
          requestIds.add(record.data.clientRequestId);
        }
        if (page.some(record => record.scope.kind === "turn" && record.scope.turnId !== point.turnId)) break;
      }
    }
    if (!requestIds.size) {
      // The turn failed before BB accepted any input. Its request is the latest one.
      const [latest] = await this.bb.sdk.threads.events.list({
        threadId, types: ["client/turn/requested"], beforeSeq: String(point.seq), limit: "1", order: "desc", signal,
      });
      if (latest?.type !== "client/turn/requested") return;
      requestIds.add(latest.data.requestId);
    }
    if (!await this.contextOwnsRequests(threadId, tracked.taskId, requestIds, signal)) return;
    if (!point.turnId) {
      const [requestId] = requestIds;
      point.requestId = (await this.findRequest(threadId, requestId, signal))?.retryOfRequestId ?? requestId;
    }
    return point;
  }

  // An error can name only the thread. It ended the turn still open at that
  // point, or a request that never became a turn.
  private async unfinishedTurn(threadId: string, beforeSeq: number, signal: AbortSignal): Promise<string | undefined> {
    const [latest] = await this.bb.sdk.threads.events.list({
      threadId, types: ["turn/started", "turn/input/accepted", "turn/completed"],
      beforeSeq: String(beforeSeq), limit: "1", order: "desc", signal,
    });
    return latest && latest.type !== "turn/completed" && latest.scope.kind === "turn" ? latest.scope.turnId : undefined;
  }

  private async findRequest(threadId: string, requestId: string, signal: AbortSignal) {
    for await (const page of this.eventPages({ threadId, types: ["client/turn/requested"], signal }, "desc")) {
      const request = page.find(record => record.type === "client/turn/requested" && record.data.requestId === requestId);
      if (request?.type === "client/turn/requested") return request.data;
    }
  }

  private async contextOwnsRequests(threadId: string, taskId: string, requestIds: Set<string>, signal: AbortSignal, automatedBefore = Infinity): Promise<boolean> {
    const owned = await this.contextOwnedRequests(threadId, taskId, requestIds, signal, automatedBefore);
    return requestIds.size > 0 && [...requestIds].every(id => owned.has(id));
  }

  // Resolve all accepted inputs, including retries and queued requests, in one
  // reverse pass. A retry inherits ownership from its original request.
  private async contextOwnedRequests(threadId: string, taskId: string, requestIds: Set<string>, signal: AbortSignal, automatedBefore = Infinity) {
    const owned = new Set<string>();
    const scope = this.connection?.scope;
    if (!scope) return owned;
    const needed = new Set(requestIds);
    const retries: [string, string][] = [];
    const approved = new Map(this.journal.approvedFollowUps(scope, threadId, Number.MAX_SAFE_INTEGER)
      .map(({ id, followUpTextHash }) => [followUpReference(id, taskId), followUpTextHash]));
    for await (const page of this.eventPages({ threadId, types: ["client/turn/requested"], signal }, "desc")) {
      for (const record of page) {
        if (record.type !== "client/turn/requested" || !needed.delete(record.data.requestId)) continue;
        const { requestId, initiator, inputGroups, input, retryOfRequestId, source } = record.data;
        if (retryOfRequestId) {
          needed.add(retryOfRequestId);
          retries.push([requestId, retryOfRequestId]);
        } else if ((record.seq < automatedBefore && isAutomatedContinuationInitiator(initiator)) ||
            (source === "spawn" && this.journal.startedThread(scope, threadId, taskId)) ||
            (inputGroups ?? [input]).every(group => approvedFollowUpText(group, approved))) owned.add(requestId);
      }
      if (!needed.size) break;
    }
    for (const [request, original] of retries.reverse()) if (owned.has(original)) owned.add(request);
    return owned;
  }

  /**
   * Follow the turn BB or an agent started after a failed Context turn. Private
   * BB input ends the window: nothing after it can be proven to belong to Context.
   */
  private async recoverFailure(thread: Thread, tracked: Tracking, signal: AbortSignal, hasQuestion: boolean): Promise<{ undecided: boolean }> {
    const scope = this.connection?.scope;
    const decided = { undecided: false };
    if (!scope || !canRecoverFailure(tracked) || this.journal.tracked(scope, thread.id)?.taskId !== tracked.taskId) return decided;
    if (thread.archivedAt !== null || thread.deletedAt !== null || thread.visibility !== "visible") {
      this.journal.closeRecovery(scope, thread.id);
      return decided;
    }
    const events: ThreadEvents = [];
    for await (const page of this.eventPages({
      threadId: thread.id, afterSeq: String(tracked.failedSeq), signal,
      types: ["client/turn/requested", "client/turn/rejected", "client/turn/start", "turn/started", "turn/input/accepted", "turn/completed"],
    }, "asc")) events.push(...page);
    // BB never ran a rejected request, so it says nothing about the thread.
    const rejected = new Set(events.flatMap(event => event.type === "client/turn/rejected" ? [event.data.requestId] : []));
    const automated = new Map<string, boolean>();
    const accepted = new Set<string>();
    const isAutomated = async (requestId: string | null | undefined, turnId?: string) => {
      if (!requestId) return false;
      // A scoped retry permits automated input on its own turn. Every
      // subsequent turn must independently retry the same original request.
      const allowAutomation = tracked.failedRequestId === null ||
        (tracked.recoveredFollowUp ? !!turnId && accepted.has(turnId) : accepted.size > 0);
      const known = automated.get(requestId) ??
        ((allowAutomation && await this.resolveAutomatedRequests(thread.id, new Set([requestId]), undefined, signal)) ||
          await this.isContextRetry(thread.id, tracked.taskId, requestId, signal, tracked.failedRequestId));
      automated.set(requestId, known);
      return known;
    };
    const startedAt = new Map<string, number>();
    let live: string | undefined;
    let completion: (ThreadEvents[number] & { type: "turn/completed" }) | undefined;
    let isPrivate = false;
    const isFollowUp = tracked.followUpClaimId !== null || Boolean(tracked.recoveredFollowUp);
    // A message joins the conversation when BB accepts it, not when it is requested.
    for (const event of events) {
      const turnId = event.scope.kind === "turn" ? event.scope.turnId : undefined;
      if (turnId && turnId === tracked.failedTurnId) continue;
      if (event.type === "client/turn/start") isPrivate = !isAutomatedContinuationInitiator(event.data.initiator);
      else if (event.type === "turn/input/accepted") {
        isPrivate = !await isAutomated(event.data.clientRequestId, turnId);
        if (turnId && !isPrivate) {
          accepted.add(turnId);
          live = turnId;
        }
      } else if (event.type === "turn/started" && turnId) {
        startedAt.set(turnId, event.createdAt);
        // The turn before it crashed without a completion record.
        if (live && live !== turnId) live = completion = undefined;
      }
      else if (event.type === "turn/completed" && turnId) {
        if (live === turnId) live = undefined;
        // Only the last turn counts. If it failed too, the task is still failed.
        if (accepted.has(turnId)) completion = event.data.status === "completed" ? event : undefined;
      }
      // A follow-up covers one turn, so nothing after its result matters.
      if (isPrivate || (isFollowUp && completion)) break;
    }
    // BB can still accept or reject a waiting private message. Report nothing and keep the window until it does.
    const answered = new Set(events.flatMap(event => event.type === "turn/input/accepted" ? [event.data.clientRequestId] : []));
    for (const event of isPrivate || (isFollowUp && completion) ? [] : events) {
      if (event.type === "client/turn/requested" && !rejected.has(event.data.requestId) &&
          !answered.has(event.data.requestId) && !await isAutomated(event.data.requestId, live)) return { undecided: true };
    }
    const resume = async (turnId: string, observation: string, report: (row: Tracking) => Promise<boolean>) => {
      // Context already answered this update. Wait for the next one.
      if (this.journal.hasReport(scope, fingerprint(thread.id, tracked.taskId, observation)) ||
          !this.journal.beginRecovery(scope, tracked, turnId, startedAt.get(turnId), completion?.seq, isPrivate)) return;
      let reported = false;
      try {
        const row = this.journal.tracked(scope, thread.id, tracked.taskId);
        reported = Boolean(row && await report(row));
      } finally {
        if (!reported) this.journal.settleRecovery(scope, thread.id, tracked.taskId, false);
      }
    };
    const reportedTurn = (turnId: string) => this.connection?.liveReads ? turnId : undefined;
    const settled = thread.status === "idle" || thread.status === "error";
    if (live && !isPrivate && (!settled || hasQuestion)) {
      const turnId = live;
      // Leave an earlier result for ordinary tracking, which reports each one in order.
      completion = undefined;
      const interactions = hasQuestion ? await this.bb.sdk.threads.interactions.list({ threadId: thread.id, signal }) : [];
      const question = interactions.find(row => row.status === "pending" && row.turnId === turnId);
      if (question) await resume(turnId, `interaction:${question.id}`, () => this.interaction(thread, question));
      else if (!settled) {
        await resume(turnId, `recovered:${turnId}`, () => this.observe(thread,
          { status: "running", turnId: reportedTurn(turnId), turnStartedAt: startedAt.get(turnId) }, `recovered:${turnId}`));
      }
    } else if (completion?.scope.kind === "turn" && !live && (isPrivate || isFollowUp || thread.status !== "error")) {
      const { seq, scope: { turnId } } = completion;
      const text = await this.turnAssistantText(thread.id, completion, signal);
      const stillRunning = !isPrivate && thread.status === "idle" && (thread.activeBackgroundAgentCount ?? 0) > 0;
      const observation = `${stillRunning ? "running" : "idle"}:${seq}:${fingerprint(text)}`;
      await resume(turnId, observation, row =>
        this.reportIdle(thread, row, text, observation, !stillRunning, seq, stillRunning, reportedTurn(turnId)));
    } else if (isPrivate) this.journal.closeRecovery(scope, thread.id);
    return decided;
  }

  private hasBoundRecovery(tracked: Tracking) {
    if (tracked.failedSeq !== null || tracked.recoveredFollowUp) return true;
    const scope = this.connection?.scope;
    return Boolean(scope && tracked.turnId && tracked.reconcileSeq && tracked.followUpClaimId === null &&
      (tracked.status === "running" || tracked.status === "waiting_for_input") &&
      this.journal.queuedClaimId(scope, tracked) !== undefined);
  }

  /**
   * Settle the turn that recovered a failed task by its own ID. Ordinary tracking
   * reads the latest turn, which can already be a different one.
   */
  private async finishRecoveredTurn(thread: Thread, tracked: Tracking, signal: AbortSignal): Promise<boolean> {
    const { turnId } = tracked;
    // Explicit retries after private work also cover only the bound turn.
    const failedSeq = tracked.failedSeq ?? (this.hasBoundRecovery(tracked) ? tracked.reconcileSeq : null);
    // A follow-up keeps to its own turn while that turn's background agents finish.
    const isWaiting = Boolean(tracked.waitingBackground);
    if (!turnId || failedSeq === null || tracked.followUpClaimId !== null || (isWaiting && !tracked.recoveredFollowUp) ||
        (tracked.status !== "running" && tracked.status !== "waiting_for_input")) return false;
    let isPrivate = false;
    let originalRequest: string | undefined;
    let started = false;
    let error: (ThreadEvents[number] & { type: "provider/error" })["data"] | undefined;
    let end: { seq: number; completion?: ThreadEvents[number] & { type: "turn/completed" } } | undefined;
    scan: for await (const page of this.eventPages({
      threadId: thread.id, afterSeq: String(isWaiting ? failedSeq : Math.max(failedSeq, tracked.idleSeq)), signal,
      types: ["turn/started", "turn/input/accepted", "turn/completed", "provider/error"],
    }, "asc")) {
      for (const event of page) {
        const isRecovered = event.scope.kind === "turn" && event.scope.turnId === turnId;
        if (event.type === "provider/error") {
          if (isRecovered) error = event.data;
        } else if (!isRecovered) {
          // Another turn began, so this one crashed without a completion record.
          if (started && event.type !== "turn/completed") {
            end = { seq: event.seq - 1 };
            break scan;
          }
        } else if (event.type === "turn/completed") {
          end = { seq: event.seq, completion: event };
          break scan;
        } else {
          started = true;
          if (event.type !== "turn/input/accepted") continue;
          const requestId = event.data.clientRequestId;
          originalRequest ??= requestId;
          isPrivate ||= !requestId || !(await this.resolveAutomatedRequests(thread.id, new Set([requestId]), undefined, signal) ||
            await this.isContextRetry(thread.id, tracked.taskId, requestId, signal, tracked.failedRequestId));
        }
      }
    }
    if (!end) return false;
    const { seq, completion } = end;
    if (isPrivate) {
      if (completion?.data.status === "failed" || (!completion && error)) {
        return this.observe(thread, { status: "failed" }, `failed:${seq}`, undefined, tracked.taskId, { keepLaterTurnsInBb: true });
      }
      await this.clearWithoutPrivateText({ ...thread, environmentId: null }, tracked, seq, true, "private-cleared", true);
      return true;
    }
    if (!completion || completion.data.status === "failed") {
      const summary = providerFailure(error?.errorInfo?.category) ?? this.failureSummary(error?.message);
      const scope = this.connection?.scope;
      const scopedRetry = tracked.recoveredFollowUp && scope && this.journal.queuedClaimId(scope, tracked) !== undefined;
      // A scoped retry can recover through another retry of the same
      // request, never through unrelated automation after private input.
      const requestId = scopedRetry && originalRequest
        ? (await this.findRequest(thread.id, originalRequest, signal))?.retryOfRequestId : undefined;
      const recoverable = (!scopedRetry || !!requestId) && await this.privateInputSeq(tracked, signal) === undefined;
      return this.observe(thread, { status: "failed", summary }, `failed:${seq}`,
        undefined, undefined, undefined, undefined, recoverable ? { seq, turnId, requestId } : undefined);
    }
    // A start keeps following automated turns in order. A follow-up covers only this one.
    if (!tracked.recoveredFollowUp) {
      const scope = this.connection?.scope;
      const privateSeq = await this.privateInputSeq(tracked, signal);
      if (!scope || privateSeq === undefined) return false;
      await this.reconcileAutomatedContinuations(scope, thread, tracked, signal, privateSeq);
      return true;
    }
    if (completion.data.status !== "completed") {
      await this.clearWithoutPrivateText(thread, tracked, seq, true, "private-cleared");
      return true;
    }
    const stillRunning = (thread.activeBackgroundAgentCount ?? 0) > 0;
    if (isWaiting && stillRunning) return true;
    const text = await this.turnAssistantText(thread.id, completion, signal, tracked.commandSeq ?? undefined);
    return this.reportIdle(thread, tracked, text, `${stillRunning ? "running" : "idle"}:${seq}:${fingerprint(text)}`,
      !stillRunning, seq, stillRunning, this.connection?.liveReads ? turnId : undefined);
  }

  private async reconcileFailures(scope: string, targets: ReadonlyMap<string, Target>, signal: AbortSignal) {
    this.journal.dropUnreportedRecoveries(scope);
    const candidates: Tracking[] = [];
    for (const row of this.journal.failedRecoveryCandidates(scope)) {
      // Turning a project off withdraws the task for good, even before
      // the upgrade reads its history. A host that is only offline does not.
      if (row.projectId && this.connection?.disabledTargetIds?.includes(row.projectId)) this.journal.closeRecovery(scope, row.threadId);
      else if (row.commandSeq !== null && (!row.projectId || targets.has(row.projectId))) candidates.push(row);
    }
    for (let i = 0; i < candidates.length; i += 100) {
      signal.throwIfAborted();
      const batch = candidates.slice(i, i + 100);
      const threadIds = batch.map(row => row.threadId);
      const open = new Map((await this.bb.sdk.threads.list({ threadIds, archived: false, signal })).map(thread => [thread.id, thread]));
      const missing = threadIds.filter(id => !open.has(id));
      if (missing.length) {
        for (const thread of await this.bb.sdk.threads.list({ threadIds: missing, archived: true, signal })) {
          this.journal.closeRecovery(scope, thread.id);
        }
      }
      for (const row of batch) {
        const summary = open.get(row.threadId);
        if (!summary) continue;
        const settled = summary.status === "idle" || summary.status === "error";
        if (settled && summary.updatedAt <= row.reconcileUpdatedAt) continue;
        const thread = await this.bb.sdk.threads.get({ threadId: row.threadId, signal });
        const { undecided } = await this.recoverFailure(thread, row, signal, summary.hasPendingInteraction);
        if (settled && !undecided && !summary.hasPendingInteraction) this.journal.advanceReconcileCursor(scope, row.threadId, row.taskId, 0, summary.updatedAt);
      }
    }
  }

  private async interactionAllowed(
    threadId: string,
    tracked: Tracking,
    interaction: Pick<Interaction, "turnId" | "createdAt">,
    signal: AbortSignal,
  ): Promise<boolean> {
    // A BB steer can join the very first turn. Wait for its completion
    // before settling an active task, without forwarding the question.
    if (await this.privateContinuation(tracked, signal)) return false;
    if (tracked.recoveredFollowUp && interaction.turnId !== tracked.turnId) return false;
    if (!tracked.waitingBackground && tracked.idleSeq === 0 && tracked.status !== "idle") {
      if (!this.hasBoundRecovery(tracked)) return true;
      if (interaction.turnId === tracked.turnId) return true;
      return !tracked.recoveredFollowUp && this.turnOwnedByAutomatedContinuation(
        threadId, interaction.turnId, signal, tracked.reconcileSeq, interaction.createdAt);
    }
    const turnId = interaction.turnId ?? undefined;
    if (turnId) {
      return await this.turnOwnedByAutomatedContinuation(threadId, turnId, signal, tracked.idleSeq, interaction.createdAt) ||
        (tracked.idleSeq === 0 && !await this.hasAnyTurnEvents(threadId, signal));
    }
    return tracked.idleSeq === 0 && !await this.hasAnyTurnEvents(threadId, signal);
  }

  private interaction(thread: Thread, interaction: Interaction, hidePrompt = false) {
    return this.observe(thread, waitingProgress(interaction, text => this.redact(text), hidePrompt),
      `interaction:${interaction.id}`);
  }

  registerSpawnAdmission() {
    const submissionSchema = z.object({ scope: z.string(), claimId: z.number().int(), attemptToken: z.string() });
    this.bb.experimental_hooks.on("message.dispatch", context => {
      const submission = context.experimental_submission;
      if (submission?.pluginId !== this.bb.pluginId) return { action: "proceed" };
      // bo-check uses BB's immutable plugin origin, including for parentless threads.
      if (context.thread.originPluginId !== this.bb.pluginId) {
        return { action: "reject", message: "BB could not verify the origin of this Context start." };
      }
      const parsed = submissionSchema.safeParse(submission.data);
      if (parsed.success && this.journal.admitSpawn(parsed.data.claimId, parsed.data.scope, parsed.data.attemptToken, context.thread.id)) {
        return { action: "proceed" };
      }
      return { action: "reject", message: "This Context start was superseded by another attempt." };
    });
  }

  registerEvents() {
    const run = (threadId: string, task: (tracked: Tracking) => Promise<void>, allowDone = false, hasQuestion = false) => {
      const scope = this.connection?.scope;
      return this.threadEvent(async () => {
        await this.restoreConnection();
        const activeScope = this.connection?.scope;
        if (!activeScope || (scope && scope !== activeScope)) return;
        const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
        await this.validateLegacy(activeScope, signal, threadId);
        const row = this.journal.tracked(activeScope, threadId);
        const tracked = row && await this.execution(activeScope, row, signal);
        if (tracked && canRecoverFailure(tracked)) {
          await this.recoverFailure(await this.bb.sdk.threads.get({ threadId, signal }), tracked, signal, hasQuestion);
          return;
        }
        if (!tracked || (!isObservingTaskStatus(tracked.status) && !(allowDone && tracked.status === "done"))) return;
        if (this.hasBoundRecovery(tracked)) {
          if (await this.finishRecoveredTurn(await this.bb.sdk.threads.get({ threadId, signal }), tracked, signal)) return;
        }
        await task(tracked);
      }).catch(error => {
        if (!this.stop.signal.aborted) {
          this.reconciledInventory = undefined;
          this.reportError = this.errorMessage(error, "A BB thread update could not be processed. BB will reconcile it during sync.");
        }
      });
    };
    this.bb.events.on("thread.active", ({ thread }) => run(thread.id, async tracked => {
      // Spawn can return before BB creates the turn. Send the ID as soon as it exists.
      if ((tracked.status !== "running" && tracked.status !== "queued") || tracked.idleSeq || !this.connection?.liveReads || thread.visibility !== "visible") return;
      const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
      if (tracked.followUpClaimId !== null) {
        await this.observeFollowUp(thread, tracked, { active: true });
        return;
      }
      const turnId = await currentTurn(this.bb.sdk.threads, thread.id, signal);
      if (turnId && (!tracked.recoveredFollowUp || tracked.turnId === turnId) &&
          await this.privateInputSeq(tracked, signal) === undefined) {
        await this.observe(thread, { status: "running", turnId }, `active:${turnId}`);
      }
    }));
    this.bb.events.on("thread.idle", ({ thread, lastAssistantText }) => run(thread.id, tracked => this.idle(thread, tracked, lastAssistantText), true));
    this.bb.events.on("thread.archived", ({ thread }) => {
      const scope = this.connection?.scope;
      return this.threadEvent(async () => {
        await this.restoreConnection();
        const activeScope = this.connection?.scope;
        if (!activeScope || (scope && scope !== activeScope)) return;
        const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
        await this.validateLegacy(activeScope, signal, thread.id);
        let tracked = this.journal.tracked(activeScope, thread.id);
        if (tracked?.recoveredFollowUp && !tracked.turnId) tracked = await this.execution(activeScope, tracked, signal);
        if (tracked && await this.finishRecoveredTurn(thread, tracked, signal)) {
          tracked = this.journal.tracked(activeScope, thread.id);
        }
        this.journal.closeRecovery(activeScope, thread.id);
        if (tracked && isObservingTaskStatus(tracked.status)) {
          await this.archived(thread, tracked);
        }
        for (const row of this.journal.idleRowsForThread(activeScope, thread.id)) {
          if (row.taskId !== tracked?.taskId) await this.reportArchived(thread, row);
        }
      }).catch(error => {
        if (!this.stop.signal.aborted) {
          this.reconciledInventory = undefined;
          this.reportError = this.errorMessage(error, "A BB thread archive could not be processed. BB will reconcile it during sync.");
        }
      });
    });
    this.bb.events.on("thread.failed", ({ thread, error }) => run(thread.id, async tracked => { await this.failure(thread, tracked, error); }));
    this.bb.events.on("turn.failed", ({ threadId, requestId, errorInfo }) => run(threadId, async tracked => {
      if (tracked.status === "pr_opened" || (tracked.status === "idle" && tracked.idleSeq > 0) || tracked.followUpClaimId === null) return;
      const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
      const thread = await this.bb.sdk.threads.get({ threadId, signal });
      await this.observeFollowUp(thread, tracked, { requestId, category: errorInfo?.category });
    }));
    this.bb.events.on("interaction.pending", ({ thread, interaction }) => run(thread.id, async tracked => {
      if (tracked.status === "pr_opened" || (tracked.status === "idle" && tracked.idleSeq > 0 && tracked.followUpClaimId !== null)) return;
      if (tracked.followUpClaimId !== null) await this.observeFollowUp(thread, tracked, { interaction });
      else {
        const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
        if (await this.interactionAllowed(thread.id, tracked, interaction, signal)) {
          await this.interaction(thread, interaction);
        }
      }
    }, false, true));
  }

  private async reconcileAutomatedContinuations(
    scope: string, thread: Pick<Thread, "id" | "updatedAt">, tracked: Tracking, signal: AbortSignal, privateSeq?: number,
  ) {
    if (this.journal.tracked(scope, thread.id)?.taskId !== tracked.taskId) {
      this.pendingDoneThreads.delete(tracked.threadId);
      return;
    }
    const afterSeq = tracked.reconcileSeq > 0 ? String(tracked.reconcileSeq) : undefined;
    // Bound this pass before checking accepted input. A later completion
    // cannot slip past that check, even when the history spans several pages.
    const [latest] = privateSeq !== undefined ? [] : await this.bb.sdk.threads.events.list({
      threadId: thread.id, types: ["turn/completed"], afterSeq, order: "desc", limit: "1", signal,
    });
    privateSeq ??= await this.privateInputSeq(tracked, signal);
    const beforeSeq = privateSeq ?? (latest?.seq ?? tracked.reconcileSeq) + 1;
    let highestSeq = tracked.reconcileSeq;
    let dto: Thread | undefined;
    for await (const page of this.eventPages({
      threadId: thread.id, types: ["turn/completed"], afterSeq, beforeSeq: String(beforeSeq), signal,
    }, "asc")) {
      for (const record of page) {
        if (record.type !== "turn/completed") continue;
        if (record.seq > highestSeq) highestSeq = record.seq;
        if (record.data.status !== "completed") continue;
        // A start's first result need not be automated. The accepted-input
        // scan has already excluded private work before this boundary.
        const initialStart = privateSeq !== undefined && !tracked.idleSeq && !tracked.reconcileSeq &&
          this.journal.isStartCommand(scope, tracked.commandId);
        if (!await this.automatedContinuation(thread.id, record, signal, initialStart ? tracked.taskId : undefined)) continue;
        const current = this.journal.tracked(scope, thread.id, tracked.taskId);
        if (!current || current.followUpClaimId !== null) return;
        const turnText = await this.turnAssistantText(thread.id, record, signal);
        const doneObservation = `done:${record.seq}:${fingerprint(turnText)}`;
        const idleObservation = `idle:${record.seq}:${fingerprint(turnText)}`;
        if (this.journal.hasReport(scope, fingerprint(thread.id, current.taskId, doneObservation)) ||
          this.journal.hasReport(scope, fingerprint(thread.id, current.taskId, idleObservation))) continue;
        if (!turnText && record.seq <= current.idleSeq) continue;
        dto ??= await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        // Only a reply from before the boundary can name a PR. The environment
        // and its background agents may already belong to the private turn.
        if (privateSeq !== undefined) dto = { ...dto, environmentId: null };
        if (privateSeq === undefined && (dto.status !== "idle" || (dto.activeBackgroundAgentCount ?? 0) !== 0)) {
          if (dto.status === "idle" && (dto.activeBackgroundAgentCount ?? 0) > 0 &&
            (current.status === "pr_opened" || current.status === "idle" ||
              (current.status === "done" && !current.prUrl))) {
            await this.reportIdle(dto, current, turnText, `running:${record.seq}:${fingerprint(turnText)}`, false, record.seq, true);
          }
          this.pendingDoneThreads.add(tracked.threadId);
          return;
        }
        if (!turnText) {
          if (current.status === "done" && !current.prUrl) {
            const ok = await this.reportIdle(dto, current, null, idleObservation, true, record.seq);
            if (!ok) return;
          }
          continue;
        }
        const observation = dto.archivedAt !== null ? doneObservation : idleObservation;
        const ok = current.status === "done" && current.prUrl
          ? await this.reportAddendum(dto, current, turnText, record.seq, true)
          : privateSeq !== undefined || current.status === "pr_opened" || current.status === "idle" || current.status === "done"
            ? await this.reportIdle(dto, current, turnText, observation, true, record.seq)
            : true;
        if (!ok) return;
      }
    }
    if (privateSeq !== undefined) {
      // Do not retire the row until every earlier result is safely journalled.
      // On a read failure the same accepted input will bound the next pass.
      const current = this.journal.tracked(scope, thread.id, tracked.taskId);
      if (!current || current.followUpClaimId !== null) return;
      if (current.status === "running" || current.status === "waiting_for_input" || (!current.idleSeq && current.status === "idle")) {
        dto ??= await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        if (!await this.clearWithoutPrivateText({ ...dto, environmentId: null }, current, privateSeq, true, "private-cleared", true)) return;
      } else this.keepLaterTurnsInBb(current);
    }
    this.journal.advanceReconcileCursor(scope, thread.id, tracked.taskId, highestSeq, thread.updatedAt);
    this.pendingDoneThreads.delete(tracked.threadId);
  }

  private async reconcile(
    scope: string,
    targets: Map<string, Target>,
    signal: AbortSignal,
    onlyPullRequests: boolean,
    liveThreadUpdatedAt: ReadonlyMap<string, number>,
    activeBackgroundIds: ReadonlySet<string>,
    extendedSync: boolean,
  ) {
    await this.reconcileFailures(scope, targets, signal);
    const recoverable = this.journal.recoverableThreads(scope, onlyPullRequests).filter(row => row.commandSeq !== null);
    const eligiblePending = new Set<string>();
    for (const tracked of recoverable) {
      if (tracked.projectId && !targets.has(tracked.projectId)) continue;
      if (tracked.status === "pr_opened" && tracked.followUpClaimId === null &&
          this.journal.tracked(scope, tracked.threadId)?.taskId === tracked.taskId) {
        eligiblePending.add(tracked.threadId);
      }
    }
    for (let tracked of recoverable) {
      if (tracked.projectId && !targets.has(tracked.projectId)) continue;
      signal.throwIfAborted();
      const thread = (await this.bb.sdk.threads.list({ threadIds: [tracked.threadId], archived: false, signal }))[0]
        ?? (await this.bb.sdk.threads.list({ threadIds: [tracked.threadId], archived: true, signal }))[0];
      if (!thread) continue;
      const started = await this.execution(scope, tracked, signal);
      if (!started) continue;
      tracked = started;
      if (this.hasBoundRecovery(tracked) &&
          await this.finishRecoveredTurn(await this.bb.sdk.threads.get({ threadId: thread.id, signal }), tracked, signal)) {
        if (thread.archivedAt !== null) {
          this.journal.closeRecovery(scope, thread.id);
          const after = this.journal.tracked(scope, thread.id, tracked.taskId);
          if (after && !after.waitingBackground && isObservingTaskStatus(after.status)) await this.reportArchived(thread, after);
        }
        continue;
      }
      if (tracked.status === "pr_opened" || tracked.status === "done" ||
          (tracked.status === "idle" && tracked.prUrl && !tracked.prStateVerified)) {
        await this.refreshPullRequest(thread, tracked);
        const current = this.journal.tracked(scope, thread.id, tracked.taskId);
        if (tracked.status !== "pr_opened" && current?.status !== "pr_opened") continue;
        if (tracked.followUpClaimId === null) {
          if (current && current.followUpClaimId === null && (current.status === "pr_opened" || current.status === "done")) {
            if (thread.status === "idle" && (!onlyPullRequests || this.pendingDoneThreads.has(tracked.threadId) || thread.updatedAt > current.reconcileUpdatedAt)) {
              await this.reconcileAutomatedContinuations(scope, thread, current, signal);
            } else if (thread.status === "error") {
              this.pendingDoneThreads.delete(tracked.threadId);
            }
          }
        }
        const after = this.journal.tracked(scope, thread.id, tracked.taskId);
        if (after && after.status === "pr_opened" && thread.archivedAt !== null) {
          if (thread.status !== "idle" && thread.status !== "error") {
            this.pendingDoneThreads.add(tracked.threadId);
          } else if (!this.pendingDoneThreads.has(tracked.threadId) &&
            (thread.activity?.activeBackgroundAgentCount ?? 0) === 0) {
            await this.reportArchived(thread, after);
          }
        }
        continue;
      }
      if (tracked.followUpClaimId !== null) {
        const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        const queued = thread.archivedAt !== null && tracked.idleSeq === 0 &&
          await this.hasQueuedFollowUp(dto, signal, followUpReference(tracked.followUpClaimId, tracked.taskId));
        let inFlight = false;
        const pendingInteractions = thread.hasPendingInteraction
          ? (await this.bb.sdk.threads.interactions.list({ threadId: thread.id, signal })).filter(row => row.status === "pending")
          : [];
        if (pendingInteractions.length) {
          for (const interaction of pendingInteractions) {
            if (await this.observeFollowUp(dto, tracked, { interaction })) inFlight = true;
          }
        } else {
          inFlight = await this.observeFollowUp(dto, tracked, tracked.status === "queued" ? { active: true } : undefined);
        }
        if (thread.archivedAt !== null) {
          const after = this.journal.tracked(scope, thread.id, tracked.taskId);
          if (after && isObservingTaskStatus(after.status)) {
            if (inFlight || queued || (dto.activeBackgroundAgentCount ?? 0) > 0) {
              if (!after.waitingBackground) {
                this.journal.setWaitingBackground(scope, thread.id, tracked.taskId, true, after.idleSeq);
              }
            } else {
              await this.reportArchived(thread, after);
            }
          }
        }
        continue;
      }
      if (thread.archivedAt !== null) {
        if (thread.status === "idle") {
          const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
          if (dto.status === "idle") await this.idle(dto, tracked, null);
          if ((dto.activeBackgroundAgentCount ?? 0) > 0) continue;
        } else if (thread.status === "error") {
          const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
          if (dto.status === "error") await this.failure(dto, tracked);
        } else {
          if (thread.hasPendingInteraction) {
            const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
            const interactions = await this.bb.sdk.threads.interactions.list({ threadId: thread.id, signal });
            for (const interaction of interactions.filter(row => row.status === "pending")) {
              if (await this.interactionAllowed(thread.id, tracked, interaction, signal)) {
                await this.interaction(dto, interaction);
              }
            }
          }
          if (!tracked.waitingBackground) {
            this.journal.setWaitingBackground(scope, thread.id, tracked.taskId, true, tracked.idleSeq);
          }
          continue;
        }
        const after = this.journal.tracked(scope, thread.id, tracked.taskId);
        if (after && isObservingTaskStatus(after.status)) await this.reportArchived(thread, after);
      } else if (thread.hasPendingInteraction) {
        const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        const interactions = await this.bb.sdk.threads.interactions.list({ threadId: thread.id, signal });
        for (const interaction of interactions.filter(row => row.status === "pending")) {
          if (await this.interactionAllowed(thread.id, tracked, interaction, signal)) {
            await this.interaction(dto, interaction);
          }
        }
      } else if (thread.status === "idle") {
        const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        if (dto.status === "idle") await this.idle(dto, tracked, null);
      } else if (thread.status === "error") {
        const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        if (dto.status === "error") {
          const reportedFailure = await this.failure(dto, tracked);
          if (!reportedFailure && (tracked.waitingBackground || tracked.idleSeq > 0) && (dto.activeBackgroundAgentCount ?? 0) === 0) {
            const [latestCompleted] = tracked.idleSeq === 0
              ? await this.bb.sdk.threads.events.list({ threadId: dto.id, types: ["turn/completed"], limit: "1", order: "desc", signal })
              : [];
            const hasCompleted = Boolean(
              latestCompleted?.type === "turn/completed" &&
              latestCompleted.data.status === "completed" &&
              await this.idleTurnAllowed(dto.id, tracked, latestCompleted, signal),
            );
            const clearSeq = hasCompleted ? latestCompleted!.seq : (tracked.idleSeq || dto.latestAttentionAt || undefined);
            await this.clearWithoutPrivateText(dto, tracked, clearSeq, hasCompleted, "bg-cleared");
            this.pendingDoneThreads.delete(tracked.threadId);
          }
        }
      }
    }

    // Reconcile done and settled idle tasks only when their thread's updatedAt advanced beyond
    // reconcileUpdatedAt, when an earlier recovery saw an off-page continuation still running,
    // or when a settled idle thread just disappeared from open threads and may have been archived.
    const justDisappeared = new Set<string>();
    if (this.lastOpenThreadIds) {
      for (const id of this.lastOpenThreadIds) {
        if (!liveThreadUpdatedAt.has(id)) justDisappeared.add(id);
      }
    }
    const doneCandidates = this.journal.doneContinuationCandidates(scope)
      .filter(tracked => tracked.commandSeq !== null && (!tracked.projectId || targets.has(tracked.projectId)));
    const boundedIdleIds = onlyPullRequests
      ? [...new Set([...liveThreadUpdatedAt.keys(), ...justDisappeared, ...this.pendingDoneThreads])]
      : [];
    const idleCandidates = (onlyPullRequests
      ? this.journal.settledIdleCandidatesForThreads(scope, boundedIdleIds)
      : this.journal.settledIdleCandidates(scope))
      .filter(tracked => tracked.commandSeq !== null && (!tracked.projectId || targets.has(tracked.projectId)));
    for (const tracked of doneCandidates) {
      if (tracked.followUpClaimId === null || (extendedSync && !tracked.prUrl)) eligiblePending.add(tracked.threadId);
    }
    for (const tracked of idleCandidates) {
      const needsLegacyDone = !extendedSync && needsLegacySettlement(tracked);
      const needsExtendedIdle = extendedSync && Boolean(tracked.legacyDoneSent);
      if (tracked.isLatest === 1 && (tracked.followUpClaimId === null || needsLegacyDone || needsExtendedIdle)) {
        eligiblePending.add(tracked.threadId);
      }
    }
    for (const pendingId of [...this.pendingDoneThreads]) {
      if (!eligiblePending.has(pendingId)) this.pendingDoneThreads.delete(pendingId);
    }
    type Candidate = Tracking & { isLatest?: 0 | 1 };
    const toInspect: Candidate[] = [];
    const unknownIds: Candidate[] = [];
    const archiveCheckIds: Candidate[] = [];
    for (const tracked of doneCandidates) {
      const canContinue = tracked.followUpClaimId === null;
      const needsUpgradeToIdle = extendedSync && !tracked.prUrl && (!onlyPullRequests || this.pendingDoneThreads.has(tracked.threadId));
      const liveUpdatedAt = liveThreadUpdatedAt.get(tracked.threadId);
      if (liveUpdatedAt !== undefined) {
        if ((canContinue && (liveUpdatedAt > tracked.reconcileUpdatedAt || this.pendingDoneThreads.has(tracked.threadId))) || needsUpgradeToIdle) {
          toInspect.push(tracked);
        }
      } else if ((!onlyPullRequests && (canContinue || needsUpgradeToIdle)) ||
        ((canContinue || (extendedSync && !tracked.prUrl)) && this.pendingDoneThreads.has(tracked.threadId))) {
        unknownIds.push(tracked);
      }
    }
    for (const tracked of idleCandidates) {
      const canContinue = tracked.followUpClaimId === null && tracked.isLatest === 1;
      const needsLegacyDone = !extendedSync && tracked.isLatest === 1 && needsLegacySettlement(tracked);
      const needsExtendedIdle = extendedSync && tracked.isLatest === 1 && Boolean(tracked.legacyDoneSent);
      const liveUpdatedAt = liveThreadUpdatedAt.get(tracked.threadId);
      if (liveUpdatedAt !== undefined) {
        if ((canContinue && (liveUpdatedAt > tracked.reconcileUpdatedAt ||
          this.pendingDoneThreads.has(tracked.threadId) || activeBackgroundIds.has(tracked.threadId))) || needsLegacyDone || needsExtendedIdle) {
          toInspect.push(tracked);
        }
      } else if (!onlyPullRequests || (canContinue && this.pendingDoneThreads.has(tracked.threadId)) || needsLegacyDone || needsExtendedIdle) {
        unknownIds.push(tracked);
      } else if (justDisappeared.has(tracked.threadId)) {
        archiveCheckIds.push(tracked);
      }
    }
    const adoptUpgradedBackgroundChild = async (
      thread: Pick<Thread, "id" | "projectId" | "updatedAt" | "status" | "archivedAt"> & { activity?: { activeBackgroundAgentCount?: number } },
      tracked: Candidate,
    ) => {
      if (tracked.status !== "idle" || tracked.idleSeq <= 0 || tracked.followUpClaimId !== null || tracked.isLatest !== 1) return false;
      const hasBg = (thread.activity?.activeBackgroundAgentCount ?? 0) > 0 || activeBackgroundIds.has(thread.id);
      if (!hasBg) return false;
      const newer = await this.bb.sdk.threads.events.list({
        threadId: thread.id,
        types: ["client/turn/requested", "client/turn/start", "turn/input/accepted", "turn/completed"],
        afterSeq: String(tracked.idleSeq), limit: "1", order: "asc", signal,
      });
      if (newer.length > 0) return false;
      const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
      if (dto.status !== "idle" || (dto.activeBackgroundAgentCount ?? 0) === 0) return false;
      await this.observe(dto, { status: "running" }, `running:${tracked.idleSeq}:upgraded-bg`, undefined, tracked.taskId, { idleSeq: tracked.idleSeq, waitingBackground: true });
      return true;
    };
    const reconcileSettledIdleThread = async (
      thread: Pick<Thread, "id" | "projectId" | "updatedAt" | "status" | "archivedAt"> & { activity?: { activeBackgroundAgentCount?: number } },
      tracked: Candidate,
    ) => {
      if (await adoptUpgradedBackgroundChild(thread, tracked)) return;
      if (tracked.followUpClaimId === null) {
        await this.reconcileAutomatedContinuations(scope, thread, tracked, signal);
      }
      if (extendedSync && tracked.status === "done" && !tracked.prUrl && thread.archivedAt === null) {
        const after = this.journal.tracked(scope, thread.id, tracked.taskId);
        if (after && after.status === "done" && !after.prUrl) {
          const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
          if (dto.archivedAt === null && dto.status === "idle") {
            const [latestCompleted] = await this.bb.sdk.threads.events.list({
              threadId: thread.id, types: ["turn/completed"], limit: "1", order: "desc", signal,
            });
            const seq = Math.max(after.idleSeq, latestCompleted?.seq ?? 0, after.reconcileSeq, 1);
            if ((dto.activeBackgroundAgentCount ?? 0) > 0) {
              await this.observe(dto, { status: "running" }, `running:${after.turn}:${seq}:v122-upgrade`, undefined, after.taskId, { idleSeq: seq, waitingBackground: true });
            } else {
              await this.observe(dto, { status: "idle" }, `idle:${after.turn}:${seq}:v122-upgrade`, undefined, after.taskId, { idleSeq: seq, waitingBackground: false });
            }
            this.pendingDoneThreads.delete(tracked.threadId);
          }
        }
      }
      const blockedByContinuation = tracked.followUpClaimId === null && this.pendingDoneThreads.has(tracked.threadId);
      if (!extendedSync && tracked.status === "idle" && tracked.idleSeq > 0 && tracked.isLatest === 1) {
        const after = this.journal.tracked(scope, thread.id, tracked.taskId);
        if (after && after.status === "idle" && needsLegacySettlement(after) && !blockedByContinuation) {
          const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
          if (dto.status === "idle" && (dto.activeBackgroundAgentCount ?? 0) === 0) {
            if (await this.observe(dto, { status: "idle" }, `idle:${after.turn}:${after.idleSeq}:${after.wireRevision}:legacy-settled`, undefined, after.taskId, { idleSeq: after.idleSeq, waitingBackground: false }, "done") &&
              tracked.followUpClaimId !== null) {
              this.pendingDoneThreads.delete(tracked.threadId);
            }
          }
        }
      } else if (extendedSync && tracked.status === "idle" && tracked.idleSeq > 0 && tracked.legacyDoneSent && tracked.isLatest === 1) {
        const after = this.journal.tracked(scope, thread.id, tracked.taskId);
        if (after && after.status === "idle" && after.legacyDoneSent && !blockedByContinuation) {
          const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
          if (dto.archivedAt === null && dto.status === "idle" && (dto.activeBackgroundAgentCount ?? 0) === 0) {
            if (await this.observe(dto, { status: "idle" }, `idle:${after.turn}:${after.idleSeq}:${after.wireRevision}:extended-upgrade`, undefined, after.taskId, { idleSeq: after.idleSeq, waitingBackground: false }) &&
              tracked.followUpClaimId !== null) {
              this.pendingDoneThreads.delete(tracked.threadId);
            }
          }
        }
      }
    };
    const forwardPendingInteractionIfAllowed = async (
      thread: Pick<Thread, "id"> & { hasPendingInteraction?: boolean },
      tracked: Candidate,
    ): Promise<boolean> => {
      if (!thread.hasPendingInteraction || tracked.status !== "idle" || tracked.followUpClaimId !== null || tracked.isLatest !== 1) return false;
      const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
      const interactions = await this.bb.sdk.threads.interactions.list({ threadId: thread.id, signal });
      let forwarded = false;
      for (const interaction of interactions.filter(row => row.status === "pending")) {
        if (await this.interactionAllowed(thread.id, tracked, interaction, signal)) {
          if (await this.interaction(dto, interaction)) forwarded = true;
        }
      }
      return forwarded;
    };
    const reconcileOpenSettledCandidate = async (
      thread: Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["list"]>>[number],
      tracked: Candidate,
    ) => {
      if (await forwardPendingInteractionIfAllowed(thread, tracked)) {
        this.pendingDoneThreads.add(tracked.threadId);
        return;
      }
      if (thread.status === "idle") {
        await reconcileSettledIdleThread(thread, tracked);
      } else if (thread.status === "error") {
        if (tracked.status === "idle" && tracked.followUpClaimId === null && tracked.isLatest === 1) {
          const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
          if (dto.status === "error") await this.failure(dto, tracked);
        }
        this.journal.advanceReconcileCursor(scope, thread.id, tracked.taskId, tracked.reconcileSeq, thread.updatedAt);
        this.pendingDoneThreads.delete(tracked.threadId);
      } else {
        if (tracked.status === "idle" && tracked.followUpClaimId === null && tracked.isLatest === 1) {
          if (await this.privateContinuation(tracked, signal)) return;
          const activeSeq = await this.activeAutomatedContinuationSeq(thread.id, tracked.idleSeq, signal);
          if (activeSeq !== undefined) {
            const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
            if (dto.archivedAt === null && dto.status !== "idle" && dto.status !== "error") {
              await this.observe(dto, { status: "running" }, `running:${activeSeq}:automated-continuation`, undefined, tracked.taskId, { idleSeq: tracked.idleSeq });
            }
          }
        }
        this.pendingDoneThreads.add(tracked.threadId);
      }
    };
    const handleArchivedIdle = async (
      thread: Pick<Thread, "id" | "projectId" | "archivedAt" | "status" | "updatedAt"> & {
        hasPendingInteraction?: boolean;
        activity?: { activeBackgroundAgentCount?: number };
      },
      tracked: Candidate,
    ) => {
      const canContinue = tracked.followUpClaimId === null && tracked.isLatest === 1;
      if (canContinue) {
        if (thread.status !== "idle" && thread.status !== "error") {
          await forwardPendingInteractionIfAllowed(thread, tracked);
          this.pendingDoneThreads.add(tracked.threadId);
          return;
        }
        if (thread.status === "idle") {
          if ((thread.activity?.activeBackgroundAgentCount ?? 0) > 0) {
            await adoptUpgradedBackgroundChild(thread, tracked);
            await this.reconcileAutomatedContinuations(scope, thread, tracked, signal);
            this.pendingDoneThreads.add(tracked.threadId);
            return;
          }
          await this.reconcileAutomatedContinuations(scope, thread, tracked, signal);
          if (this.pendingDoneThreads.has(tracked.threadId)) return;
        } else if (thread.status === "error") {
          const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
          if (dto.status === "error") await this.failure(dto, tracked);
        }
        this.pendingDoneThreads.delete(tracked.threadId);
      }
      const after = this.journal.tracked(scope, thread.id, tracked.taskId);
      if (after && after.status === "idle") await this.reportArchived(thread, after);
    };
    for (const tracked of toInspect) {
      signal.throwIfAborted();
      const thread = (await this.bb.sdk.threads.list({ threadIds: [tracked.threadId], archived: false, signal }))[0];
      if (!thread) {
        if (tracked.status === "idle") {
          const archivedThread = (await this.bb.sdk.threads.list({ threadIds: [tracked.threadId], archived: true, signal }))[0];
          if (archivedThread) {
            await handleArchivedIdle(archivedThread, tracked);
            continue;
          }
        }
        this.pendingDoneThreads.delete(tracked.threadId);
      } else {
        await reconcileOpenSettledCandidate(thread, tracked);
      }
    }
    for (let i = 0; i < unknownIds.length; i += 100) {
      signal.throwIfAborted();
      const batch = unknownIds.slice(i, i + 100);
      const ids = [...new Set(batch.map(row => row.threadId))];
      const found = new Map<string, Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["list"]>>[number]>();
      for (const item of await this.bb.sdk.threads.list({ threadIds: ids, archived: false, signal })) found.set(item.id, item);
      const missing = ids.filter(id => !found.has(id));
      if (missing.length) {
        for (const item of await this.bb.sdk.threads.list({ threadIds: missing, archived: true, signal })) found.set(item.id, item);
      }
      for (const tracked of batch) {
        const thread = found.get(tracked.threadId);
        const latest = tracked.status === "done" || tracked.isLatest === 1;
        if (!thread) {
          if (latest) this.pendingDoneThreads.delete(tracked.threadId);
          continue;
        }
        if (tracked.status === "idle" && thread.archivedAt !== null) {
          await handleArchivedIdle(thread, tracked);
          continue;
        }
        const needsLegacyDone = !extendedSync && tracked.status === "idle" && tracked.idleSeq > 0 && latest && needsLegacySettlement(tracked);
        const needsExtendedIdle = extendedSync && tracked.status === "idle" && tracked.idleSeq > 0 && latest && Boolean(tracked.legacyDoneSent);
        const needsUpgradeToIdle = extendedSync && tracked.status === "done" && !tracked.prUrl && thread.archivedAt === null;
        if (!latest || (tracked.followUpClaimId !== null && !needsLegacyDone && !needsExtendedIdle && !needsUpgradeToIdle)) continue;
        if (thread.updatedAt <= tracked.reconcileUpdatedAt && !this.pendingDoneThreads.has(tracked.threadId) &&
          !(thread.status === "idle" && ((thread.activity?.activeBackgroundAgentCount ?? 0) > 0 || needsLegacyDone || needsExtendedIdle || needsUpgradeToIdle))) continue;
        await reconcileOpenSettledCandidate(thread, tracked);
      }
    }
    for (let i = 0; i < archiveCheckIds.length; i += 100) {
      signal.throwIfAborted();
      const batch = archiveCheckIds.slice(i, i + 100);
      const ids = [...new Set(batch.map(row => row.threadId))];
      const found = new Map<string, Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["list"]>>[number]>();
      for (const item of await this.bb.sdk.threads.list({ threadIds: ids, archived: true, signal })) {
        found.set(item.id, item);
      }
      for (const tracked of batch) {
        const thread = found.get(tracked.threadId);
        if (thread && thread.archivedAt !== null) await handleArchivedIdle(thread, tracked);
      }
    }
    const now = Date.now();
    if (!onlyPullRequests) {
      this.offPageIdleCursor = "";
      this.lastOffPageArchiveSweepAt = now;
    } else if (now - this.lastOffPageArchiveSweepAt >= offPageArchiveSweepMs) {
      const offPageIds: string[] = [];
      let cursor = this.offPageIdleCursor;
      for (let steps = 0; steps < 5 && offPageIds.length < 100; steps++) {
        const remaining = 100 - offPageIds.length;
        const page = this.journal.settledIdleThreadIdsPage(scope, cursor, remaining);
        if (!page.length) {
          cursor = "";
          break;
        }
        for (const id of page) {
          if (!liveThreadUpdatedAt.has(id) && !justDisappeared.has(id) && !this.pendingDoneThreads.has(id)) {
            offPageIds.push(id);
          }
        }
        cursor = page.length < remaining ? "" : page.at(-1)!;
        if (!cursor) break;
      }
      if (offPageIds.length) {
        const [openRows, archivedRows] = await Promise.all([
          this.bb.sdk.threads.list({ threadIds: offPageIds, archived: false, signal }),
          this.bb.sdk.threads.list({ threadIds: offPageIds, archived: true, signal }),
        ]);
        const openById = new Map(openRows.map(row => [row.id, row]));
        const archivedById = new Map(archivedRows.filter(row => row.archivedAt !== null).map(row => [row.id, row]));
        const matchedIds = [...new Set([...openById.keys(), ...archivedById.keys()])];
        if (matchedIds.length) {
          const candidates = this.journal.settledIdleCandidatesForThreads(scope, matchedIds)
            .filter(tracked => tracked.commandSeq !== null && (!tracked.projectId || targets.has(tracked.projectId)));
          for (const tracked of candidates) {
            const archivedThread = archivedById.get(tracked.threadId);
            if (archivedThread) {
              await handleArchivedIdle(archivedThread, tracked);
              continue;
            }
            const openThread = openById.get(tracked.threadId);
            const needsLegacyDone = !extendedSync && tracked.isLatest === 1 && needsLegacySettlement(tracked);
            const needsExtendedIdle = extendedSync && tracked.isLatest === 1 && Boolean(tracked.legacyDoneSent);
            if (!openThread || tracked.isLatest !== 1 || (tracked.followUpClaimId !== null && !needsLegacyDone && !needsExtendedIdle)) continue;
            if (openThread.updatedAt <= tracked.reconcileUpdatedAt && !this.pendingDoneThreads.has(tracked.threadId) &&
              !(openThread.status === "idle" && ((openThread.activity?.activeBackgroundAgentCount ?? 0) > 0 || needsLegacyDone || needsExtendedIdle))) continue;
            await reconcileOpenSettledCandidate(openThread, tracked);
          }
        }
      }
      this.offPageIdleCursor = cursor;
      this.lastOffPageArchiveSweepAt = now;
    }
    this.lastOpenThreadIds = new Set(liveThreadUpdatedAt.keys());
  }

  sync(callerSignal?: AbortSignal) {
    return this.exclusive(async () => {
      await this.restoreConnection();
      return this.syncOnce(callerSignal);
    });
  }

  syncNow() {
    return this.exclusive(async () => {
      await this.restoreConnection();
      // syncOnce records a safe error for status if Context cannot be reached.
      const result = await this.syncOnce(AbortSignal.timeout(syncNowTimeout)).catch(() => undefined);
      if (result === "disconnected") this.lastError = "Connect BB to Context first.";
    });
  }

  private async getCatalog(config: Defaults, signal: AbortSignal, projects?: Target[]) {
    return this.catalog ??= await discover(this.bb.sdk, config, signal,
      projects && projectHostIds(projects));
  }

  private async runOptions(fields: Set<keyof RunOptions>, config: Defaults, signal: AbortSignal, projects: Target[]) {
    if (!fields.size) return;
    const catalog = fields.has("models") || fields.has("hosts") || fields.has("resolvedDefault")
      ? await this.getCatalog(config, signal, projects) : undefined;
    const sendHosts = fields.has("hosts") && (!catalog?.hostsTruncated || fields.has("hostsTruncated"));
    const options: RunOptions = {
      hosts: sendHosts ? catalog?.hosts : undefined,
      hostsTruncated: sendHosts && catalog?.hostsTruncated ? true : undefined,
      resolvedDefault: catalog?.resolvedDefault, priorityChain: config.priorityChain, models: catalog?.models.length ? catalog.models : undefined,
      supportsModel: true, supportsProviderId: true, supportsReasoningLevel: true, supportsBaseBranch: true,
      supportsPlan: true, supportsFork: true, supportsServiceTier: true, supportsWorkspaceMode: true,
    };
    for (const key of Object.keys(options) as (keyof RunOptions)[]) if (!fields.has(key)) delete options[key];
    return options;
  }

  private async readSharingPolicy(
    active: ConnectionState, { projects, uncertainTargetIds, snapshot }: TargetInventory, config: typeof configDefaults,
    signal: AbortSignal, cached?: ConnectionState["inventory"],
  ) {
    const capabilities = cached?.capabilities ?? await active.client.syncCapabilities(signal);
    const previous = new Set(active.advertisedIds);
    const held = uncertainTargetIds.filter(id => previous.has(id));
    if ((!capabilities.uncertainTargetIds && held.length) || uncertainTargetIds.length > targetLimit) {
      throw new RunnerError("BB could not verify all shared projects. BB will retry the sync.");
    }
    if (snapshot && (active.client.supportsWorkspace || capabilities.runOptions.has("hosts"))) {
      // Use exactly the enrollment result behind this grant decision, including a timeout.
      this.catalog = await discover(this.bb.sdk, config, signal,
        projectHostIds(projects), snapshot);
    }
    const runOptions = await this.runOptions(capabilities.runOptions, config, signal, projects);
    const workspaces = await this.advertisedWorkspaces(active, projects, config, signal);
    const targets = { workspaces,
      uncertainTargetIds: capabilities.uncertainTargetIds && uncertainTargetIds.length ? uncertainTargetIds : undefined };
    if (runOptions) fitCatalog(runOptions, 244 * 1024 - Buffer.byteLength(JSON.stringify(targets)));
    const payload = { ...targets, runOptions };
    // A policy-only write can change the server inventory even if the next claim fails.
    const advertisedIds = [...projects.map(project => project.id), ...held];
    const inventory = { payload, capabilities, advertisedIds };
    if (cached) return inventory;
    active.liveReads = capabilities.liveReads;
    if (!capabilities.sharingPolicy) {
      active.acceptsRunOptions = false;
      active.extendedSync = false;
      active.directoryRequest = undefined;
      return inventory;
    }
    const policy = await active.client.sync({
      contractVersion: version, runnerName: active.credentials.name, runnerKind: "bb", ...payload, claimLimit: 0,
    }, signal);
    active.advertisedIds = advertisedIds;
    const scope = fingerprint(active.credentials.runnerUrl, policy.connectionId);
    if (active.scope && active.scope !== scope) {
      active.disabledTargetIds = undefined;
      active.directoryRequest = undefined;
    }
    active.scope = scope;
    active.disabledTargetIds = policy.disabledTargetIds ?? active.disabledTargetIds;
    active.directoryRequest = policy.threadDirectoryRequest;
    active.extendedSync = policy.disabledTargetIds !== undefined;
    active.acceptsRunOptions = policy.acceptedRunOptions;
    active.liveReads &&= policy.acceptedAbilities;
    if (policy.readRequests?.length) {
      // A policy-only sync can still lease reads. Apply its fresh disabled list before any SDK access.
      const enabled = new Map(workspaces.filter(w => !active.disabledTargetIds?.includes(w.id)).map(w => [w.id, w]));
      await this.readBatch(active, policy.readRequests, enabled, sharedThreadLink(active, config.baseUrl || this.bb.server.experimental_appUrl), signal);
    }
    if (!policy.acceptedRunOptions) payload.runOptions = undefined;
    return inventory;
  }

  private async readBatch(
    active: ConnectionState, requests: CodingRunnerReadRequest[], targets: ReadonlyMap<string, Workspace>,
    base: string | null, connectionSignal: AbortSignal,
  ) {
    this.activeBurstUntil = Date.now() + 60_000;
    // Bound the whole group of up to five independent SDK reads. Send receipts
    // serially so simultaneous requests never race an OAuth refresh.
    const scope = active.scope;
    const replies = requests.map(async request => {
      const signal = AbortSignal.any([connectionSignal, AbortSignal.timeout(8_000)]);
      const input = { contractVersion: version, requestId: request.requestId } as const;
      try {
        const result = await liveRead(request, { sdk: this.bb.sdk, targets, base, redact: text => this.redactCredentials(text), signal });
        return { ...input, ok: true, result };
      } catch {
        return { ...input, ok: false, errorCode: signal.aborted ? "read_timeout" : "read_unavailable",
          errorMessage: signal.aborted ? "The BB read timed out." : "This BB read is unavailable." };
      }
    });
    for (const reply of replies) {
      const input = await reply;
      connectionSignal.throwIfAborted();
      try {
        await active.client.sendReadResult(input, AbortSignal.any([connectionSignal, AbortSignal.timeout(8_000)]));
        if (scope && "result" in input && input.result.kind === "search") {
          this.journal.rememberDirectoryPage(scope, input.result.threads.filter(thread => targets.has(thread.targetId)));
        }
      } catch (error) {
        this.lastError = this.errorMessage(error, "BB could not return a coding read.");
      }
    }
  }

  private async syncOnce(callerSignal?: AbortSignal, { claimLimit = 10, poll }: {
    claimLimit?: number; poll?: { elapsed: number; work: boolean };
  } = {}) {
    const connectionSignal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    const signal = callerSignal ? AbortSignal.any([connectionSignal, callerSignal]) : connectionSignal;
    const active = this.connection;
    if (!active) return "disconnected" as const;
    try {
      const config = await this.readConfig("require");
      const { allowedRepos, baseUrl } = config;
      const base = sharedThreadLink(active, baseUrl || this.bb.server.experimental_appUrl);
      const targetInventory = await this.targets(allowedRepos, signal);
      const { projects } = targetInventory;
      const workspaces = this.workspaces(projects);
      const inventoryKeyFor = () => fingerprint(active.scope, targetInventory, config, base, active.disabledTargetIds);
      const cached = active.liveReads && active.inventory && active.inventory.key === inventoryKeyFor() &&
        !active.directoryRequest && Date.now() - active.inventory.sentAt < 60_000 ? active.inventory : undefined;
      this.catalog = undefined;
      const { payload, capabilities, advertisedIds } = await this.readSharingPolicy(active, targetInventory, config, signal, cached);
      const input = {
        contractVersion: version, runnerName: active.credentials.name, runnerKind: "bb", ...payload, claimLimit,
      } as const;
      const uploadTargets = this.enabledTargets(projects, active.disabledTargetIds);
      const request = active.directoryRequest;
      // Context's MCP route accepts 256 KiB including the request envelope.
      const threadBytes = 250 * 1024 - Buffer.byteLength(JSON.stringify(input));
      const directoryBytes = request ? Math.floor(threadBytes / 4) : 0;
      const uploadKey = inventoryKeyFor();
      const { threads: openThreads, activeBackgroundIds } = cached ?? await this.threadPage(
        uploadTargets, base, signal, active.extendedSync ? extendedThreadLimit : legacyThreadLimit, threadBytes - directoryBytes,
      );
      const threadDirectoryPage = request
        ? await this.threadPage(uploadTargets, base, signal, legacyThreadLimit, directoryBytes, request)
          .then(({ threads, nextOffset }) => ({ id: request.id, threads, ...(nextOffset !== undefined ? { nextOffset } : {}) }))
        : undefined;
      const legacySnapshot = async () => Promise.all(openThreads.slice(0, legacyThreadLimit).map(async ({ targetId: _id, ...thread }) => {
        if (thread.status !== "idle") return thread;
        if (activeBackgroundIds.has(thread.externalThreadId)) {
          return { ...thread, status: "running" as const };
        }
        if (active.scope && this.journal.tracked(active.scope, thread.externalThreadId)?.status === "done") {
          return { ...thread, status: "done" as const };
        }
        const [record] = await this.bb.sdk.threads.events.list({
          threadId: thread.externalThreadId, types: ["turn/completed"], limit: "1", order: "desc", signal,
        }).catch(() => []);
        return { ...thread, status: record?.type === "turn/completed" && record.data.status === "completed" ? "done" as const : "running" as const };
      }));
      const snapshot = active.extendedSync || cached ? openThreads : await legacySnapshot();
      let sentDirectoryPage = threadDirectoryPage;
      let sentLegacy = !active.extendedSync;
      const started = Date.now();
      const wait = poll && !request &&
        !(active.scope && this.journal.pending(active.scope, 0).length);
      if (wait) this.pollEvents = Promise.resolve();
      const result = await active.client.sync({
        ...input, openThreads: cached ? undefined : snapshot, threadDirectoryPage, waitMs: wait ? 15_000 : undefined,
      }, signal).finally(async () => {
        if (!wait) return;
        poll.elapsed = Date.now() - started;
        const pendingEvents = this.pollEvents;
        this.pollEvents = undefined;
        await pendingEvents;
      }).catch(async error => {
        if (signal.aborted) throw error;
        if ((!active.extendedSync && !sentDirectoryPage) || !(error instanceof RunnerError) || error.code !== "runner_input_invalid") throw error;
        if (cached) {
          active.inventory = undefined;
          active.liveReads = false;
          return active.client.sync({ ...input, workspaces, openThreads: snapshot }, signal);
        }
        sentDirectoryPage = undefined;
        sentLegacy = true;
        return active.client.sync({ ...input, workspaces, openThreads: await legacySnapshot() }, signal);
      });
      if (poll) {
        poll.work = Boolean(result.commands.length || result.readRequests?.length || result.invalidCommands.length || result.threadDirectoryRequest);
      }
      const scope = fingerprint(active.credentials.runnerUrl, result.connectionId);
      if (active.scope && active.scope !== scope) active.disabledTargetIds = undefined;
      const wasExtended = Boolean(active.extendedSync);
      active.extendedSync = result.disabledTargetIds !== undefined;
      if (active.extendedSync && !wasExtended) this.reconciledInventory = undefined;
      active.acceptsRunOptions = result.acceptedRunOptions;
      active.disabledTargetIds = result.disabledTargetIds ?? active.disabledTargetIds;
      active.directoryRequest = result.threadDirectoryRequest;
      active.reportedName = result.runnerName;
      active.scope = scope;
      active.workspaces = workspaces;
      active.advertisedIds = advertisedIds;
      const targets = this.enabledTargets(projects, active.disabledTargetIds);
      active.liveReads &&= result.acceptedAbilities;
      if (!cached) {
        active.inventory = active.liveReads && uploadKey === inventoryKeyFor()
          ? { key: uploadKey, sentAt: Date.now(), threads: openThreads, activeBackgroundIds, capabilities } : undefined;
      }
      if (!cached && (!sentLegacy || sentDirectoryPage)) {
        const offered = [...(sentLegacy ? [] : openThreads), ...sentDirectoryPage?.threads ?? []];
        this.journal.rememberDirectoryPage(scope, offered.filter(thread => thread.targetId && targets.has(thread.targetId)));
      }
      // Policy and inventory refreshes cannot certify command delivery.
      if (claimLimit > 0) {
        this.lastSync = new Date().toISOString();
        this.lastError = this.reportError = this.reportRefusal = undefined;
      }
      this.targetCount = workspaces.length;
      await this.bb.storage.kv.set(this.statusKey(active.credentials), {
        scope, reportedName: result.runnerName, lastSync: this.lastSync, targetCount: this.targetCount, workspaces, advertisedIds,
        disabledTargetIds: active.disabledTargetIds, extendedSync: active.extendedSync, directoryRequest: active.directoryRequest,
      } satisfies SyncStatus);
      const hasWork = Boolean(result.commands.length || result.invalidCommands.length || result.readRequests?.length);
      if (hasWork) this.activeBurstUntil = Date.now() + 60_000;
      if (claimLimit === 0 && !hasWork) return "idle";
      if (result.readRequests?.length) await this.readBatch(active, result.readRequests, targets, base, connectionSignal);
      // Validate each accessible journal independently of the leased batch.
      // Unchecked rows stay out of both flush and reconciliation on a read error.
      await this.validateLegacy(scope, connectionSignal, undefined, targets);
      const refused = this.refuseLegacyReplays(scope, result.commands, targets);
      // Context has already leased these commands. A caller timing out during
      // the initial flush must not abandon them.
      try {
        await this.flush(active, scope, targets, signal);
      } catch (error) {
        if (!hasWork || !callerSignal?.aborted || connectionSignal.aborted || error !== signal.reason) throw error;
      }
      const advertised = new Set((sentLegacy ? snapshot.slice(0, legacyThreadLimit) : snapshot).map(thread => thread.externalThreadId));
      const dispatchedThreadIds: string[] = [];
      for (const { reason, ...ids } of result.invalidCommands) {
        connectionSignal.throwIfAborted();
        try {
          await active.client.report({ contractVersion: version, ...ids, status: "failed", summary: reason }, connectionSignal);
        } catch (error) {
          this.lastError = this.errorMessage(error, "BB could not report an invalid coding command.");
        }
      }
      let dispatched = Boolean(result.readRequests?.length || result.invalidCommands.length);
      let settingsChanged = false;
      for (const command of result.commands) {
        if (refused.has(command)) continue;
        connectionSignal.throwIfAborted();
        const dispatchSignal = AbortSignal.any([connectionSignal, AbortSignal.timeout(dispatchCommandTimeout)]);
        try {
          // The claiming response contains the current policy. Refresh it after
          // any preceding command, which may have spent time executing in BB.
          const currentInventory = await this.targets((await this.readConfig("require")).allowedRepos, dispatchSignal);
          if (dispatched && active.extendedSync) {
            await this.readSharingPolicy(active, currentInventory, config, dispatchSignal);
          }
          connectionSignal.throwIfAborted();
          if (active.scope !== scope) throw new RunnerError("The Context connection changed during dispatch.");
          const enabled = this.enabledTargets(currentInventory.projects.filter(p => targets.has(p.id)), active.disabledTargetIds);
          dispatched = true;
          const dispatchedThreadId = await this.dispatch(command, { ...active, scope }, enabled, advertised, base, dispatchSignal);
          if (command.kind === "update_settings") {
            Object.assign(config, await this.readConfig("require"));
            settingsChanged = true;
          }
          if (dispatchedThreadId) dispatchedThreadIds.push(dispatchedThreadId);
        } catch (error) {
          this.lastError = this.errorMessage(error, "BB could not confirm delivery of a Context command. Check the thread in BB.");
        }
      }
      if (active.scope !== scope) throw new RunnerError("The Context connection changed during dispatch.");
      if (settingsChanged && claimLimit > 0) {
        await this.syncOnce(connectionSignal, { claimLimit: 0 });
        this.bb.rpc.experimental_invalidateAll();
      }
      for (const id of active.disabledTargetIds ?? []) targets.delete(id);
      const inventoryKey = fingerprint(scope, [...targets.keys()].sort());
      if (!signal.aborted) {
        const onlyPullRequests = this.reconciledInventory === inventoryKey;
        const reconcileSignal = result.commands.length
          ? AbortSignal.any([connectionSignal, AbortSignal.timeout(syncNowTimeout)]) : signal;
        const liveThreadUpdatedAt = new Map(openThreads.map(thread => [thread.externalThreadId, thread.updatedAt]));
        this.reconciledInventory = inventoryKey;
        try {
          await this.reconcile(scope, targets, reconcileSignal, onlyPullRequests, liveThreadUpdatedAt, activeBackgroundIds, Boolean(active.extendedSync));
          for (const id of dispatchedThreadIds) this.lastOpenThreadIds?.add(id);
        } catch (error) {
          this.reconciledInventory = undefined;
          throw error;
        }
      }
      const syncError = this.lastError ?? this.reportError;
      if (syncError) throw new RunnerError(syncError);
      const running = this.journal.hasRunning(scope);
      if (running) this.activeBurstUntil = Date.now() + 60_000;
      return hasWork || running || this.pendingDoneThreads.size > 0 ? "active" : "idle";
    } catch (error) {
      this.lastError = isTimeout(signal.reason) || isTimeout(error) ? "Sync timed out. Try syncing again."
        : this.errorMessage(error, "Context sync failed. Check that BB can reach Context.");
      throw new RunnerError(this.lastError);
    }
  }

  async watch(signal: AbortSignal) {
    const lifetime = AbortSignal.any([signal, this.stop.signal]);
    let backoff = 5_000;
    while (!lifetime.aborted) {
      const sleeper = this.wake.signal;
      let interval: number;
      try {
        const poll = { elapsed: 0, work: false };
        const state = await this.exclusive(async () => {
          await this.restoreConnection();
          return this.syncOnce(lifetime, { poll });
        });
        interval = poll.work || poll.elapsed >= 1000 ? 0 : pollInterval(this.activeBurstUntil, state === "active");
        backoff = 5_000;
      } catch {
        interval = backoff = Math.min(backoff * 2, 120_000);
      }
      if (this.connection && !lifetime.aborted) this.bb.rpc.experimental_invalidateAll();
      if (interval) await delay(interval, undefined, { signal: AbortSignal.any([lifetime, sleeper]) }).catch(() => undefined);
    }
  }

  async dispose() {
    this.stop.abort();
    await this.queued;
    this.closePending();
    clearTimeout(this.browserExpiry);
  }
}

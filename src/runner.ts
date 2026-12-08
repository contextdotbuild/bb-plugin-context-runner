import { randomUUID } from "node:crypto";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { setTimeout as delay } from "node:timers/promises";
import { z } from "zod";
import { Journal } from "./journal.ts";
import { McpClient } from "./mcp.ts";
import {
  beginAuthorization, exchange, isTimeout, loadBrowserAttempt, loadConnection, loopbackCallback, matchesBrowserState, revoke, runnerEndpoint,
  RunnerError, type Authorization, type Connection, type Fetch,
} from "./oauth.ts";
import { bounded, boundSummary, fingerprint, idleProgress, isAutomatedContinuationInitiator, isObservingTaskStatus, openStatus, parsePrReference, projectTargets, repoAllowlist, resolvePullRequestState, threadUrl, type Progress, type Thread } from "./policy.ts";
import {
  CODING_AGENT_CONTRACT_VERSION as version, extendedThreadLimit, httpsUrl, LEGACY_SUMMARY_LIMIT, legacyThreadLimit,
  reasoningLevelOption, runOptionId, runOptionModelLimit, runOptionNameLimit, SUMMARY_LIMIT,
  type ClaimedCommand, type Command, type DirectoryRequest, type OpenThread, type Report, type RunOptions, type Workspace,
} from "./protocol.ts";
import { hostContract, type RunnerStatus, type StartConnect } from "./rpc.ts";
import { Secrets } from "./secrets.ts";

const CLOSING_CHECK_PROMPT = "End your final reply with what you checked, where, and what you did not check.";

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
  pullRequest: z.object({ state: z.enum(["draft", "open", "merged", "closed"]), url: httpsUrl }).optional(),
}));

const configDefaults = { provider: "", model: "", reasoningLevel: "", baseUrl: "", allowedRepos: "" };
type Config = Partial<typeof configDefaults>;
const credentialsFile = "credentials";
const pendingBrowserFile = "pendingBrowser";
type Target = ReturnType<typeof projectTargets>[number];
type Interaction = Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["interactions"]["get"]>>;
type Tracking = NonNullable<ReturnType<Journal["tracked"]>>;
type EventQuery = Parameters<BbPluginApi["sdk"]["threads"]["events"]["list"]>[0];
type PullRequestLookup = z.infer<typeof hostContract.pullRequestState.output>;
type TurnInput = Parameters<BbPluginApi["sdk"]["threads"]["send"]>[0]["input"];
type ConnectionState = {
  acceptsRunOptions?: boolean;
  credentials: Connection; client: McpClient; scope?: string; reportedName?: string; workspaces?: Workspace[];
  disabledTargetIds?: string[];
  extendedSync?: boolean;
  directoryRequest?: DirectoryRequest;
};
type SyncStatus = Pick<ConnectionState, "workspaces" | "disabledTargetIds" | "extendedSync" | "directoryRequest"> & {
  scope: string; reportedName: string; lastSync: string; targetCount: number;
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
  private modelAdvertisement?: { config: string; expiresAt: number; models: RunOptions["models"] };
  private readonly pullRequestLookups = new Map<string, { checkedAt: number; result: PullRequestLookup }>();
  private readonly pendingDoneThreads = new Set<string>();
  private targetCount = 0;
  private wake = new AbortController();

  constructor(private readonly bb: BbPluginApi, private readonly fetcher: Fetch) {
    this.secrets = new Secrets(bb.server.experimental_dataDir, bb.pluginId);
    this.journal = new Journal(bb.storage);
    this.host = bb.hosts.experimental_client({ contract: hostContract });
  }

  private async readConfig(mode?: "initialize" | "require") {
    const stored = await this.bb.storage.kv.get<typeof configDefaults>("config");
    if (stored) return stored;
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
    this.lastSync = this.lastError = this.reconciledInventory = this.reportError = this.reportRefusal = undefined;
    this.pendingDoneThreads.clear();
    this.targetCount = 0;
    const client = new McpClient(this.fetcher, credentials, async updated => {
      if (await this.secrets.read(credentialsFile) !== this.storedCredentials) {
        throw new RunnerError("Context credentials changed on this BB server. Run sync again.");
      }
      await this.writeCredentials(updated);
      if (this.connection) this.connection.credentials = updated;
    });
    const saved = await this.bb.storage.kv.get<SyncStatus>(this.statusKey(credentials));
    this.connection = { ...saved, credentials, client };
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
    return this.exclusive(async () => {
      if (values.baseUrl && !httpsUrl.safeParse(values.baseUrl).success) {
        throw new RunnerError("The public BB base URL must use HTTPS.");
      }
      const stored = await this.bb.storage.kv.get<typeof configDefaults>("config");
      const previous = stored ?? configDefaults;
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
        if (!stored || next.allowedRepos !== previous.allowedRepos) this.wakeService();
      }
      return next;
    });
  }

  status() {
    return this.exclusive(async () => {
      await this.restoreConnection();
      const active = this.connection;
      const tracked = active?.scope ? this.journal.countThreads(active.scope) : 0;
      return {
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
      const { baseUrl } = await this.readConfig();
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
            const url = threadUrl(baseUrl || this.bb.server.experimental_appUrl, thread.id);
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
        connected: Boolean(active),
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
    const tokens = this.connection?.credentials.tokens;
    for (const value of [tokens?.access_token, tokens?.refresh_token]) {
      if (value) text = text.replaceAll(value, "[redacted]");
    }
    return text.replace(/\bBearer[ \t]+[a-z0-9._~+/-]+=*/gi, "Bearer [redacted]");
  }

  private errorMessage(error: unknown, fallback: string): string {
    const message = (error instanceof RunnerError ? error : bbError(error))?.message;
    return message ? bounded(this.redact(message), 4000) : fallback;
  }

  private async targets(allowedRepos: string, signal: AbortSignal) {
    const projects = await this.bb.sdk.projects.list({ signal });
    const allow = repoAllowlist(allowedRepos);
    const verified = new Set<string>();
    // A remote-only grant covers the project's threads across hosts, so every
    // source must be a Git checkout. An aggregate workspace needs its own ID.
    for (const project of projects) {
      if (project.kind !== "standard" || !project.sources.length || allow.includes(project.id) ||
          !project.gitRemoteUrl || !allow.includes(project.gitRemoteUrl)) continue;
      const checkouts = await Promise.all(project.sources.map(async source => {
        try {
          return await this.hasGitCheckout(project.id, source.hostId, signal);
        } catch (error) {
          signal.throwIfAborted();
          if (["host_unavailable", "command_timeout"].includes((error as { code?: string })?.code ?? "")) return false;
          throw new RunnerError("BB could not check a project in the repository allowlist.");
        }
      }));
      if (checkouts.every(Boolean)) verified.add(project.id);
      if (verified.size === 100) break;
    }
    return projectTargets(projects, allow, verified);
  }

  private async hasGitCheckout(projectId: string, hostId: string, signal: AbortSignal) {
    try {
      const branches = await this.bb.sdk.projects.branches({ projectId, hostId, limit: "1", signal });
      return Boolean(branches.defaultWorktreeBaseBranch);
    } catch (error) {
      signal.throwIfAborted();
      if ((error as { code?: string })?.code === "not_git_repo") return false;
      throw error;
    }
  }

  private workspaces(projects: Iterable<Target>) {
    return Array.from(projects, project => ({ id: project.id, name: bounded(project.name, 256) || project.id }));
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
        if (!project || thread.visibility !== "visible" || !/^thr_[\w-]+$/.test(thread.id)) continue;
        if (thread.originPluginId === this.bb.pluginId && thread.status === "pending" &&
            !(this.connection?.scope && this.journal.tracked(this.connection.scope, thread.id))) continue;
        const title = bounded(this.redact(thread.title ?? thread.titleFallback ?? ""), 256) || "Untitled thread";
        if (query && !title.toLowerCase().includes(query)) continue;
        const row: OpenThread = {
          externalThreadId: thread.id, title, targetId: project.id,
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
    const { provider, model, reasoningLevel } = await this.readConfig();
    const providerId = command.options?.providerId || provider || undefined;
    const changesProvider = Boolean(command.options?.providerId && command.options.providerId !== provider);
    const selectedModel = command.options?.model || (changesProvider ? undefined : model || undefined);
    const changesModel = Boolean(command.options?.model && command.options.model !== model);
    const advertisedModel = providerId ? this.modelAdvertisement?.models?.find(entry =>
      entry.id === selectedModel && entry.providerId === providerId) : undefined;
    const configuredReasoning = reasoningLevelOption.safeParse(reasoningLevel).data;
    const inheritedReasoning = changesModel || changesProvider
      ? configuredReasoning && advertisedModel?.reasoningLevels?.includes(configuredReasoning)
        ? configuredReasoning : advertisedModel?.defaultReasoningLevel
      : reasoningLevel || undefined;
    const source = target.sources.find(item => item.isDefault) ?? target.sources[0];
    const hasGit = await this.hasGitCheckout(target.id, source.hostId, signal).catch(error => {
      if (isTimeout(signal.reason) || (error as { code?: string })?.code === "command_timeout") {
        throw new RunnerError("BB timed out checking the project checkout. BB will retry the start.");
      }
      signal.throwIfAborted();
      // Host and checkout availability can recover without a new approval.
      throw bbError(error) ?? new RunnerError("BB could not read the project's Git workspace. Check its configured host.");
    });
    signal.throwIfAborted();
    const baseBranch = command.options?.baseBranch;
    if (baseBranch && !hasGit) throw new RunnerError("A Git checkout is required to use a base branch.", true);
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
    const thread = await this.bb.sdk.threads.spawn({
      projectId: target.id,
      environment: hasGit
        ? { type: "host", hostId: source.hostId, workspace: {
          type: "managed-worktree", baseBranch: baseBranch ? { kind: "named", name: baseBranch } : { kind: "default" },
        } }
        : { type: "project-default" },
      title: command.title,
      prompt: `${command.title ? `Context task: ${command.title}\n` : ""}Context Huddle: ${command.workUrl}\nRequested by: ${command.authorName}\n\n${command.text}\n\n${CLOSING_CHECK_PROMPT}`,
      providerId,
      model: selectedModel,
      reasoningLevel: command.options?.reasoningLevel || inheritedReasoning,
      pluginSubmission: { pluginId: this.bb.pluginId, data: { scope, claimId, attemptToken } },
      pluginMetadata: {
        contextTaskId: command.taskId, workUrl: command.workUrl, runnerUrl: this.connection!.credentials.runnerUrl,
        targetId: target.id, contextClaim: fingerprint(scope, claimId),
      },
    });
    return thread.id;
  }

  private async followUpEvidence(threadId: string, reference: string, baseline: number | null, signal: AbortSignal) {
    const queue = await this.bb.sdk.threads.queuedMessages.list({ threadId, signal });
    if (queue.some(row => row.content.some(item => item.type === "text" && item.text === reference))) return true;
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

  private async latestSequence(threadId: string, type: "turn/started" | "client/turn/requested", signal: AbortSignal) {
    const [event] = await this.bb.sdk.threads.events.list({
      threadId, types: [type], limit: "1", order: "desc", signal,
    });
    return event?.seq ?? 0;
  }

  private async sendFollowUp(threadId: string, command: Command, claimId: number, first: boolean, baseline: number | null, signal: AbortSignal) {
    const reference = followUpReference(claimId, command.taskId);
    if (!first && await this.followUpEvidence(threadId, reference, baseline, signal)) return;
    await this.bb.sdk.threads.send({
      threadId, mode: "queue-if-active",
      input: [{ type: "text", text: command.text, mentions: [] },
        { type: "text", text: reference, mentions: [], visibility: "agent-only" }],
    });
  }

  private async cancelThread(thread: Thread, sameTurn: boolean, signal: AbortSignal) {
    if (thread.status === "idle" || thread.status === "error" || thread.status === "stopping") return "cancelled";
    if (!sameTurn) return "failed";
    await this.bb.sdk.threads.stop({ threadId: thread.id, signal });
    return "cancelled";
  }

  private async dispatch(
    command: ClaimedCommand, active: ConnectionState & { scope: string }, targets: Map<string, Target>,
    advertised: ReadonlySet<string>, base: string | null, signal: AbortSignal,
  ) {
    const { scope } = active;
    const target = targets.get(command.targetId);
    if (!target) throw new RunnerError("Context requested a BB project that is outside the runner's current targets.");
    const known = this.journal.lookup(scope, command);
    let existing: Thread | undefined;
    if (command.kind !== "start" && !(known?.status && known.threadId)) {
      const tracked = this.journal.tracked(scope, command.externalThreadId);
      const sameTask = tracked?.taskId === command.taskId;
      const wasOffered = advertised.has(command.externalThreadId) ||
        this.journal.wasInDirectory(scope, command.externalThreadId, target.id);
      if (!sameTask && tracked && active.extendedSync && tracked.status !== "pr_opened" && isObservingTaskStatus(tracked.status)) {
        throw new RunnerError("A Context command from another conversation still needs this BB thread.");
      }
      if (!sameTask && (command.kind === "cancel" || !wasOffered || (tracked && !active.extendedSync))) {
        throw new RunnerError("Context requested a BB thread outside this task's scope.");
      }
      existing = await this.bb.sdk.threads.get({ threadId: command.externalThreadId, signal });
      if (existing.projectId !== target.id || existing.archivedAt !== null || existing.deletedAt !== null || existing.visibility !== "visible") {
        throw new RunnerError("Context requested a BB thread outside the advertised project.");
      }
    }

    const turn = existing && command.kind === "cancel"
      ? await this.latestSequence(existing.id, "turn/started", signal)
      : existing && command.kind === "message" && !known
        ? await this.latestSequence(existing.id, "client/turn/requested", signal) : null;
    const { claim, first } = this.journal.claim(scope, command, turn);
    const reportCommandFailure = async (summary: string, rejectedAfterAdmission = false) => {
      if (!this.journal.failCommand(claim, target.id, {
        contractVersion: version, outboxId: command.outboxId, taskId: command.taskId, status: "failed", summary,
        externalThreadId: command.kind === "start" ? undefined : existing?.id ?? claim.threadId ?? undefined,
      }, rejectedAfterAdmission)) {
        throw new RunnerError("BB admitted this start. BB will recover its receipt on the next sync.");
      }
      await this.flush(active, scope, targets, signal);

    };
    if (claim.failureSummary) return reportCommandFailure(claim.failureSummary);
    if (command.kind !== "start" && command.optionRefusal && !claim.threadId) return reportCommandFailure(command.optionRefusal);

    let externalThreadId = claim.threadId;
    let status = claim.status;
    const completed = Boolean(status && externalThreadId);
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
            if (command.optionRefusal) throw new RunnerError(command.optionRefusal, true);
            externalThreadId = await this.spawn(command, target, scope, claim.id, Boolean(claim.attemptToken), signal);
          }
          status = "running";
          if (claim.threadObserved) {
            const original = await this.bb.sdk.threads.get({ threadId: claim.threadObserved, signal }).catch(error => {
              if (error?.code === "thread_not_found") return undefined;
              throw error;
            });
            if (!original || original.deletedAt !== null) status = "failed";
          }
        } else if (existing) {
          externalThreadId = existing.id;
          if (command.kind === "message") {
            await this.sendFollowUp(existing.id, command, claim.id, first, claim.baseline, signal);
            status = "running";
          } else {
            status = await this.cancelThread(existing, claim.baseline !== null && turn === claim.baseline, signal);
          }
        }
      } catch (error) {
        const refusal = error instanceof RunnerError ? error : bbError(error);
        if (!refusal?.definitive) throw error;
        if (command.kind === "start" && !externalThreadId && (active.extendedSync || active.acceptsRunOptions)) {
          const rejectedAfterAdmission = refusal.code === "dispatch_rejected" || refusal.code === "dispatch_hook_failed";
          await reportCommandFailure(refusal.message, rejectedAfterAdmission);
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
    const report = {
      contractVersion: version, outboxId: command.outboxId, taskId: command.taskId, status,
      externalThreadId, externalThreadUrl: threadUrl(base, externalThreadId),
    } as const;
    if (completed) this.journal.enqueue(scope, `ack:${command.outboxId}`, report, target.id);
    else this.journal.complete(claim, target.id, report, command.kind === "message" ? fingerprint(command.text) : null, !active.extendedSync);
    await this.flush(active, scope, targets, signal);
  }

  private refuseLegacyReplays(
    scope: string, commands: readonly ClaimedCommand[], targets: ReadonlyMap<string, Target>,
  ): Set<ClaimedCommand> {
    const refused = new Set<ClaimedCommand>();
    for (const command of commands) {
      if (!targets.has(command.targetId)) continue;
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
      for (const { id, projectId: reportedProjectId, legacyCommand, report } of page) {
        after = id;
        signal.throwIfAborted();
        if (!active.extendedSync && (report.status === "idle" || (!report.externalThreadId && !active.acceptsRunOptions))) continue;
        const tracked = report.externalThreadId ? this.journal.tracked(scope, report.externalThreadId, report.taskId) : undefined;
        let projectId = reportedProjectId ?? tracked?.projectId;
        if (tracked && !projectId) {
          const thread = await this.bb.sdk.threads.get({ threadId: tracked.threadId, signal }).catch(() => undefined);
          if (!thread) continue;
          projectId = thread.projectId;
          this.journal.setProject(scope, thread.id, projectId);
        }
        if (!projectId || !targets.has(projectId)) continue;
        const deliveryKey = report.externalThreadId ?? report.outboxId!;
        if (blockedThreads.has(deliveryKey)) continue;
        try {
          await this.sendReport(active, report, tracked?.commandId, Boolean(legacyCommand), signal);
          this.journal.confirm(id);
        } catch (error) {
          if (error instanceof RunnerError && error.definitive) {
            this.journal.confirm(id);
            this.reportRefusal = error.message;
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
      if (!(error instanceof RunnerError) || (error.code !== "runner_input_invalid" && error.code !== "-32602") ||
          !report.summary || report.summary.length <= LEGACY_SUMMARY_LIMIT) throw error;
      await active.client.report({ ...report, summary: boundSummary(report.summary, LEGACY_SUMMARY_LIMIT) }, signal);
    }
  }

  private async sendReport(active: ConnectionState, report: Report, savedCommandId: string | null | undefined, legacyCommand: boolean, signal: AbortSignal) {
    if (!report.reportId || !report.taskId) return this.deliverReport(active, report, signal);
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
    thread: Pick<Thread, "id" | "projectId"> & { updatedAt?: number },
    progress: Progress,
    observation: string,
    extraObservation?: string,
    taskId?: string,
    cursor?: { idleSeq?: number; prSeq?: number },
  ): Promise<boolean> {
    await this.restoreConnection();
    const active = this.connection;
    if (!active?.scope) return false;
    const tracked = this.journal.tracked(active.scope, thread.id, taskId);
    if (!tracked || (!isObservingTaskStatus(tracked.status) && !(tracked.status === "done" && progress.status === "done"))) return false;
    const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    const settings = await this.readConfig("require");
    const projects = await this.targets(settings.allowedRepos, signal);
    const scope = active.scope;
    await this.readSharingPolicy(active, this.workspaces(projects), settings, signal);
    if (active.scope !== scope) return false;
    const targets = this.enabledTargets(projects, active.disabledTargetIds);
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
    this.journal.observe(active.scope, key, {
      contractVersion: version,
      taskId: tracked.taskId, externalThreadId: thread.id, externalThreadUrl: threadUrl(base, thread.id),
      ...(tracked.commandId ? { outboxId: tracked.commandId } : {}), ...progress,
    }, Boolean(tracked.legacyCommand), extraKey, progress.status === "idle" && !active.extendedSync ? "running" : progress.status, cursor);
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
      if (pr && idleProgress(pr.url).prUrl === pr.url) {
        const key = `${environmentId}:${pr.url}`;
        if (this.pullRequestLookups.has(key)) {
          this.pullRequestLookups.set(key, { checkedAt: Date.now(), result: { kind: "available", state: pr.state } });
        }
        return pr;
      }
    } catch {
      // A BB installation can omit GitHub PR Status, or its workspace can be offline.
    }
  }

  private async hasQueuedFollowUp(thread: Thread, signal: AbortSignal) {
    try {
      const queued = await this.bb.sdk.threads.queuedMessages.list({ threadId: thread.id, signal });
      return queued.some(message => message.originPluginId === this.bb.pluginId && message.content.some(item =>
        item.type === "text" && /^Context follow-up reference: [0-9a-f]{16}$/.test(item.text)));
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

  private async observeFollowUp(
    thread: Thread, tracked: Tracking, event?: { requestId: string; category?: string } | { interaction: Interaction },
  ) {
    const { followUpClaimId, followUpBaseline, followUpTextHash } = tracked;
    if (followUpClaimId === null || followUpBaseline === null) return;
    const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    const records: Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["events"]["list"]>> = [];
    try {
      for await (const page of this.eventPages({
        threadId: thread.id, afterSeq: String(followUpBaseline), signal,
        types: ["client/turn/requested", "client/turn/rejected", "turn/input/accepted", "turn/completed", "system/error", "provider/error"],
      }, "asc")) records.push(...page);
    } catch (error) {
      if ((error as { code?: string })?.code !== "thread_not_found") throw error;
      await this.observe(thread, { status: "failed", summary: "The coding thread is no longer available in BB." }, "thread-removed");
      return;
    }
    const reference = followUpReference(followUpClaimId, tracked.taskId);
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
    if (event && "requestId" in event && event.requestId !== requestId) return;
    const acceptance = records.find(record => record.type === "turn/input/accepted" && record.seq > request.seq &&
      record.data.clientRequestId === requestId);
    const turnId = acceptance?.scope.kind === "turn" ? acceptance.scope.turnId : undefined;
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
      await this.observe(thread, { status: "failed", summary: described }, observation);
      return;
    }
    if (!acceptance || !turnId) return;
    if (completion && mixedInput) {
      await this.observe(thread, { status: "done" }, observation);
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
      await this.reportIdle(thread, tracked, text, observation, true);
    } else if (event && "interaction" in event && event.interaction.turnId === turnId) {
      await this.interaction(thread, event.interaction, mixedInput);
    }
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

  private async automatedContinuation(
    threadId: string,
    completion: { seq: number; scope: { kind: string; turnId?: string } } | undefined,
    signal: AbortSignal,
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
        return this.resolveAutomatedRequests(threadId, requestIds, beforeSeq, signal);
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
  ): Promise<string | null> {
    if (!completion || completion.scope.kind !== "turn" || !completion.scope.turnId) return null;
    const { turnId } = completion.scope;
    for await (const items of this.eventPages({
      threadId, types: ["item/completed", "system/manager/user_message"], beforeSeq: String(completion.seq), signal,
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
    if (tracked.idleSeq > 0) {
      return completion.seq <= tracked.idleSeq || this.automatedContinuation(threadId, completion, signal);
    }
    const [latest] = await this.bb.sdk.threads.events.list({
      threadId, types: ["client/turn/requested", "client/turn/start"], beforeSeq: String(completion.seq), limit: "1", order: "desc", signal,
    });
    if (!latest) return true;
    return this.automatedContinuation(threadId, completion, signal);
  }

  private async idle(thread: Thread, tracked: Tracking, text: string | null, skipPrRefresh = false) {
    const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    if (tracked.status === "pr_opened") {
      if (!skipPrRefresh) await this.refreshPullRequest(thread, tracked);
      const scope = this.connection?.scope;
      const current = scope ? this.journal.tracked(scope, thread.id, tracked.taskId) : undefined;
      if (!scope || !current || current.followUpClaimId !== null) return;
      if (this.journal.tracked(scope, thread.id)?.taskId !== current.taskId) return;
      const [record] = await this.bb.sdk.threads.events.list({
        threadId: thread.id, types: ["turn/completed"], limit: "1", order: "desc", signal,
      });
      const completed = record?.type === "turn/completed" && record.data.status === "completed" &&
        (thread.activeBackgroundAgentCount ?? 0) === 0;
      if (!record || record.type !== "turn/completed" || !await this.automatedContinuation(thread.id, record, signal)) return;
      const turnText = await this.turnAssistantText(thread.id, record, signal);
      if (!turnText) return;
      if (current.status === "done") {
        await this.reportAddendum(thread, current, turnText, record.seq, completed);
      } else if (current.status === "pr_opened") {
        const legacyObservation = `idle:${record.seq}:${fingerprint(turnText)}`;
        if (completed && this.journal.hasReport(scope, fingerprint(thread.id, current.taskId, legacyObservation))) return;
        const observation = `${completed ? "done" : "idle"}:${record.seq}:${fingerprint(turnText)}`;
        await this.reportIdle(thread, current, turnText, observation, completed, record.seq);
      }
      return;
    }
    if (tracked.status === "done") {
      const scope = this.connection?.scope;
      if (!scope || tracked.followUpClaimId !== null) return;
      if (this.journal.tracked(scope, thread.id)?.taskId !== tracked.taskId) return;
      const [record] = await this.bb.sdk.threads.events.list({
        threadId: thread.id, types: ["turn/completed"], limit: "1", order: "desc", signal,
      });
      const completed = record?.type === "turn/completed" && record.data.status === "completed" &&
        (thread.activeBackgroundAgentCount ?? 0) === 0;
      if (!completed || !record || record.type !== "turn/completed") return;
      if (!await this.automatedContinuation(thread.id, record, signal)) return;
      const turnText = await this.turnAssistantText(thread.id, record, signal);
      if (!turnText) return;
      await this.reportAddendum(thread, tracked, turnText, record.seq, completed);
      return;
    }
    if (tracked.followUpClaimId !== null) return this.observeFollowUp(thread, tracked);
    if (await this.hasQueuedFollowUp(thread, signal)) return;
    const [record] = await this.bb.sdk.threads.events.list({
      threadId: thread.id, types: ["turn/completed"], limit: "1", order: "desc", signal,
    });
    const completed = record?.type === "turn/completed" && record.data.status === "completed" &&
      (thread.activeBackgroundAgentCount ?? 0) === 0;
    if (tracked.status === "idle") {
      if (!completed) return;
      if (!await this.idleTurnAllowed(thread.id, tracked, record, signal)) {
        await this.observe(thread, { status: "done" }, `done:${record?.seq ?? tracked.turn}:private-cleared`, undefined, tracked.taskId, { idleSeq: record?.seq });
        return;
      }
      const turnText = record?.scope.kind === "turn"
        ? await this.turnAssistantText(thread.id, record, signal)
        : text;
      const observation = `done:${record?.seq ?? tracked.turn}:${fingerprint(turnText)}`;
      await this.reportIdle(thread, tracked, turnText, observation, true, record?.seq);
      return;
    }
    const observation = `${completed ? "done" : "idle"}:${record?.seq ?? tracked.turn}:${fingerprint(text)}`;
    await this.reportIdle(thread, tracked, text, observation, completed, record?.seq);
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
    const progress = idleProgress(redacted, true);
    const parsedPr = parsePrReference(redacted);
    const linked = await this.linkedPullRequest(thread.environmentId);
    const stalePrTurn = Boolean(seq !== undefined && tracked.prSeq > 0 && seq < tracked.prSeq);
    if (stalePrTurn && parsedPr?.explicit && (parsedPr.prUrl !== tracked.prUrl || parsedPr.prState !== tracked.prState)) return true;
    const prUrl = stalePrTurn && tracked.prUrl ? tracked.prUrl : progress.prUrl ?? linked?.url ?? tracked.prUrl;
    const prState = prUrl
      ? (stalePrTurn && linked?.url !== prUrl && tracked.prState
        ? tracked.prState
        : resolvePullRequestState({
          prUrl, linked, inferredState: progress.prState, inferredExplicit: parsedPr?.explicit,
          trackedUrl: tracked.prUrl, trackedState: tracked.prState,
        }))
      : undefined;
    const changed = Boolean(prUrl && (tracked.prUrl !== prUrl || tracked.prState !== prState));
    const summary = progress.summary ?? (changed ? undefined : boundSummary(redacted, SUMMARY_LIMIT));
    if (!summary && !changed) return true;
    const report: Progress = {
      status: "done",
      ...(summary ? { summary } : {}),
      ...(changed && prUrl ? { prUrl, prState } : {}),
    };
    const revision = changed ? `pr:${tracked.prRevision + 1}` : undefined;
    const advancesPrSeq = !stalePrTurn && Boolean(changed || (prUrl && (parsedPr?.explicit || linked?.url === prUrl)));
    return this.observe(thread, report, observation, revision, tracked.taskId, advancesPrSeq ? { prSeq: seq } : undefined);
  }

  private async reportIdle(thread: Thread, tracked: Tracking, text: string | null, observation: string, completed: boolean, eventSeq?: number): Promise<boolean> {
    const scope = this.connection?.scope;
    if (!scope) return false;
    const seen = this.journal.hasReport(scope, fingerprint(thread.id, tracked.taskId, observation));
    const redacted = text === null ? null : this.redact(text);
    const progress = idleProgress(redacted, completed);
    const parsedPr = redacted === null ? undefined : parsePrReference(redacted.trim());
    // Only the scoped reply or the task's journal can associate a PR with
    // a follow-up. The environment can already be in use by a later turn.
    const knownPr = progress.prUrl ?? tracked.prUrl;
    const candidate = tracked.followUpClaimId === null || knownPr
      ? await this.linkedPullRequest(thread.environmentId) : undefined;
    const linked = tracked.followUpClaimId === null || candidate?.url === knownPr ? candidate : undefined;
    const stalePrTurn = Boolean(eventSeq !== undefined && tracked.prSeq > 0 && eventSeq < tracked.prSeq);
    if (stalePrTurn && parsedPr?.explicit && (parsedPr.prUrl !== tracked.prUrl || parsedPr.prState !== tracked.prState)) return true;
    const prUrl = stalePrTurn && tracked.prUrl ? tracked.prUrl : progress.prUrl ?? linked?.url ?? tracked.prUrl;
    if (prUrl) {
      const prState = stalePrTurn && linked?.url !== prUrl && tracked.prState
        ? tracked.prState
        : resolvePullRequestState({
          prUrl, linked, inferredState: progress.prState, inferredExplicit: parsedPr?.explicit,
          trackedUrl: tracked.prUrl, trackedState: tracked.prState,
        });
      const changed = tracked.prUrl !== prUrl || tracked.prState !== prState;
      if (!seen || changed) {
        const report: Progress = {
          status: prState === "merged" || prState === "closed" ? "done" : "pr_opened",
          prUrl: changed ? prUrl : undefined, prState, summary: seen ? undefined : progress.summary,
        };
        const revision = `pr:${tracked.prRevision + 1}`;
        const advancesPrSeq = !stalePrTurn && Boolean(changed || parsedPr?.explicit || linked?.url === prUrl);
        const cursor = advancesPrSeq ? { prSeq: eventSeq } : undefined;
        if (seen) return this.observe(thread, report, revision, undefined, tracked.taskId, cursor);
        return this.observe(thread, report, observation, changed ? revision : undefined, tracked.taskId, cursor);
      }
      return true;
    }
    if (!seen) {
      return this.observe(thread, progress, observation, undefined, tracked.taskId,
        progress.status === "idle" ? { idleSeq: eventSeq } : undefined);
    }
    return true;
  }

  private async refreshPullRequest(thread: Pick<Thread, "environmentId" | "id" | "projectId"> & { updatedAt?: number }, tracked: Tracking) {
    if (!tracked.prUrl) return;
    const pr = await this.linkedPullRequest(thread.environmentId);
    const state = pr?.url === tracked.prUrl ? pr.state : await this.exactPullRequestState(thread.environmentId, tracked.prUrl);
    if (!state || state === tracked.prState) return;
    const status: Report["status"] = tracked.status === "done"
      ? "done"
      : state === "merged" || state === "closed" ? "done" : "pr_opened";
    await this.observe(thread, {
      prUrl: tracked.prUrl, prState: state, status,
    }, `pr:${tracked.prRevision + 1}`, undefined, tracked.taskId);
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
    if (result.kind === "available") return result.state;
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

  private async failure(thread: Thread, tracked: Tracking, detail?: string | null) {
    if (tracked.status === "pr_opened") return;
    if (tracked.followUpClaimId !== null) return this.observeFollowUp(thread, tracked);
    const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    if (await this.hasQueuedFollowUp(thread, signal)) return;
    const [record] = await this.bb.sdk.threads.events.list({
      threadId: thread.id, types: ["system/error", "provider/error"], limit: "1", order: "desc", signal,
    });
    if (record?.type === "system/error" || record?.type === "provider/error") detail ??= record.data.message;
    const category = record?.type === "provider/error" ? record.data.errorInfo?.category : undefined;
    const summary = providerFailure(category) ?? this.failureSummary(detail);
    await this.observe(thread, { status: "failed", summary }, `failed:${thread.latestAttentionAt}`);
  }

  private interaction(thread: Thread, interaction: Interaction, hidePrompt = false) {
    // Plugin forms and provider approvals can contain private input fields or raw commands.
    const question = !hidePrompt && interaction.payload.kind === "user_question"
      ? interaction.payload.questions.map(item => item.prompt).join("\n")
      : "The coding thread needs your input in BB.";
    return this.observe(thread, {
      status: "waiting_for_input", question: bounded(this.redact(question), 2000) || "The coding thread needs your input in BB.",
    },
      `interaction:${interaction.id}`);
  }

  registerSpawnAdmission() {
    const submissionSchema = z.object({ scope: z.string(), claimId: z.number().int(), attemptToken: z.string() });
    this.bb.experimental_hooks.on("message.dispatch", context => {
      const submission = context.experimental_submission;
      if (submission?.pluginId !== this.bb.pluginId) return { action: "proceed" };
      const parsed = submissionSchema.safeParse(submission.data);
      if (parsed.success && this.journal.admitSpawn(parsed.data.claimId, parsed.data.scope, parsed.data.attemptToken, context.thread.id)) {
        return { action: "proceed" };
      }
      return { action: "reject", message: "This Context start was superseded by another attempt." };
    });
  }

  registerEvents() {
    const run = (threadId: string, task: (tracked: Tracking) => Promise<void>, allowDone = false) => {
      const scope = this.connection?.scope;
      return this.exclusive(async () => {
        await this.restoreConnection();
        const activeScope = this.connection?.scope;
        if (!activeScope || (scope && scope !== activeScope)) return;
        const tracked = this.journal.tracked(activeScope, threadId);
        if (!tracked || (!isObservingTaskStatus(tracked.status) && !(allowDone && tracked.status === "done"))) return;
        await task(tracked);
      }).catch(() => {
        if (!this.stop.signal.aborted) {
          this.reconciledInventory = undefined;
          this.reportError = "A BB thread update could not be processed. BB will reconcile it during sync.";
        }
      });
    };
    this.bb.events.on("thread.idle", ({ thread, lastAssistantText }) => run(thread.id, tracked => this.idle(thread, tracked, lastAssistantText), true));
    this.bb.events.on("thread.failed", ({ thread, error }) => run(thread.id, tracked => this.failure(thread, tracked, error)));
    this.bb.events.on("turn.failed", ({ threadId, requestId, errorInfo }) => run(threadId, async tracked => {
      if (tracked.status === "pr_opened" || tracked.followUpClaimId === null) return;
      const signal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
      const thread = await this.bb.sdk.threads.get({ threadId, signal });
      await this.observeFollowUp(thread, tracked, { requestId, category: errorInfo?.category });
    }));
    this.bb.events.on("interaction.pending", ({ thread, interaction }) => run(thread.id, async tracked => {
      if (tracked.status === "pr_opened") return;
      if (tracked.followUpClaimId !== null) await this.observeFollowUp(thread, tracked, { interaction });
      else await this.interaction(thread, interaction);
    }));
  }

  private async reconcileAutomatedContinuations(scope: string, thread: Pick<Thread, "id" | "updatedAt">, tracked: Tracking, signal: AbortSignal) {
    if (this.journal.tracked(scope, thread.id)?.taskId !== tracked.taskId) {
      this.pendingDoneThreads.delete(tracked.threadId);
      return;
    }
    const afterSeq = tracked.reconcileSeq > 0 ? String(tracked.reconcileSeq) : undefined;
    let highestSeq = tracked.reconcileSeq;
    let dto: Thread | undefined;
    for await (const page of this.eventPages({
      threadId: thread.id, types: ["turn/completed"], afterSeq, signal,
    }, "asc")) {
      for (const record of page) {
        if (record.type !== "turn/completed") continue;
        if (record.seq > highestSeq) highestSeq = record.seq;
        if (record.data.status !== "completed") continue;
        if (!await this.automatedContinuation(thread.id, record, signal)) continue;
        const turnText = await this.turnAssistantText(thread.id, record, signal);
        if (!turnText) continue;
        const current = this.journal.tracked(scope, thread.id, tracked.taskId);
        if (!current || current.followUpClaimId !== null) return;
        const observation = `done:${record.seq}:${fingerprint(turnText)}`;
        const legacyObservation = `idle:${record.seq}:${fingerprint(turnText)}`;
        if (this.journal.hasReport(scope, fingerprint(thread.id, current.taskId, observation)) ||
          this.journal.hasReport(scope, fingerprint(thread.id, current.taskId, legacyObservation))) continue;
        dto ??= await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        if (dto.status !== "idle" || (dto.activeBackgroundAgentCount ?? 0) !== 0) {
          this.pendingDoneThreads.add(tracked.threadId);
          return;
        }
        const ok = current.status === "done"
          ? await this.reportAddendum(dto, current, turnText, record.seq, true)
          : current.status === "pr_opened"
            ? await this.reportIdle(dto, current, turnText, observation, true, record.seq)
            : true;
        if (!ok) return;
      }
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
  ) {
    const recoverable = this.journal.recoverableThreads(scope, onlyPullRequests);
    const eligiblePending = new Set<string>();
    for (const tracked of recoverable) {
      if (tracked.projectId && !targets.has(tracked.projectId)) continue;
      if (tracked.status === "pr_opened" && tracked.followUpClaimId === null &&
          this.journal.tracked(scope, tracked.threadId)?.taskId === tracked.taskId) {
        eligiblePending.add(tracked.threadId);
      }
    }
    for (const tracked of recoverable) {
      if (tracked.projectId && !targets.has(tracked.projectId)) continue;
      signal.throwIfAborted();
      const thread = (await this.bb.sdk.threads.list({ threadIds: [tracked.threadId], archived: false, signal }))[0]
        ?? (await this.bb.sdk.threads.list({ threadIds: [tracked.threadId], archived: true, signal }))[0];
      if (!thread) continue;
      if (tracked.status === "pr_opened") {
        await this.refreshPullRequest(thread, tracked);
        if (tracked.followUpClaimId === null) {
          const current = this.journal.tracked(scope, thread.id, tracked.taskId);
          if (current && current.followUpClaimId === null && (current.status === "pr_opened" || current.status === "done")) {
            if (thread.status === "idle" && (!onlyPullRequests || this.pendingDoneThreads.has(tracked.threadId) || thread.updatedAt > current.reconcileUpdatedAt)) {
              await this.reconcileAutomatedContinuations(scope, thread, current, signal);
            } else if (thread.status === "error") {
              this.pendingDoneThreads.delete(tracked.threadId);
            }
          }
        }
        continue;
      }
      if (tracked.status === "done") {
        await this.refreshPullRequest(thread, tracked);
        continue;
      }
      if (tracked.followUpClaimId !== null) {
        const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        if (thread.hasPendingInteraction) {
          const interactions = await this.bb.sdk.threads.interactions.list({ threadId: thread.id, signal });
          for (const interaction of interactions.filter(row => row.status === "pending")) {
            await this.observeFollowUp(dto, tracked, { interaction });
          }
        } else {
          await this.observeFollowUp(dto, tracked);
        }
        continue;
      }
      if (thread.hasPendingInteraction) {
        const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        const interactions = await this.bb.sdk.threads.interactions.list({ threadId: thread.id, signal });
        for (const interaction of interactions.filter(row => row.status === "pending")) await this.interaction(dto, interaction);
      } else if (tracked.status === "idle" && thread.status === "idle") {
        const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        if (dto.status === "idle" && (dto.activeBackgroundAgentCount ?? 0) === 0) {
          await this.idle(dto, tracked, null);
        }
      } else if (thread.status === "idle") {
        const { output } = await this.bb.sdk.threads.output({ threadId: thread.id, signal });
        const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        if (dto.status === "idle") await this.idle(dto, tracked, output);
      } else if (thread.status === "error") {
        const dto = await this.bb.sdk.threads.get({ threadId: thread.id, signal });
        if (dto.status === "error") await this.failure(dto, tracked);
      }
    }

    // Reconcile done tasks only when their thread's updatedAt advanced beyond reconcileUpdatedAt,
    // or when an earlier recovery saw an off-page continuation still running.
    const doneCandidates = this.journal.doneContinuationCandidates(scope)
      .filter(tracked => !tracked.projectId || targets.has(tracked.projectId));
    for (const tracked of doneCandidates) eligiblePending.add(tracked.threadId);
    for (const pendingId of [...this.pendingDoneThreads]) {
      if (!eligiblePending.has(pendingId)) this.pendingDoneThreads.delete(pendingId);
    }
    const toInspect: Tracking[] = [];
    const unknownIds: Tracking[] = [];
    for (const tracked of doneCandidates) {
      const liveUpdatedAt = liveThreadUpdatedAt.get(tracked.threadId);
      if (liveUpdatedAt !== undefined) {
        if (liveUpdatedAt > tracked.reconcileUpdatedAt || this.pendingDoneThreads.has(tracked.threadId)) {
          toInspect.push(tracked);
        }
      } else if (!onlyPullRequests || this.pendingDoneThreads.has(tracked.threadId)) {
        unknownIds.push(tracked);
      }
    }
    for (const tracked of toInspect) {
      signal.throwIfAborted();
      const thread = (await this.bb.sdk.threads.list({ threadIds: [tracked.threadId], archived: false, signal }))[0];
      if (!thread) {
        this.pendingDoneThreads.delete(tracked.threadId);
      } else if (thread.status === "idle") {
        await this.reconcileAutomatedContinuations(scope, thread, tracked, signal);
      } else if (thread.status === "error") {
        this.journal.advanceReconcileCursor(scope, thread.id, tracked.taskId, tracked.reconcileSeq, thread.updatedAt);
        this.pendingDoneThreads.delete(tracked.threadId);
      } else {
        this.pendingDoneThreads.add(tracked.threadId);
      }
    }
    for (let i = 0; i < unknownIds.length; i += 100) {
      signal.throwIfAborted();
      const batch = unknownIds.slice(i, i + 100);
      const ids = batch.map(row => row.threadId);
      const found = new Map<string, Awaited<ReturnType<BbPluginApi["sdk"]["threads"]["list"]>>[number]>();
      for (const item of await this.bb.sdk.threads.list({ threadIds: ids, archived: false, signal })) found.set(item.id, item);
      const missing = ids.filter(id => !found.has(id));
      if (missing.length) {
        for (const item of await this.bb.sdk.threads.list({ threadIds: missing, archived: true, signal })) found.set(item.id, item);
      }
      for (const tracked of batch) {
        const thread = found.get(tracked.threadId);
        if (!thread) {
          this.pendingDoneThreads.delete(tracked.threadId);
          continue;
        }
        if (thread.updatedAt <= tracked.reconcileUpdatedAt && !this.pendingDoneThreads.has(tracked.threadId)) continue;
        if (thread.status === "idle") {
          await this.reconcileAutomatedContinuations(scope, thread, tracked, signal);
        } else if (thread.status === "error") {
          this.journal.advanceReconcileCursor(scope, thread.id, tracked.taskId, tracked.reconcileSeq, thread.updatedAt);
          this.pendingDoneThreads.delete(tracked.threadId);
        } else {
          this.pendingDoneThreads.add(tracked.threadId);
        }
      }
    }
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

  private async advertisedModels(
    config: Pick<typeof configDefaults, "provider" | "model" | "reasoningLevel">, signal: AbortSignal,
  ): Promise<RunOptions["models"]> {
    const { provider, model, reasoningLevel } = config;
    const configKey = fingerprint(provider, model, reasoningLevel);
    if (this.modelAdvertisement?.config === configKey && this.modelAdvertisement.expiresAt > Date.now()) {
      return this.modelAdvertisement.models;
    }

    // A slow or unavailable provider catalog must not hold up command polling.
    const lookupSignal = AbortSignal.any([signal, AbortSignal.timeout(2500)]);
    const providers = await Promise.resolve().then(() => this.bb.sdk.providers.list({ signal: lookupSignal })).catch(() => undefined);
    const configuredProviderUnavailable = Boolean(provider && providers && !providers.some(item => item.id === provider && item.available));
    const providerIds = [...new Set([
      ...(configuredProviderUnavailable ? [] : [provider]), ...(providers ?? []).filter(item => item.available).map(item => item.id),
    ])]
      .filter(id => runOptionId.safeParse(id).success).slice(0, 8);
    const catalogs = await Promise.all(providerIds.map(async providerId => {
      const catalog = await Promise.resolve().then(() => this.bb.sdk.providers.models({ providerId, signal: lookupSignal }))
        .catch(() => undefined);
      return { providerId, models: catalog?.models ?? [] };
    }));
    signal.throwIfAborted();

    const models: NonNullable<RunOptions["models"]> = [];
    for (const { providerId, models: entries } of catalogs) {
      const seen = new Set<string>();
      for (const entry of entries) {
        if (models.length === runOptionModelLimit || seen.size === 8) break;
        if (!runOptionId.safeParse(entry.model).success || seen.has(entry.model)) continue;
        seen.add(entry.model);
        const reasoningLevels = reasoningLevelOption.options.filter(level =>
          entry.supportedReasoningEfforts.some(item => item.reasoningEffort === level));
        const defaultReasoning = reasoningLevelOption.safeParse(entry.defaultReasoningEffort).data;
        models.push({
          id: entry.model, providerId, name: bounded(entry.displayName, runOptionNameLimit) || undefined,
          reasoningLevels: reasoningLevels.length ? reasoningLevels : undefined,
          defaultReasoningLevel: defaultReasoning && reasoningLevels.includes(defaultReasoning) ? defaultReasoning : undefined,
        });
      }
    }

    const defaultProvider = runOptionId.safeParse(provider).data;
    if (!configuredProviderUnavailable && runOptionId.safeParse(model).success &&
        !models.some(item => item.id === model && item.providerId === defaultProvider)) {
      const defaultReasoningLevel = reasoningLevelOption.safeParse(reasoningLevel).data;
      models.unshift({
        id: model, providerId: defaultProvider, defaultReasoningLevel,
        reasoningLevels: defaultReasoningLevel ? [defaultReasoningLevel] : undefined,
      });
    }
    const advertised = models.length ? models.slice(0, runOptionModelLimit) : undefined;
    this.modelAdvertisement = { config: configKey, expiresAt: Date.now() + 60_000, models: advertised };
    return advertised;
  }

  private async readSharingPolicy(
    active: ConnectionState, workspaces: Workspace[], config: Pick<typeof configDefaults, "provider" | "model" | "reasoningLevel">,
    signal: AbortSignal,
  ) {
    const capabilities = await active.client.syncCapabilities(signal);
    const availableOptions = capabilities.runOptions;
    const runOptions = availableOptions.size ? {
      models: availableOptions.has("models") ? await this.advertisedModels(config, signal) : undefined,
      supportsModel: availableOptions.has("supportsModel") ? true : undefined,
      supportsProviderId: availableOptions.has("supportsProviderId") ? true : undefined,
      supportsReasoningLevel: availableOptions.has("supportsReasoningLevel") ? true : undefined,
      supportsBaseBranch: availableOptions.has("supportsBaseBranch") ? true : undefined,
    } : undefined;
    if (!capabilities.sharingPolicy) {
      active.acceptsRunOptions = false;
      active.extendedSync = false;
      active.directoryRequest = undefined;
      return runOptions;
    }
    const policy = await active.client.sync({
      contractVersion: version, runnerName: active.credentials.name, runnerKind: "bb", workspaces, claimLimit: 0, runOptions,
    }, signal);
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
    return policy.acceptedRunOptions ? runOptions : undefined;
  }

  private async syncOnce(callerSignal?: AbortSignal, { claimLimit = 10 }: { claimLimit?: number } = {}) {
    const connectionSignal = AbortSignal.any([this.stop.signal, this.connectionStop.signal]);
    const signal = callerSignal ? AbortSignal.any([connectionSignal, callerSignal]) : connectionSignal;
    const active = this.connection;
    if (!active) return "disconnected" as const;
    try {
      const config = await this.readConfig("require");
      const { allowedRepos, baseUrl } = config;
      const base = baseUrl || this.bb.server.experimental_appUrl;
      const projects = await this.targets(allowedRepos, signal);
      const workspaces = this.workspaces(projects);
      const runOptions = await this.readSharingPolicy(active, workspaces, config, signal);
      const input = {
        contractVersion: version, runnerName: active.credentials.name, runnerKind: "bb", workspaces, claimLimit, runOptions,
      } as const;
      const uploadTargets = this.enabledTargets(projects, active.disabledTargetIds);
      const request = active.directoryRequest;
      // Context's MCP route accepts 256 KiB including the request envelope.
      const threadBytes = 250 * 1024 - Buffer.byteLength(JSON.stringify(input));
      const directoryBytes = request ? Math.floor(threadBytes / 4) : 0;
      const { threads: openThreads, activeBackgroundIds } = await this.threadPage(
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
      const snapshot = active.extendedSync ? openThreads : await legacySnapshot();
      let sentDirectoryPage = threadDirectoryPage;
      let sentLegacy = !active.extendedSync;
      const result = await active.client.sync({
        ...input, openThreads: snapshot, threadDirectoryPage,
      }, signal).catch(async error => {
        if ((!active.extendedSync && !sentDirectoryPage) || !(error instanceof RunnerError) || error.code !== "runner_input_invalid") throw error;
        sentDirectoryPage = undefined;
        sentLegacy = true;
        return active.client.sync({ ...input, openThreads: await legacySnapshot() }, signal);
      });
      const scope = fingerprint(active.credentials.runnerUrl, result.connectionId);
      if (active.scope && active.scope !== scope) active.disabledTargetIds = undefined;
      active.extendedSync = result.disabledTargetIds !== undefined;
      active.acceptsRunOptions = result.acceptedRunOptions;
      active.disabledTargetIds = result.disabledTargetIds ?? active.disabledTargetIds;
      active.directoryRequest = result.threadDirectoryRequest;
      active.reportedName = result.runnerName;
      active.scope = scope;
      active.workspaces = workspaces;
      const targets = this.enabledTargets(projects, active.disabledTargetIds);
      if (!sentLegacy || sentDirectoryPage) {
        const offered = [...(sentLegacy ? [] : openThreads), ...sentDirectoryPage?.threads ?? []];
        this.journal.rememberDirectoryPage(scope, offered.filter(thread => thread.targetId && targets.has(thread.targetId)));
      }
      this.lastSync = new Date().toISOString();
      this.targetCount = workspaces.length;
      await this.bb.storage.kv.set(this.statusKey(active.credentials), {
        scope, reportedName: result.runnerName, lastSync: this.lastSync, targetCount: this.targetCount, workspaces,
        disabledTargetIds: active.disabledTargetIds, extendedSync: active.extendedSync, directoryRequest: active.directoryRequest,
      } satisfies SyncStatus);
      this.lastError = this.reportError = this.reportRefusal = undefined;
      if (claimLimit === 0) return "idle";
      const refused = this.refuseLegacyReplays(scope, result.commands, targets);
      // Context has already leased these commands. A caller timing out during
      // the initial flush must not abandon them.
      try {
        await this.flush(active, scope, targets, signal);
      } catch (error) {
        if (!result.commands.length || !callerSignal?.aborted || connectionSignal.aborted || error !== signal.reason) throw error;
      }
      const advertised = new Set((sentLegacy ? snapshot.slice(0, legacyThreadLimit) : snapshot).map(thread => thread.externalThreadId));
      for (const command of result.commands) {
        if (refused.has(command)) continue;
        connectionSignal.throwIfAborted();
        const dispatchSignal = AbortSignal.any([connectionSignal, AbortSignal.timeout(dispatchCommandTimeout)]);
        try {
          await this.dispatch(command, { ...active, scope }, targets, advertised, base, dispatchSignal);
        } catch (error) {
          this.lastError = this.errorMessage(error, "BB could not confirm delivery of a Context command. Check the thread in BB.");
        }
      }
      const inventoryKey = fingerprint(scope, [...targets.keys()].sort());
      if (!signal.aborted) {
        const onlyPullRequests = this.reconciledInventory === inventoryKey;
        const reconcileSignal = result.commands.length
          ? AbortSignal.any([connectionSignal, AbortSignal.timeout(syncNowTimeout)]) : signal;
        const liveThreadUpdatedAt = new Map(openThreads.map(thread => [thread.externalThreadId, thread.updatedAt]));
        this.reconciledInventory = inventoryKey;
        try {
          await this.reconcile(scope, targets, reconcileSignal, onlyPullRequests, liveThreadUpdatedAt);
        } catch (error) {
          this.reconciledInventory = undefined;
          throw error;
        }
      }
      const syncError = this.lastError ?? this.reportError;
      if (syncError) throw new RunnerError(syncError);
      return result.commands.length || this.journal.hasRunning(scope) || this.pendingDoneThreads.size > 0 ? "active" : "idle";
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
        const state = await this.sync(lifetime);
        interval = state === "active" ? 5_000 : 15_000;
        backoff = 5_000;
      } catch {
        interval = backoff = Math.min(backoff * 2, 120_000);
      }
      if (this.connection && !lifetime.aborted) this.bb.rpc.experimental_invalidateAll();
      await delay(interval, undefined, { signal: AbortSignal.any([lifetime, sleeper]) }).catch(() => undefined);
    }
  }

  async dispose() {
    this.stop.abort();
    await this.queued;
    this.closePending();
    clearTimeout(this.browserExpiry);
  }
}

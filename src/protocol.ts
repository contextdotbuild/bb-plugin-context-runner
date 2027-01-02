import { z } from "zod";

export const CODING_AGENT_CONTRACT_VERSION = 1;
export const SUMMARY_LIMIT = 7500;
export const LEGACY_SUMMARY_LIMIT = 4000;
export const FULL_REPORT_LIMIT = 200_000;
const version = z.literal(CODING_AGENT_CONTRACT_VERSION);
const bounded = (limit: number) => z.string().max(limit).trim().min(1);
const id = bounded(256);
const name = bounded(256);
export const runOptionId = z.string().regex(/^[A-Za-z0-9._:/@-]{1,120}$/u);
export const reasoningLevelOption = z.string().regex(/^[A-Za-z0-9._:/@-]{1,40}$/u);
const baseBranch = z.string().regex(/^(?!-)[A-Za-z0-9._/-]{1,256}$/u)
  .refine(branch => branch !== "HEAD" && !branch.includes("..") && !branch.endsWith(".") &&
    branch.split("/").every(part => part && !part.startsWith(".") && !part.endsWith(".lock")));
const threadId = z.string().regex(/^thr_[a-zA-Z0-9_-]+$/).max(256);
const epoch = z.number().int().nonnegative();
export const executionOptions = z.strictObject({
  providerId: runOptionId.optional(),
  model: runOptionId.optional(),
  reasoningLevel: reasoningLevelOption.optional(),
  serviceTier: runOptionId.optional(),
});
export const priorityChain = z.array(z.strictObject({
  providerFamily: bounded(64), modelFamily: bounded(64),
  reasoningLevel: reasoningLevelOption.optional(), serviceTier: runOptionId.optional(),
})).max(16);
export type PriorityChain = z.infer<typeof priorityChain>;
export const settings = z.strictObject({
  priorityChain: priorityChain.nullish(), provider: runOptionId.nullish(), model: runOptionId.nullish(),
  reasoningLevel: reasoningLevelOption.nullish(), serviceTier: runOptionId.nullish(),
});
export type Settings = z.infer<typeof settings>;
// Session settings are forwarded to the host. They must never supply delegation.
const reservedSessionOptions = new Set([
  "authority", "initiatorUserId", "grantRevision", "softwareTargetId", "founderOverride", "timiSaysRun", "timiSaid",
  "BO_CHECK_AUTHORITY", "BO_CHECK_INITIATOR_USER_ID", "BO_CHECK_GRANT_REVISION", "BO_CHECK_SOFTWARE_TARGET_ID",
]);
const startOptions = executionOptions.extend({
  baseBranch: baseBranch.optional(),
  sessionOptions: z.record(runOptionId, z.union([z.string().max(256), z.boolean()]))
    .refine(value => Object.keys(value).length <= 12 && !Object.keys(value).some(key => reservedSessionOptions.has(key))).optional(),
  workspaceMode: z.enum(["worktree", "checkout", "personal"]).optional(),
  hostId: id.optional(), plan: z.boolean().optional(),
  forkFrom: z.strictObject({ externalThreadId: threadId, upToSeq: epoch.optional() }).optional(),
});
export const runOptionModelLimit = 100;
export const runOptionNameLimit = 120;
export const hostLimit = 32;
export const targetLimit = 100;
const runOptions = z.strictObject({
  models: z.array(z.strictObject({
    id: runOptionId,
    name: bounded(runOptionNameLimit).optional(),
    providerId: runOptionId.optional(),
    reasoningLevels: z.array(reasoningLevelOption).max(12).optional(),
    defaultReasoningLevel: reasoningLevelOption.optional(),
    serviceTiers: z.array(runOptionId).max(8).optional(),
    defaultServiceTier: runOptionId.optional(),
    sessionOptions: z.array(z.strictObject({
      id: runOptionId, label: bounded(120).optional(), kind: z.enum(["select", "boolean"]),
      values: z.array(runOptionId).min(1).max(16).optional(),
    }).refine(option => (option.kind === "select") === !!option.values)).max(12).optional(),
  })).max(runOptionModelLimit).optional(),
  hosts: z.array(z.strictObject({ id, name, online: z.boolean().optional() })).max(hostLimit).optional(),
  hostsTruncated: z.boolean().optional(),
  priorityChain: priorityChain.optional(), resolvedDefault: executionOptions.optional(),
  supportsServiceTier: z.boolean().optional(), supportsWorkspaceMode: z.boolean().optional(),
  supportsPlan: z.boolean().optional(), supportsFork: z.boolean().optional(),
  supportsModel: z.boolean().optional(),
  supportsProviderId: z.boolean().optional(),
  supportsReasoningLevel: z.boolean().optional(),
  supportsBaseBranch: z.boolean().optional(),
});
export const SAFE_THREAD_PARAM_RE = /^thr_[A-Za-z0-9_-]{1,120}$/u;
export const httpsUrl = z.string().max(2048)
  .regex(/^https:\/\/[^@/?#\\\s]+(?:[/?][^#\\\s]*)?$/iu).refine(value => {
    const url = URL.parse(value);
    if (!url) return false;
    const threads = url.searchParams.getAll("thread");
    return threads.length === 0 || (threads.length === 1 && SAFE_THREAD_PARAM_RE.test(threads[0]));
  });

export const gitHubPullRequestUrl = httpsUrl.refine(value =>
  /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/[1-9]\d*$/u.test(value));
const workspace = z.strictObject({
  id, name, description: bounded(1000).optional(),
  workspace: z.strictObject({
    kind: z.enum(["standard", "personal"]),
    defaultHostId: id.optional(),
    sources: z.array(z.strictObject({ hostId: id, git: z.union([z.boolean(), z.literal("unknown")]) }))
      .max(hostLimit).refine(rows => new Set(rows.map(row => row.hostId)).size === rows.length).optional(),
  }).optional(),
});
const taskStatus = z.enum(["queued", "running", "idle", "waiting_for_input", "pr_opened", "done", "failed", "cancelled"]);
const openThread = z.strictObject({
  externalThreadId: threadId,
  title: name,
  archived: z.boolean().optional(),
  targetName: name.optional(),
  targetId: id.optional(),
  url: httpsUrl.optional(),
  status: taskStatus,
  updatedAt: z.number().int().nonnegative(),
});
const directoryOffset = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
export const legacyThreadLimit = 50;
export const extendedThreadLimit = 200;
const advertisedThreads = (limit: number) => z.array(openThread).max(limit)
  .refine(threads => new Set(threads.map(item => item.externalThreadId)).size === threads.length);
export const directoryRequest = z.object({
  id,
  query: bounded(256).optional(),
  offset: directoryOffset.optional(),
});
export const syncInput = z.strictObject({
  contractVersion: version,
  runnerName: name,
  runnerKind: z.literal("bb"),
  runnerVersion: bounded(64).optional(),
  abilities: z.array(z.enum(["live_read", "steer", "interactions", "lifecycle", "queue_control", "settings_update"])).max(6).optional(),
  waitMs: epoch.max(20_000).optional(), claimOnly: z.boolean().optional(),
  workspaces: z.array(workspace).max(targetLimit).optional(),
  uncertainTargetIds: z.array(id).max(targetLimit).optional(),
  openThreads: advertisedThreads(extendedThreadLimit).optional(),
  runOptions: runOptions.optional(),
  threadDirectoryPage: z.strictObject({
    id, threads: advertisedThreads(legacyThreadLimit), nextOffset: directoryOffset.optional(),
  }).optional(),
  claimLimit: z.number().int().min(0).max(20),
}).refine(input => input.claimOnly
  ? !input.workspaces && !input.uncertainTargetIds && !input.openThreads && !input.runOptions && !input.threadDirectoryPage
  : !!input.workspaces && new Set(input.workspaces.map(item => item.id)).size === input.workspaces.length);
// The authenticated runner connection can delegate work, never grant founder priority.
const delegationId = z.string().min(1).max(256).regex(/^(?!--)[^\s\p{Cc}]+$/u);
const revision = z.union([z.number().int().positive(), delegationId]);
export const commitSha = z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/iu);
const commandFields = {
  authority: z.enum(["runner", "teammate"]).optional(),
  initiatorUserId: delegationId.optional(),
  grantRevision: revision.optional(),
  softwareTargetId: delegationId.optional(),
  softwareGrantUserId: delegationId.optional(),
  softwareGrantRevision: z.number().int().positive().optional(),
  BO_CHECK_AUTHORITY: z.never().optional(),
  founderOverride: z.literal(false).optional(),
  timiSaysRun: z.literal(false).optional(),
  timiSaid: z.never().optional(),
  outboxId: id,
  taskId: id,
  targetId: id,
  targetName: name,
  readOnly: z.never().optional(),
  text: z.string().max(8000),
  workUrl: httpsUrl,
  authorName: name,
  idempotencyKey: id,
};
const pendingInteraction = z.strictObject({
  interactionId: id, turnId: id.optional(),
  kind: z.enum(["user_question", "plan_confirmation", "approval", "other"]),
  answerableFromContext: z.boolean(), summary: bounded(1000).optional(),
  questions: z.array(z.strictObject({
    questionId: id, header: bounded(120).optional(), prompt: bounded(1000), multiSelect: z.boolean().optional(),
    allowFreeText: z.boolean().optional(),
    options: z.array(z.strictObject({ label: bounded(200), description: bounded(500).optional() })).max(12).optional(),
  })).max(10).optional(),
}).refine(p => p.answerableFromContext === (p.kind === "user_question" || p.kind === "plan_confirmation") &&
  (!p.questions || p.kind === "user_question"));
export type PendingInteraction = z.infer<typeof pendingInteraction>;

const interactionResponse = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("user_question"), answers: z.array(z.strictObject({
    questionId: id, selectedLabels: z.array(bounded(200)).max(12).optional(), text: bounded(2000).optional(),
  }).refine(a => a.text || a.selectedLabels?.length)).min(1).max(10) }),
  z.strictObject({ kind: z.literal("plan_confirmation"), decision: z.enum(["approve", "reject"]) }),
]);
const threadCommand = { ...commandFields, externalThreadId: threadId, expectedTurnId: id.optional(), options: z.never().optional() };
const command = z.discriminatedUnion("kind", [
  z.object({ ...commandFields, kind: z.literal("start"), title: name.optional(), options: startOptions.optional() }),
  z.object({ ...threadCommand, kind: z.literal("message"), delivery: z.enum(["auto", "steer", "queue"]).optional(),
    compactFirst: z.boolean().optional(), sendAt: epoch.optional(), options: executionOptions.optional() }),
  z.object({ ...commandFields, kind: z.literal("update_settings"), taskId: id.optional(), targetId: id.optional(),
    targetName: name.optional(), settings, options: z.never().optional() }),
  z.object({ ...threadCommand, kind: z.literal("control"), createdAt: epoch.optional(),
    action: z.enum(["retry", "compact", "clear_context", "cancel_plan", "archive", "unarchive", "restore_environment",
      "update", "queue_edit", "queue_delete", "queue_send_now"]),
    controlParams: executionOptions.extend({
      queuedMessageId: id.optional(), newText: bounded(8000).optional(), sendAt: epoch.nullish(),
      title: name.optional(), pinned: z.boolean().optional(), cascadeChildren: z.boolean().optional(),
    }).optional(),
  }).refine(({ action, controlParams: p }) => {
    if (action === "update") return !!p && [p.title, p.pinned, p.providerId, p.model, p.reasoningLevel, p.serviceTier].some(v => v !== undefined);
    if (action === "queue_edit") return !!p?.queuedMessageId && (p.newText !== undefined || p.sendAt !== undefined);
    return !action.startsWith("queue_") || !!p?.queuedMessageId;
  }),
  z.object({ ...threadCommand, kind: z.literal("cancel"), createdAt: z.number().int().nonnegative().optional() }),
  z.object({ ...threadCommand, kind: z.literal("answer_interaction"), interactionId: id, interactionResponse }),
]).refine(c => {
  const user = c.initiatorUserId ?? c.softwareGrantUserId;
  const grant = c.grantRevision ?? c.softwareGrantRevision;
  return (!c.softwareGrantUserId || user === c.softwareGrantUserId) &&
    (c.softwareGrantRevision === undefined || String(grant) === String(c.softwareGrantRevision)) &&
    ((c.authority !== "teammate" && grant === undefined) || !!user) &&
    (!c.softwareTargetId || (!!user && grant !== undefined)) &&
    (!!c.softwareTargetId || (!c.softwareGrantUserId && c.softwareGrantRevision === undefined));
});

export function delegation(c: Command) {
  const initiatorUserId = c.initiatorUserId ?? c.softwareGrantUserId;
  const grantRevision = c.grantRevision ?? c.softwareGrantRevision;
  return {
    authority: c.authority ?? "runner",
    ...(initiatorUserId && { initiatorUserId }),
    ...(grantRevision !== undefined && { grantRevision }),
    ...(c.softwareTargetId && { softwareTargetId: c.softwareTargetId }),
  };
}

const readRequest = z.object({
  requestId: id, kind: z.enum(["search", "inspect"]),
  query: z.string().trim().max(256).optional(), targetIds: z.array(id).max(100).optional(),
  includeArchived: z.boolean().optional(), includeFailed: z.boolean().optional(),
  limit: z.number().int().min(1).max(50).optional(), cursor: id.optional(),
  externalThreadId: threadId.optional(), targetId: id.optional(),
  sections: z.array(z.enum(["summary", "output", "outline", "timeline", "interactions", "queue",
    "descendants", "status", "diff", "terminals", "context"])).max(11).optional(),
  diffPath: bounded(1024).optional(), terminalId: id.optional(), timelineCursor: id.optional(),
  maxBytes: z.number().int().min(1024).max(48000).optional(),
}).refine(r => r.kind === "search" || !!r.externalThreadId);
export type CodingRunnerReadRequest = z.infer<typeof readRequest>;
export const readResultInput = z.strictObject({
  contractVersion: version, requestId: id, ok: z.boolean(),
  result: z.record(z.string(), z.unknown()).refine(value => Buffer.byteLength(JSON.stringify(value)) <= 48000).optional(),
  errorCode: bounded(128).optional(), errorMessage: bounded(1000).optional(),
}).refine(input => !input.ok || input.result !== undefined);

const syncResponse = z.object({
  contractVersion: version,
  connectionId: id,
  runnerName: name,
  commands: z.array(z.unknown()).max(20),
  readRequests: z.unknown().optional(),
  disabledTargetIds: z.array(id).optional(),
  threadDirectoryRequest: directoryRequest.optional(),
});
export const syncResult = syncResponse.extend({
  commands: z.array(command).max(20), readRequests: z.array(readRequest).max(5).optional(),
});
const identity = z.object({ outboxId: id, taskId: id.optional(), externalThreadId: threadId.optional().catch(undefined) });
type InvalidCommand = z.infer<typeof identity> & { reason: string };

export function parseClaimedSync(value: unknown) {
  const response = syncResponse.safeParse(value);
  if (!response.success) return;
  const commands: ClaimedCommand[] = [];
  const invalidCommands: InvalidCommand[] = [];
  const { readRequests: rawReads, ...envelope } = response.data;
  const readRequests = Array.isArray(rawReads)
    ? rawReads.flatMap(item => readRequest.safeParse(item).data ?? []).slice(0, 5) : undefined;
  for (const item of response.data.commands) {
    const parsed = command.safeParse(item);
    if (parsed.success) {
      commands.push(parsed.data);
      continue;
    }

    // A malformed options field must not abandon other commands already leased in this reply.
    const identified = item && typeof item === "object" && "options" in item &&
      parsed.error.issues.every(issue => issue.path[0] === "options")
      ? command.safeParse({ ...item, options: undefined }).data : undefined;
    if (!identified || identified.kind === "update_settings") {
      const ids = identity.safeParse(item).data;
      if (ids) invalidCommands.push({ ...ids, reason: "Context returned a malformed or unsupported coding command." });
      continue;
    }
    delete identified.options;
    const issue = parsed.error.issues[0];
    const field = issue?.path[1];
    const optionRefusal = identified.kind !== "start" ? "Context returned invalid options for this thread command." :
      field === "baseBranch" ? "Context returned an invalid coding base branch." :
      field === "model" ? "Context returned an invalid coding model." :
      field === "providerId" ? "Context returned an invalid coding provider." :
      field === "reasoningLevel" ? "Context returned an unsupported coding reasoning level." :
      issue?.code === "unrecognized_keys" ? "Context returned an unknown coding start option." :
      "Coding start options must be an object.";
    commands.push({ ...identified, optionRefusal });
  }
  return { ...envelope, commands, invalidCommands, readRequests };
}

export const startFailureCode = z.enum([
  "worktree_requires_git", "branch_requires_git", "invalid_workspace", "invalid_host", "invalid_run_option",
]);

const mode = z.enum(["progress", "terminal", "needs_input"]);
export const reportInput = z.strictObject({
  reportMode: mode.optional(),
  eventKind: mode.optional(),
  contractVersion: version,
  outboxId: id.optional(),
  taskId: id.optional(),
  reportId: id.optional(),
  externalThreadId: id.optional(),
  externalThreadUrl: httpsUrl.optional(),
  status: taskStatus,
  summary: bounded(SUMMARY_LIMIT).optional(),
  startFailureCode: startFailureCode.optional(),
  fullReport: z.string().max(FULL_REPORT_LIMIT).trim().min(1).optional(),
  question: bounded(2000).optional(),
  archived: z.boolean().optional(), turnStartedAt: epoch.optional(),
  turnId: id.optional(), pendingInteraction: pendingInteraction.optional(),
  softwareTargetId: delegationId.optional(),
  commitSha: commitSha.optional(),
  prUrl: httpsUrl.optional(),
  prState: z.enum(["open", "draft", "merged", "closed"]).optional(),
  recoveredFromFailed: z.boolean().optional(),
}).refine(input => (!input.reportMode || input.reportMode === reportMode(input.status)) &&
  (!input.eventKind || input.eventKind === reportMode(input.status)))
  .refine(input => !input.pendingInteraction || (input.status === "waiting_for_input" &&
  (!input.turnId || !input.pendingInteraction.turnId || input.turnId === input.pendingInteraction.turnId)))
  .refine(input => !input.startFailureCode || (input.status === "failed" && !!input.outboxId && !input.externalThreadId))
  .refine(input => Boolean(input.taskId || input.outboxId))
  .refine(input => Boolean(input.outboxId || input.reportId))
  .refine(input => !input.recoveredFromFailed || Boolean(input.reportId), "Supply a new reportId for a task that carried on after it failed.")
  .refine(input => input.externalThreadId !== undefined ||
    ((input.status === "failed" || input.status === "done") && !!input.outboxId && !!input.summary &&
      input.turnId === undefined && input.turnStartedAt === undefined && input.archived === undefined && input.externalThreadUrl === undefined && input.prUrl === undefined && input.prState === undefined && input.question === undefined));

export function reportMode(status: z.infer<typeof taskStatus>): z.infer<typeof mode> {
  switch (status) {
    case "waiting_for_input": return "needs_input";
    case "failed": case "done": case "cancelled": return "terminal";
    case "queued": case "running": case "idle": case "pr_opened": return "progress";
  }
}

export type RunOptions = z.infer<typeof runOptions>;
export type DirectoryRequest = z.infer<typeof directoryRequest>;
export type Command = z.infer<typeof command>;
export type ClaimedCommand = Command & { optionRefusal?: string };
export type OpenThread = z.infer<typeof openThread>;
export type Report = z.infer<typeof reportInput>;
export type ThreadReport = Report & { externalThreadId: string };
export type Workspace = z.infer<typeof workspace>;

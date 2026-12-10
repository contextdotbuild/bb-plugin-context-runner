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
export const reasoningLevelOption = z.enum(["low", "medium", "high", "xhigh"]);
const baseBranch = z.string().regex(/^(?!-)[A-Za-z0-9._/-]{1,256}$/u)
  .refine(branch => branch !== "HEAD" && !branch.includes("..") && !branch.endsWith(".") &&
    branch.split("/").every(part => part && !part.startsWith(".") && !part.endsWith(".lock")));
const startOptions = z.strictObject({
  providerId: runOptionId.optional(),
  model: runOptionId.optional(),
  reasoningLevel: reasoningLevelOption.optional(),
  baseBranch: baseBranch.optional(),
});
export const runOptionModelLimit = 32;
export const runOptionNameLimit = 120;
const runOptions = z.strictObject({
  models: z.array(z.strictObject({
    id: runOptionId,
    name: bounded(runOptionNameLimit).optional(),
    providerId: runOptionId.optional(),
    reasoningLevels: z.array(reasoningLevelOption).max(4).optional(),
    defaultReasoningLevel: reasoningLevelOption.optional(),
  })).max(runOptionModelLimit).optional(),
  supportsModel: z.boolean().optional(),
  supportsProviderId: z.boolean().optional(),
  supportsReasoningLevel: z.boolean().optional(),
  supportsBaseBranch: z.boolean().optional(),
});
export const httpsUrl = z.string().max(2048)
  .regex(/^https:\/\/[^@/?#\\\s]+(?:[/?#][^\\\s]*)?$/iu).refine(value => URL.canParse(value));
const threadId = z.string().regex(/^thr_[a-zA-Z0-9_-]+$/).max(256);
export const gitHubPullRequestUrl = httpsUrl.refine(value =>
  /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/[1-9]\d*$/u.test(value));
const workspace = z.strictObject({ id, name, description: bounded(1000).optional() });
const openThread = z.strictObject({
  externalThreadId: threadId,
  title: name,
  targetName: name.optional(),
  targetId: id.optional(),
  url: httpsUrl.optional(),
  status: z.enum(["running", "idle", "waiting_for_input", "done", "failed"]),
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
  workspaces: z.array(workspace).max(100),
  openThreads: advertisedThreads(extendedThreadLimit).optional(),
  runOptions: runOptions.optional(),
  threadDirectoryPage: z.strictObject({
    id, threads: advertisedThreads(legacyThreadLimit), nextOffset: directoryOffset.optional(),
  }).optional(),
  claimLimit: z.number().int().min(0).max(20),
}).refine(input => new Set(input.workspaces.map(item => item.id)).size === input.workspaces.length);
const commandFields = {
  outboxId: id,
  taskId: id,
  targetId: id,
  targetName: name,
  text: z.string().max(8000),
  workUrl: httpsUrl,
  authorName: name,
  idempotencyKey: id,
};
const command = z.discriminatedUnion("kind", [
  z.object({ ...commandFields, kind: z.literal("start"), title: name.optional(), options: startOptions.optional() }),
  z.object({ ...commandFields, kind: z.literal("message"), externalThreadId: threadId, options: z.never().optional() }),
  z.object({ ...commandFields, kind: z.literal("cancel"), externalThreadId: threadId, options: z.never().optional() }),
]);
const syncResponse = z.object({
  contractVersion: version,
  connectionId: id,
  runnerName: name,
  commands: z.array(z.unknown()).max(20),
  disabledTargetIds: z.array(id).optional(),
  threadDirectoryRequest: directoryRequest.optional(),
});
export const syncResult = syncResponse.extend({ commands: z.array(command).max(20) });

export function parseClaimedSync(value: unknown) {
  const response = syncResponse.safeParse(value);
  if (!response.success) return;
  const commands: ClaimedCommand[] = [];
  for (const item of response.data.commands) {
    const parsed = command.safeParse(item);
    if (parsed.success) {
      commands.push(parsed.data);
      continue;
    }

    // A malformed options field must not abandon other commands already leased in this reply.
    if (!item || typeof item !== "object" || !("options" in item) ||
        !parsed.error.issues.every(issue => issue.path[0] === "options")) return;
    const { options: _options, ...fields } = item;
    const identified = command.safeParse(fields);
    if (!identified.success) return;
    const issue = parsed.error.issues[0];
    const field = issue?.path[1];
    const optionRefusal = identified.data.kind !== "start" ? "Run options apply only to coding starts." :
      field === "baseBranch" ? "Context returned an invalid coding base branch." :
      field === "model" ? "Context returned an invalid coding model." :
      field === "providerId" ? "Context returned an invalid coding provider." :
      field === "reasoningLevel" ? "Context returned an unsupported coding reasoning level." :
      issue?.code === "unrecognized_keys" ? "Coding start options support only providerId, model, reasoningLevel and baseBranch." :
      "Coding start options must be an object.";
    commands.push({ ...identified.data, optionRefusal });
  }
  return { ...response.data, commands };
}

export const reportInput = z.strictObject({
  contractVersion: version,
  outboxId: id.optional(),
  taskId: id.optional(),
  reportId: id.optional(),
  externalThreadId: id.optional(),
  externalThreadUrl: httpsUrl.optional(),
  status: z.enum(["queued", "running", "idle", "waiting_for_input", "pr_opened", "done", "failed", "cancelled"]),
  summary: bounded(SUMMARY_LIMIT).optional(),
  fullReport: z.string().max(FULL_REPORT_LIMIT).trim().min(1).optional(),
  question: bounded(2000).optional(),
  prUrl: httpsUrl.optional(),
  prState: z.enum(["open", "draft", "merged", "closed"]).optional(),
}).refine(input => Boolean(input.taskId || input.outboxId))
  .refine(input => Boolean(input.outboxId || input.reportId))
  .refine(input => input.externalThreadId !== undefined ||
    (input.status === "failed" && !!input.outboxId && !!input.summary &&
      input.externalThreadUrl === undefined && input.prUrl === undefined && input.prState === undefined && input.question === undefined));

export type RunOptions = z.infer<typeof runOptions>;
export type DirectoryRequest = z.infer<typeof directoryRequest>;
export type Command = z.infer<typeof command>;
export type ClaimedCommand = Command & { optionRefusal?: string };
export type OpenThread = z.infer<typeof openThread>;
export type Report = z.infer<typeof reportInput>;
export type ThreadReport = Report & { externalThreadId: string };
export type Workspace = z.infer<typeof workspace>;

import { z } from "zod";

export const CODING_AGENT_CONTRACT_VERSION = 1;
const version = z.literal(CODING_AGENT_CONTRACT_VERSION);
const bounded = (limit: number) => z.string().max(limit).trim().min(1);
const id = bounded(256);
const name = bounded(256);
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
  z.object({ ...commandFields, kind: z.literal("start"), title: name.optional() }),
  z.object({ ...commandFields, kind: z.literal("message"), externalThreadId: threadId }),
  z.object({ ...commandFields, kind: z.literal("cancel"), externalThreadId: threadId }),
]);
export const syncResult = z.object({
  contractVersion: version,
  connectionId: id,
  runnerName: name,
  commands: z.array(command).max(20),
  disabledTargetIds: z.array(id).optional(),
  threadDirectoryRequest: directoryRequest.optional(),
});
export const reportInput = z.strictObject({
  contractVersion: version,
  outboxId: id.optional(),
  taskId: id.optional(),
  reportId: id.optional(),
  externalThreadId: id.optional(),
  externalThreadUrl: httpsUrl.optional(),
  status: z.enum(["queued", "running", "idle", "waiting_for_input", "pr_opened", "done", "failed", "cancelled"]),
  summary: bounded(4000).optional(),
  question: bounded(2000).optional(),
  prUrl: httpsUrl.optional(),
  prState: z.enum(["open", "draft", "merged", "closed"]).optional(),
}).refine(input => Boolean(input.taskId || input.outboxId))
  .refine(input => Boolean(input.outboxId || input.reportId))
  .refine(input => input.externalThreadId !== undefined ||
    (input.status === "failed" && !!input.outboxId && !!input.summary &&
      input.externalThreadUrl === undefined && input.prUrl === undefined && input.prState === undefined && input.question === undefined));

export type DirectoryRequest = z.infer<typeof directoryRequest>;
export type Command = z.infer<typeof command>;
export type OpenThread = z.infer<typeof openThread>;
export type Report = z.infer<typeof reportInput>;
export type ThreadReport = Report & { externalThreadId: string };
export type Workspace = z.infer<typeof workspace>;

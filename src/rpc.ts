import { defineRpcContract } from "@get-bb/plugin-sdk";
import { z } from "zod";
import { commitSha, gitHubPullRequestUrl, executionOptions, httpsUrl, priorityChain, settings } from "./protocol.ts";

export const hostContract = defineRpcContract({
  gitSupport: {
    input: z.strictObject({ path: z.string().min(1).max(4096) }),
    output: z.strictObject({ git: z.union([z.boolean(), z.literal("unknown")]) }),
  },
  pullRequestState: {
    experimental_retryable: true,
    input: z.strictObject({ url: gitHubPullRequestUrl }),
    output: z.discriminatedUnion("kind", [
      z.object({ kind: z.literal("available"), commitSha: commitSha.optional(), state: z.enum(["draft", "open", "closed", "merged"]) }),
      z.object({ kind: z.enum(["missing_cli", "auth_required", "timeout", "unavailable"]) }),
    ]),
  },
});

const empty = z.strictObject({});
const status = z.strictObject({
  connected: z.boolean(), priorityChain, resolvedDefault: executionOptions,
  runnerUrl: z.string().nullable(),
  runnerName: z.string().nullable(),
  authorizationPending: z.boolean(),
  lastSync: z.string().nullable(),
  lastError: z.string().nullable(),
  defaultOrigin: z.string().nullable(),
  threadLinkBaseUrl: httpsUrl.optional(),
  advertisedTargets: z.array(z.strictObject({
    id: z.string(),
    name: z.string(),
    description: z.string().optional(),
  })),
  trackedThreads: z.array(z.strictObject({
    taskId: z.string(),
    externalThreadId: z.string(),
    title: z.string(),
    status: z.string(),
    url: z.string().optional(),
  })),
});

export const rpcContract = defineRpcContract({
  status: { input: empty, output: status },
  startConnect: {
    input: z.strictObject({
      runnerUrl: z.string().min(1).max(2048),
      runnerName: z.string().max(256).optional(),
      callbackOrigin: z.string().min(1).max(2048).optional(),
    }),
    output: z.strictObject({ authorizeUrl: z.string() }),
  },
  updateConfig: { input: settings, output: status },
  syncNow: { input: empty, output: status },
  disconnect: { input: empty, output: status },
});

export type RunnerStatus = z.infer<typeof status>;
export type StartConnect = z.infer<typeof rpcContract.startConnect.input>;

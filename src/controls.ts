import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { activeTurn } from "./interactions.ts";
import { RunnerError } from "./oauth.ts";
import { fingerprint, type Progress, type Thread } from "./policy.ts";
import type { Command, RunOptions } from "./protocol.ts";

type Threads = BbPluginApi["sdk"]["threads"];
type Control = Extract<Command, { kind: "control" }>;
type Execution = NonNullable<RunOptions["resolvedDefault"]>;

export function planInput(text: string): Parameters<Threads["send"]>[0]["input"] {
  // BB's built-in /plan is a command mention, not a plain-text prefix.
  return [{ type: "text", text: text ? `/plan ${text}` : "/plan", mentions: [{
    start: 0, end: 5, resource: { kind: "command", trigger: "/", name: "plan",
      source: "command", origin: "builtin", label: "plan", argumentHint: null },
  }] }];
}

export async function updateThread(threads: Threads, thread: Thread, values: Execution & { title?: string }) {
  if (values.providerId && thread.providerId && values.providerId !== thread.providerId) {
    throw new RunnerError("BB cannot switch providers on an existing thread. Start a new thread with that provider.", true);
  }
  await threads.update({ threadId: thread.id, ...values });
}

export function retryAttemptKey(original: string, attempt?: number) {
  return `${fingerprint(original)}:${attempt ?? ""}`;
}

export async function applyControl(threads: Threads, thread: Thread, command: Control, signal: AbortSignal): Promise<Progress & {
  skipped?: true; queuedMessageId?: string; retryKey?: string;
}> {
  const { action, controlParams: params = {}, expectedTurnId } = command;
  const threadId = thread.id;
  const args = { threadId, signal };
  const running = thread.status !== "idle" && thread.status !== "error";
  const status = running ? "running" : "idle";
  if (expectedTurnId !== undefined) {
    const live = await activeTurn(threads, threadId, signal);
    if (live.turnId !== expectedTurnId) {
      return { status: "failed", skipped: true, summary: "Skipped the command because the BB turn changed." };
    }
  }
  signal.throwIfAborted();
  switch (action) {
    case "retry": {
      const started = Date.now();
      const result = await threads.retry({ threadId, ...(params.sendAt != null ? { sendAt: params.sendAt } : {}) });
      if (result.delivery === "queued") return {
        status: "queued", queuedMessageId: result.queuedMessageId,
        retryKey: retryAttemptKey(result.turnRequestId, result.attempt), summary: "Retry queued.",
      };
      const live = await activeTurn(threads, threadId, signal).catch(() => undefined);
      const reply = result as typeof result & { turnId?: string; turnStartedAt?: number };
      return { status: "running", turnId: reply.turnId ?? live?.turnId,
        turnStartedAt: reply.turnStartedAt ?? live?.startedAt ?? started, summary: "Retry started." };
    }
    case "compact":
      await threads.compact(args);
      return { status, summary: "Requested context compaction." };
    case "clear_context":
      await threads.clearContext(args);
      return { status, summary: "Cleared the thread context." };
    case "cancel_plan":
      await threads.cancelPlan(args);
      return { status, summary: "Cancelled plan mode." };
    case "archive": {
      // BB archives the entire subtree, including hidden descendants.
      const children = await Promise.resolve().then(() => threads.childSummary(args)).catch(() => undefined);
      const count = children?.unarchivedDescendantCount ?? (await threads.experimental_listDescendants({
        threadIds: [threadId], includeHidden: true, includeArchived: false, signal,
      })).threads.find(row => row.threadId === threadId)?.descendantIds.length;
      if (count === undefined) throw new RunnerError("BB could not check the child threads.", true);
      if (count && !params.cascadeChildren) {
        return { status: "failed", skipped: true, summary: `This thread has ${count} active child thread${count === 1 ? "" : "s"}. Confirm archiving children or stop them first.` };
      }
      await threads.archive(args);
      return { status: "idle", archived: true, summary: "Archived the thread." };
    }
    case "unarchive":
      await threads.unarchive(args);
      return { status: "idle", archived: false, summary: "Unarchived the thread." };
    case "restore_environment":
      await threads.restoreEnvironment(args);
      return { status: "idle", summary: "Restored the thread workspace." };
    case "update": {
      const { title, providerId, model, reasoningLevel, serviceTier, pinned } = params;
      if (title || providerId || model || reasoningLevel || serviceTier) {
        await updateThread(threads, thread, { title, providerId, model, reasoningLevel, serviceTier });
      }
      if (pinned === true) await threads.pin(args);
      if (pinned === false) await threads.unpin(args);
      return { status, summary: "Updated the thread." };
    }
    case "queue_edit":
    case "queue_delete":
    case "queue_send_now": {
      const queuedMessageId = params.queuedMessageId!;
      const target = { threadId, queuedMessageId };
      const queue = threads.queuedMessages;
      if (action === "queue_delete") {
        await queue.delete(target);
        return { status, summary: "Deleted the queued message." };
      }
      if (action === "queue_send_now") {
        const result = await queue.send({ ...target, mode: "auto" });
        if (result.delivery === "queued") return { status, summary: "BB is still waiting to send the queued message." };
        const live = await activeTurn(threads, threadId, signal).catch(() => undefined);
        return { status: "running", turnId: live?.turnId, turnStartedAt: live?.startedAt ?? Date.now(),
          summary: "Sent the queued message." };
      }
      const row = (await queue.list(args)).find(item => item.threadId === threadId && item.id === queuedMessageId);
      if (!row || !row.editable) throw new RunnerError("The queued message is no longer editable.", true);
      // Preserve files and agent-only tracking references. BB uses optimistic concurrency for edits.
      const input = params.newText === undefined ? row.content : [
        { type: "text" as const, text: params.newText, mentions: [] },
        ...row.content.filter(part => part.type !== "text" || part.visibility),
      ];
      const updated = await queue.update({ ...target, input, expectedUpdatedAt: row.updatedAt,
        ...(params.sendAt !== undefined ? { sendAt: params.sendAt } : {}) });
      if (params.sendAt !== undefined && updated.sendAt !== params.sendAt) {
        throw new RunnerError(params.newText ? "Edited the text, but this BB version kept the original schedule."
          : "This BB version cannot change a queued message schedule.", true);
      }
      return { status, summary: "Updated the queued message." };
    }
  }
}

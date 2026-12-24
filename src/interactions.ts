import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { bounded, type Progress, type Thread } from "./policy.ts";
import type { Command, PendingInteraction } from "./protocol.ts";
import { RunnerError } from "./oauth.ts";

type Threads = BbPluginApi["sdk"]["threads"];
type Interaction = Awaited<ReturnType<Threads["interactions"]["get"]>>;
type Answer = Extract<Command, { kind: "answer_interaction" }>;
type Resolution = Parameters<Threads["interactions"]["resolve"]>[0]["resolution"];
type Redact = (text: string) => string;

const direct = "This coding thread requires direct confirmation in BB.";
const stale = "That question is no longer open in BB (it may have already been answered or superseded).";

async function latestTurnEvent(threads: Threads, threadId: string, signal: AbortSignal) {
  const [event] = await threads.events.list({
    threadId, types: ["turn/started", "turn/input/accepted", "turn/completed"], order: "desc", limit: "1", signal,
  });
  const turnId = event?.type !== "turn/completed" && event?.scope?.kind === "turn" ? event.scope.turnId : undefined;
  return { turnId, startedAt: event?.type === "turn/started" ? event.createdAt : undefined };
}

export async function currentTurn(threads: Threads, threadId: string, signal: AbortSignal) {
  return (await latestTurnEvent(threads, threadId, signal)).turnId;
}

export async function activeTurn(threads: Threads, threadId: string, signal: AbortSignal) {
  const latest = await latestTurnEvent(threads, threadId, signal);
  if (latest.turnId && latest.startedAt !== undefined) return latest;
  // An input acceptance can be a steer long after the start. Only use the
  // timestamp of the turn itself, never thread.updatedAt or the latest input.
  const timeline = await Promise.resolve().then(() => threads.timeline({
    threadId, segmentLimit: "1", summaryOnly: "true", signal,
  })).catch(() => undefined);
  const row = timeline?.rows.findLast(row => row.kind === "turn" && row.status === "pending" &&
    row.threadId === threadId && (!latest.turnId || row.turnId === latest.turnId));
  return { turnId: latest.turnId ?? row?.turnId ?? undefined, startedAt: row?.startedAt ?? row?.createdAt };
}

export function sanitizeInteraction(row: Interaction, redact: Redact, hidden = false): PendingInteraction {
  const { payload } = row;
  const ids = { interactionId: row.id, turnId: row.turnId || undefined };
  const text = (value: string, max: number) => bounded(redact(value), max);
  if (!hidden && payload.kind === "user_question") {
    const questions = payload.questions.slice(0, 10).map(q => ({
      questionId: q.id, header: q.shortLabel && text(q.shortLabel, 120) || undefined,
      prompt: text(q.prompt, 1000) || "Open BB to see this question.", multiSelect: q.multiSelect,
      allowFreeText: Boolean(q.allowFreeText),
      options: q.options?.slice(0, 12).map(option => ({
        label: text(option.label, 200) || "[redacted]",
        description: option.description && text(option.description, 500) || undefined,
      })),
    }));
    return { ...ids, kind: "user_question", answerableFromContext: true, questions };
  }
  if (!hidden && payload.kind === "approval" && payload.subject.kind === "plan") {
    // A plan may itself contain shell scripts or diffs. Never forward the plan body.
    return { ...ids, kind: "plan_confirmation", answerableFromContext: true, summary: "Approve the proposed plan in BB?" };
  }
  return { ...ids, kind: payload.kind === "approval" ? "approval" : "other", answerableFromContext: false, summary: direct };
}

export function waitingProgress(row: Interaction, redact: Redact, hidden = false): Progress {
  return interactionProgress(sanitizeInteraction(row, redact, hidden));
}

export function privateQuestionNotice(interactionId: string, turnId: string) {
  return interactionProgress({ interactionId, turnId, kind: "other", answerableFromContext: false, summary: direct });
}

function interactionProgress(pendingInteraction: PendingInteraction): Progress {
  const question = pendingInteraction.questions?.map(q => q.prompt).join("\n") ||
    (pendingInteraction.answerableFromContext ? pendingInteraction.summary : undefined);
  return {
    status: "waiting_for_input", turnId: pendingInteraction.turnId, pendingInteraction,
    question: bounded(question || "The coding thread needs your input in BB.", 2000),
  };
}

function resolutionFor(row: Interaction, response: Answer["interactionResponse"], redact: Redact): Resolution {
  const { payload } = row;
  const invalid = () => new RunnerError("The answer does not match the open BB question.", true);
  if (payload.kind === "user_question") {
    if (response.kind !== "user_question" || response.answers.length !== payload.questions.length ||
        new Set(response.answers.map(a => a.questionId)).size !== response.answers.length) throw invalid();
    const answers = Object.fromEntries(response.answers.map(answer => {
      const question = payload.questions.find(q => q.id === answer.questionId);
      const labels = answer.selectedLabels ?? [];
      if (!question || (!labels.length && !answer.text) || (!question.multiSelect && labels.length > 1) ||
          (answer.text && !question.allowFreeText) || new Set(labels).size !== labels.length) throw invalid();
      const selected = labels.map(label => {
        const matches = question.options?.filter(option => bounded(redact(option.label), 200) === label);
        if (matches?.length !== 1) throw invalid();
        return matches[0].value;
      });
      return [answer.questionId, { selected, ...(answer.text ? { freeText: answer.text } : {}) }];
    }));
    return { kind: "user_answer", answers };
  }
  if (payload.kind === "approval" && payload.subject.kind === "plan") {
    if (response.kind !== "plan_confirmation") throw invalid();
    const decision = response.decision === "approve" ? "allow_once" : "deny";
    if (!payload.availableDecisions.includes(decision)) throw invalid();
    return decision === "deny" ? { decision } : { decision, grantedPermissions: null };
  }
  throw new RunnerError("This BB confirmation must be answered directly in BB.", true);
}

export async function answerInteraction(
  threads: Threads, thread: Thread, command: Answer, redact: Redact, signal: AbortSignal,
): Promise<{ applied: boolean; progress: Progress }> {
  const threadId = thread.id;
  const pending = async () => (await threads.interactions.list({ threadId, signal }))
    .filter(row => row.threadId === threadId && row.status === "pending" && (row.expiresAt == null || row.expiresAt > Date.now()));
  const rows = await pending();
  const match = rows.find(row => row.id === command.interactionId);
  // A failed control receipt leaves the task and its original command live in
  // Context. Reporting a live status here would acknowledge a successful answer.
  const skipped = { applied: false, progress: { status: "failed", summary: stale } } as const;
  if (!match || (command.expectedTurnId && command.expectedTurnId !== match.turnId)) return skipped;
  const resolution = resolutionFor(match, command.interactionResponse, redact);
  signal.throwIfAborted();
  try {
    await threads.interactions.resolve({ threadId, interactionId: match.id, resolution });
  } catch (error) {
    // A local BB answer can win the race between list and resolve.
    const remaining = await pending();
    if (remaining.some(row => row.id === match.id)) throw error;
    return skipped;
  }
  return { applied: true, progress: { status: "running", turnId: match.turnId || undefined } };
}

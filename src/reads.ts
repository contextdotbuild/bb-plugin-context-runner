import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { stripVTControlCharacters } from "node:util";
import { addAbortListener } from "node:events";
import { currentTurn, sanitizeInteraction } from "./interactions.ts";
import { bounded, isPrivateLink, openStatus, threadUrl, type Thread } from "./policy.ts";
import type { CodingRunnerReadRequest as Request, Workspace } from "./protocol.ts";

type Sdk = BbPluginApi["sdk"];
type Summary = Awaited<ReturnType<Sdk["threads"]["list"]>>[number];
type Result = Record<string, unknown>;
type Inspection = Result & { kind: "inspect" };
type Access = {
  sdk: Sdk; targets: ReadonlyMap<string, Workspace>; base: string | null;
  redact: (text: string) => string; signal: AbortSignal;
};

const size = (value: unknown) => Buffer.byteLength(JSON.stringify(value));
const defaults = ["summary", "output", "interactions", "queue", "status"] as const;

// Match links in prose and Markdown, leaving closing delimiters and sentence punctuation intact.
export function redactPrivateLinks(text: string): string {
  return text.replace(/https?:\/\/(?:(?!https?:\/\/)[^\s<>"'`|\p{Cc}\p{Pi}\p{Pf}])+(?<![).,!?;:\]}*_~…])/giu,
    link => isPrivateLink(link) ? "[private link]" : link);
}

function visible(thread: Summary | Thread, targets: Access["targets"]) {
  return thread && thread.deletedAt === null && thread.visibility === "visible" && targets.has(thread.projectId);
}

function summary(thread: Summary | Thread, { targets, base, redact }: Access) {
  return {
    externalThreadId: thread.id, title: bounded(redact(thread.title || thread.titleFallback || ""), 256) || "Untitled thread",
    targetId: thread.projectId, targetName: bounded(redact(targets.get(thread.projectId)!.name), 256),
    url: threadUrl(base, thread.id), status: openStatus("hasPendingInteraction" in thread ? thread :
      { status: thread.status, hasPendingInteraction: false, activity: thread }),
    archived: thread.archivedAt !== null, updatedAt: thread.updatedAt,
  };
}

async function search(request: Request, access: Access, budget: number) {
  const { sdk, targets, signal, redact } = access;
  const limit = request.limit ?? 20;
  // Accept the original numeric cursors as well as text search's opaque offset.
  const offset = Number(/^(?:off:)?(\d+)$/u.exec(request.cursor ?? "0")?.[1]);
  if (!Number.isSafeInteger(offset)) throw new Error("Invalid cursor");
  const rows: ReturnType<typeof summary>[] = [];
  if (!request.targetIds?.some(id => targets.has(id))) return { kind: "search" as const, threads: rows };
  let bytes = 100;
  let seen = 0;
  let clipped = false;
  const include = (thread: Summary, snippet?: string) => {
    if (!visible(thread, targets) || !request.targetIds?.includes(thread.projectId) ||
        (thread.archivedAt !== null && !request.includeArchived) || (thread.status === "error" && request.includeFailed === false)) return true;
    if (seen++ < offset) return true;
    const text = snippet && redact(snippet);
    const row = { ...summary(thread, access), snippet: text ? bounded(text, 400) : undefined };
    if (rows.length >= limit) return false;
    if (text && text.length > 400) clipped = true;
    if (bytes + size(row) + 1 > budget && !rows.length) {
      row.url = row.snippet = undefined;
      row.title = bounded(row.title, 48);
      row.targetName = bounded(row.targetName, 48);
      clipped = true;
    }
    bytes += size(row) + 1;
    if (bytes > budget) return false;
    rows.push(row);
    return true;
  };
  let more = false;
  if (request.query) {
    // BB has no search offset. Keep the ranked window stable across pages,
    // counting only eligible rows, including when disabled hits fill page one.
    const { active, archived } = await sdk.threads.search({ query: request.query, limitPerGroup: "200", signal });
    for (const group of request.includeArchived ? [active, archived] : [active]) {
      if (group.total > group.results.length) clipped = true;
      for (const { thread, matches } of group.results) {
        if (!include(thread, matches.find(m => m.sourceKind !== "system_message")?.text)) { more = true; break; }
      }
      if (more) break;
    }
  } else {
    groups: for (const archived of request.includeArchived ? [false, true] : [false]) {
      for (let start = 0; ; start += 100) {
        signal.throwIfAborted();
        const page = await sdk.threads.list({ archived, limit: 100, offset: start, signal });
        for (const thread of page) {
          if (!include(thread)) { more = true; break groups; }
        }
        if (page.length < 100) break;
      }
    }
  }
  const nextCursor = more && rows.length ? `${request.query ? "off:" : ""}${offset + rows.length}` : undefined;
  return { kind: "search" as const, threads: rows, nextCursor,
    truncated: more || clipped };
}

// Reserve space for the truncation flag and keep every returned section valid JSON.
// Shrink long excerpts or arrays first. Never slice serialized JSON or interaction IDs.
function fit(result: Inspection, budget: number): Inspection {
  if (size(result) <= budget) return result;
  result.truncated = true;
  const clips: Array<{ length: number; reduce: () => void }> = [];
  function collect(obj: Result) {
    for (const [key, value] of Object.entries(obj)) {
      if (Array.isArray(value) && value.length) {
        clips.push({ length: key === "terminals" ? value.length : size(value), reduce: () => {
          if (key === "items") obj.truncated = true;
          value.splice(Math.floor(value.length / 2));
        } });
        if (key === "terminals") for (const terminal of value) collect(terminal);
      } else if (typeof value === "object" && value) collect(value as Result);
      else if (typeof value === "string" && value.length > 16 && ["text", "content", "outputTail", "title", "targetName"].includes(key)) {
        clips.push({ length: size(value), reduce: () => {
          if (key === "outputTail") obj[key] = value.slice(-Math.floor(value.length / 2)).replace(/^[\uDC00-\uDFFF]/u, "");
          else obj[key] = bounded(value, Math.floor(value.length / 2));
          if (key !== "title" && key !== "targetName") obj.truncated = true;
        } });
      }
    }
  }
  while (size(result) > budget) {
    clips.length = 0;
    collect(result);
    if (clips.length) {
      clips.sort((a, b) => b.length - a.length)[0].reduce();
      continue;
    }
    const thread = result.thread as Result;
    if (thread.url) { delete thread.url; continue; }
    const key = Object.keys(result).reverse().find(k => !["kind", "thread", "truncated"].includes(k));
    if (!key) throw new Error("Thread metadata exceeds budget");
    delete result[key];
  }
  return result;
}

async function inspect(request: Request, access: Access, budget: number) {
  const { sdk, targets, signal, redact } = access;
  const threadId = request.externalThreadId!;
  const args = { threadId, signal };
  const thread = await sdk.threads.get(args);
  if (!visible(thread, targets) || thread.id !== threadId || (request.targetId && request.targetId !== thread.projectId)) {
    throw new Error("Thread unavailable");
  }
  const sections = new Set(request.sections ?? defaults);
  const environmentId = thread.environmentId;
  const details = { ...summary(thread, access), providerId: redact(thread.providerId),
    turnId: thread.status === "active" ? await currentTurn(sdk.threads, threadId, signal) : undefined };
  const result: Inspection = { kind: "inspect", thread: details };
  if (sections.has("interactions")) {
    const pending = (await sdk.threads.interactions.list(args)).filter(row => row.threadId === threadId && row.status === "pending");
    result.interactions = pending.map(row => sanitizeInteraction(row, redact));
    if (pending.length) {
      details.status = "waiting_for_input";
      details.turnId ??= pending[0].turnId ?? undefined;
    }
  }
  if (sections.has("output")) {
    const text = redact((await sdk.threads.output(args)).output ?? "");
    result.output = { text, truncated: false };
  }
  if (sections.has("outline")) {
    const { items } = await sdk.threads.conversationOutline(args);
    result.outline = items.map(item => ({ role: item.role, summary: redact(item.preview) }));
  }
  if (sections.has("timeline")) {
    const cursor = request.timelineCursor?.match(/^(\d+):(.+)$/);
    if (request.timelineCursor && !cursor) throw new Error("Invalid timeline cursor");
    const page = await sdk.threads.timeline({ ...args, segmentLimit: "25", includeNestedRows: "true",
      ...(cursor ? { beforeAnchorSeq: cursor[1], beforeAnchorId: cursor[2] } : {}) });
    const older = page.timelinePage.olderCursor;
    const items: Result[] = [];
    function addRows(rows: typeof page.rows) {
      for (const row of rows) {
        if (row.threadId !== threadId) continue;
        // Work rows include raw command approvals and forms. Only expose their type.
        items.push({ seq: row.sourceSeqStart, kind: row.kind,
          ...(row.kind === "conversation" ? { role: row.role, text: redact(row.text) } :
            row.kind === "work" ? { workKind: row.workKind } : {}) });
        if (row.kind === "turn" && row.children) addRows(row.children);
      }
    }
    addRows(page.rows);
    const cursorText = older ? `${older.anchorSeq}:${older.anchorId}` : undefined;
    result.timeline = { items, nextCursor: cursorText && cursorText.length <= 256 ? cursorText : undefined, truncated: !!older };
    if (older) result.truncated = true;
  }
  if (sections.has("queue")) {
    const queue = await sdk.threads.queuedMessages.list(args);
    result.queue = queue.filter(row => row.threadId === threadId).map(row => ({
      id: row.id, createdAt: row.createdAt, waitingOn: row.waitingOn?.kind,
      text: redact(row.content.flatMap(part => part.type === "text" && !part.visibility ? [part.text] : []).join("\n")),
    }));
  }
  if (sections.has("descendants")) {
    const tree = await sdk.threads.experimental_listDescendants({ threadIds: [threadId], includeArchived: true, signal });
    const ids = tree.threads.find(row => row.threadId === threadId)?.descendantIds ?? [];
    const threadIds = ids.slice(0, 100);
    if (ids.length > threadIds.length) result.truncated = true;
    const children = threadIds.length ? (await Promise.all([false, true].map(archived =>
      sdk.threads.list({ threadIds, archived, limit: 100, signal })))).flat() : [];
    result.descendants = children.filter(child => threadIds.includes(child.id) && visible(child, targets)).map(child => {
      const { externalThreadId, title, targetId, status, archived, updatedAt } = summary(child, access);
      return { externalThreadId, title, targetId, status, archived, updatedAt };
    });
  }
  if (sections.has("status") && environmentId) {
    const status = await sdk.environments.status({ environmentId, signal });
    if (status.outcome === "available") {
      const { branch, workingTree } = status.workspace;
      result.environmentStatus = { branch: branch.currentBranch ? redact(branch.currentBranch) : undefined,
        dirty: workingTree.hasUncommittedChanges, untrackedCount: workingTree.files.filter(f => f.status.startsWith("?")).length,
        summary: workingTree.state };
    } else result.environmentStatus = { summary: "Workspace status is unavailable." };
  }
  if (sections.has("diff") && environmentId) {
    const args = { environmentId, target: "uncommitted", signal } as const;
    const listing = await sdk.environments.diffFiles(args);
    if (listing.outcome === "available") {
      const diff: Result = { files: listing.files.map(f => ({
        path: redact(f.path), status: f.changeKind, additions: f.additions, deletions: f.deletions,
      })) };
      if (listing.truncated) result.truncated = true;
      const path = request.diffPath;
      if (path) {
        const entry = listing.files.find(file => file.path === path);
        if (!entry || entry.binary || entry.loadMode === "too_large" || /[\\\x00]|^[A-Za-z]:/.test(path) ||
            path.split("/").some(part => !part || part === ".." || part === ".")) throw new Error("Invalid diff path");
        const file = await sdk.environments.diffFile({ ...args, path, side: entry.changeKind === "deleted" ? "old" : "new" });
        if (file.path !== path || file.contentEncoding !== "utf8") throw new Error("File unavailable");
        // diffFile returns a full side, not a patch. Only publish changed lines.
        let patch = listing.initialPatches.find(p => p.path === path);
        if (!patch) {
          const extra = await sdk.environments.diffPatch({ environmentId, target: { type: "uncommitted" }, paths: [path], signal });
          if (extra.outcome === "available") patch = extra.patches.find(p => p.path === path);
        }
        if (!patch) throw new Error("Patch unavailable");
        diff.patch = { path: redact(path), content: redact(patch.patch), truncated: patch.truncated };
        if (patch.truncated) result.truncated = true;
      }
      result.diff = diff;
    }
  }
  if (sections.has("terminals")) {
    const { sessions } = await sdk.terminals.list({ scope: { kind: "thread", threadId }, signal });
    const terminals: Result[] = [];
    for (const session of sessions) {
      if (session.threadId !== threadId) continue;
      const terminal: Result = { id: session.id, title: redact(session.title), status: session.status };
      if (request.terminalId === session.id) {
        const output = await sdk.terminals.output({ terminalId: session.id, tailBytes: Math.min(16384, budget), signal });
        const tail = Buffer.concat(output.chunks.map(chunk => Buffer.from(chunk.dataBase64, "base64"))).toString();
        terminal.outputTail = redact(stripVTControlCharacters(tail));
        terminal.truncated = output.truncated;
        if (output.truncated) result.truncated = true;
      }
      terminals.push(terminal);
    }
    result.terminals = terminals;
  }
  if (sections.has("context") && sdk.threads.context) {
    const { usage } = await sdk.threads.context(args);
    result.context = { usage: usage && { estimated: usage.estimated, usedTokens: usage.usedTokens,
      modelContextWindow: usage.modelContextWindow } };
  }
  return fit(result, budget);
}

export async function liveRead(request: Request, source: Access) {
  const access: Access = { ...source, redact: text => source.redact(redactPrivateLinks(text)) };
  const budget = Math.min(request.maxBytes ?? 32768, 48000);
  const { signal } = access;
  signal.throwIfAborted();
  // Some hosts may not interrupt a stalled call even when given a signal.
  const deadline = Promise.withResolvers<never>();
  const abort = addAbortListener(signal, () => deadline.reject(signal.reason));
  try {
    const read = request.kind === "search" ? search(request, access, budget) : inspect(request, access, budget);
    const data = await Promise.race([read, deadline.promise]);
    signal.throwIfAborted();
    if (size(data) > budget) throw new Error("Read exceeded byte limit");
    return data;
  } finally {
    abort[Symbol.dispose]();
  }
}

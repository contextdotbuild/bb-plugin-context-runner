import { createHash } from "node:crypto";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { FULL_REPORT_LIMIT, httpsUrl, SAFE_THREAD_PARAM_RE, SUMMARY_LIMIT, targetLimit, type OpenThread, type Report } from "./protocol.ts";

const SUMMARY_TRUNCATION_MARKER = "\n\n[… earlier detail omitted …]\n\n";
const PR_URL_RE = /https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/[1-9]\d*(?=$|[\s)\]>,.!?#`"'])/gu;
const QUOTE_PREFIX_RE = /^(?: {0,3}> ?)+/u;
export const OPENING_REPLY_GUIDANCE = "Open your final reply with the verdict, recommendations, and any decisions needed.";
export const CLOSING_CHECK_GUIDANCE = "End your final reply with what you checked, where, and what you did not check.";
export const CLOSING_CHECK_PROMPT = `${OPENING_REPLY_GUIDANCE} ${CLOSING_CHECK_GUIDANCE}`;

export function appendReplyGuidance(text: string): string {
  const lower = text.toLowerCase();
  const hasOpening = lower.includes("open your final reply with the verdict, recommendations, and any decisions needed");
  const hasClosing = lower.includes("end your final reply with what you checked, where, and what you did not check");
  if (hasOpening && hasClosing) return text;
  const suffix = hasClosing ? OPENING_REPLY_GUIDANCE : hasOpening ? CLOSING_CHECK_GUIDANCE : CLOSING_CHECK_PROMPT;
  return `${text}\n\n${suffix}`;
}

type Sdk = BbPluginApi["sdk"];
type Project = Awaited<ReturnType<Sdk["projects"]["list"]>>[number];
export type Thread = Awaited<ReturnType<Sdk["threads"]["get"]>>;
export type Progress = Pick<Report, "status" | "summary" | "fullReport" | "question" | "turnId" | "turnStartedAt" | "archived" | "pendingInteraction" | "prUrl" | "prState" | "commitSha">;

export function fingerprint(...parts: unknown[]): string {
  return createHash("sha256").update(JSON.stringify(parts)).digest("hex");
}

export function isPrivateLink(value: string): boolean {
  const url = URL.parse(value);
  return !!url && /\.(?:ts\.net|local)\.?$/iu.test(url.hostname);
}

export function threadLinkBase(base: string | null): URL | undefined {
  const parsed = httpsUrl.safeParse(base);
  if (!parsed.success) return undefined;
  const url = new URL(parsed.data);
  url.search = "";
  return url;
}

export function threadUrl(base: string | null, id: string): string | undefined {
  if (!SAFE_THREAD_PARAM_RE.test(id)) return undefined;
  const url = threadLinkBase(base);
  if (!url) return undefined;
  url.search = new URLSearchParams({ thread: id }).toString();
  return httpsUrl.safeParse(url.href).data;
}

export function bounded(text: string, limit: number): string {
  return text.trim().slice(0, limit).replace(/[\uD800-\uDBFF]$/u, "");
}

/** Keep both opening context and closing verification details when a report exceeds the wire limit. */
export function boundSummary(text: string, limit = SUMMARY_LIMIT): string {
  const trimmed = text.trim();
  if (trimmed.length <= limit) return trimmed;
  if (limit <= SUMMARY_TRUNCATION_MARKER.length + 2) return bounded(trimmed, limit);
  const budget = limit - SUMMARY_TRUNCATION_MARKER.length;
  const headLength = Math.floor(budget * 0.4);
  const tailLength = budget - headLength;
  const head = trimmed.slice(0, headLength).replace(/[\uD800-\uDBFF]$/u, "").trimEnd();
  const tail = trimmed.slice(trimmed.length - tailLength).replace(/^[\uDC00-\uDFFF]/u, "").trimStart();
  return `${head}${SUMMARY_TRUNCATION_MARKER}${tail}`;
}

/** Full redacted reply for the coding document. Omit it when the summary already carries the whole reply. */
export function boundFullReport(text: string, limit = FULL_REPORT_LIMIT): string | undefined {
  const trimmed = text.trim();
  if (trimmed.length <= SUMMARY_LIMIT) return undefined;
  return boundSummary(trimmed, limit);
}

export function isObservingTaskStatus(status: Report["status"]): boolean {
  return status === "queued" || status === "running" || status === "idle" || status === "waiting_for_input" || status === "pr_opened";
}

export const FAILED_RECOVERY_WINDOW_MS = 24 * 60 * 60 * 1000;

/** A failed task stays recoverable only while its failure is known, owned by Context and recent. */
export function canRecoverFailure(
  task: { status: Report["status"]; failedAt: number | null; failedSeq: number | null }, now = Date.now(),
): boolean {
  return task.status === "failed" && task.failedAt !== null && task.failedSeq !== null &&
    now - task.failedAt < FAILED_RECOVERY_WINDOW_MS;
}

export function isAutomatedContinuationInitiator(initiator: string | undefined): boolean {
  return initiator === "agent" || initiator === "system";
}

function stripInlineCode(paragraph: string): string {
  const runs = Array.from(paragraph.matchAll(/`+/gu), match => {
    let slashes = 0;
    while (paragraph[match.index - 1 - slashes] === "\\") slashes += 1;
    return { start: match.index, len: match[0].length, escaped: slashes % 2 === 1 };
  });
  const nextSameLen = new Map<number, number | undefined>();
  const seen = new Map<number, number>();
  for (let i = runs.length - 1; i >= 0; i -= 1) {
    nextSameLen.set(i, seen.get(runs[i].len));
    seen.set(runs[i].len, i);
  }
  let out = "";
  let pos = 0;
  for (let r = 0; r < runs.length; r += 1) {
    const open = runs[r];
    if (open.escaped) continue;
    const closeIdx = nextSameLen.get(r);
    if (closeIdx === undefined) continue;
    const close = runs[closeIdx];
    out += paragraph.slice(pos, open.start) + " ";
    pos = close.start + close.len;
    r = closeIdx;
  }
  return out + paragraph.slice(pos);
}

function stripMarkdownCode(text: string): string {
  const out: string[] = [];
  let fence: { char: string; len: number; quoted: boolean; listIndent: number; maxIndent: number } | undefined;
  let canIndent = true;
  let listIndent = 0;
  for (const line of text.split("\n")) {
    if (fence) {
      const closeLine = fence.quoted ? line.replace(QUOTE_PREFIX_RE, "") : line;
      const closeTrimmed = closeLine.trimStart();
      const exitedQuote = fence.quoted && closeLine === line;
      const exitedList = Boolean(closeTrimmed) && closeLine.length - closeTrimmed.length < fence.listIndent;
      if (exitedQuote || exitedList) {
        fence = undefined;
      } else {
        const close = closeLine.match(/^( *)(`+|~+)\s*$/u);
        if (close && close[1].length <= fence.maxIndent && close[2][0] === fence.char && close[2].length >= fence.len) {
          fence = undefined;
        }
        continue;
      }
    }
    const isBlank = !line.trim();
    if (!isBlank && canIndent && listIndent === 0 && /^(?: {4}| {0,3}\t)/u.test(line)) {
      out.push("");
      continue;
    }
    canIndent = isBlank;
    const unquoted = line.replace(QUOTE_PREFIX_RE, "");
    const quoted = unquoted !== line;
    const listMatch = unquoted.match(/^( *(?:[-*+]|\d+[.)])\s+)/u);
    const leadingSpaces = unquoted.length - unquoted.trimStart().length;
    if (listMatch) {
      listIndent = listMatch[1].length;
    } else if (!isBlank && leadingSpaces < listIndent) {
      listIndent = 0;
    }
    const afterList = listMatch ? unquoted.slice(listMatch[1].length) : unquoted;
    const openMatch = afterList.match(/^( *)(`{3,}|~{3,})/u);
    const indent = (listMatch ? listMatch[1].length : 0) + (openMatch ? openMatch[1].length : 0);
    if (openMatch && indent <= listIndent + 3) {
      fence = { char: openMatch[2][0], len: openMatch[2].length, quoted, listIndent, maxIndent: listIndent + 3 };
      out.push("");
      continue;
    }
    out.push(line);
  }
  return out.join("\n").split("\n\n").map(stripInlineCode).join("\n\n").trim();
}

function prUrls(text: string) {
  return stripMarkdownCode(text).matchAll(PR_URL_RE);
}

export function hasPrUrl(text: string) {
  return !prUrls(text).next().done;
}

/** A mention can select an existing association, never create one or set its state. */
export function parsePrReference(text: string, knownPrUrls: readonly (string | null | undefined)[]) {
  if (!knownPrUrls.some(Boolean)) return;
  for (const [prUrl] of prUrls(text)) {
    if (knownPrUrls.includes(prUrl)) return prUrl;
  }
}

type LinkedPr = { url: string; commitSha?: string; state: NonNullable<Report["prState"]> };
type TrackedPr = { prUrl: string | null; prState: Report["prState"] | null; prStateVerified: 0 | 1;
  prSeq: number; prUnsent: 0 | 1 };

/** Only an owned environment can introduce a PR without a scoped reference.
 * A late turn can carry a summary but cannot replace the current PR or move its privacy cursor. */
export function resolvePullRequestState(
  tracked: TrackedPr, candidate: LinkedPr | undefined, text: string, ownsEnvironment: boolean, seq?: number,
) {
  const stale = seq !== undefined && seq < tracked.prSeq;
  const mentioned = parsePrReference(text, [tracked.prUrl, candidate?.url]);
  const url = stale ? tracked.prUrl : mentioned ?? (ownsEnvironment && candidate ? candidate.url : tracked.prUrl);
  if (!url) return;
  const linked = candidate?.url === url;
  const known = tracked.prStateVerified && tracked.prUrl === url ? tracked.prState : undefined;
  const state = linked && known !== "merged" ? candidate.state : known;
  if (!state) return;
  const changed = !tracked.prStateVerified || tracked.prUrl !== url || tracked.prState !== state || Boolean(tracked.prUnsent);
  return { url, state, changed, ...(linked && !stale && candidate.commitSha && { commitSha: candidate.commitSha }), advancesPrSeq: !stale && (changed || linked) };
}

export function openStatus(
  thread: Pick<Thread, "status"> & { hasPendingInteraction: boolean; activity?: { activeBackgroundAgentCount?: number } },
): OpenThread["status"] {
  if (thread.hasPendingInteraction) return "waiting_for_input";
  if (thread.status === "error") return "failed";
  if ((thread.activity?.activeBackgroundAgentCount ?? 0) > 0) return "running";
  if (thread.status === "idle") return "idle";
  return "running";
}

export function repoAllowlist(allowedRepos: string) {
  return allowedRepos.split(",").map(value => value.trim()).filter(Boolean);
}

export function projectTargets(projects: Project[], allow: readonly string[], verifiedRemoteProjects: ReadonlySet<string>) {
  return projects.filter(project => {
    if (project.kind !== "standard" || !project.sources.length) return false;
    return !allow.length || allow.includes(project.id) ||
      Boolean(project.gitRemoteUrl && allow.includes(project.gitRemoteUrl) && verifiedRemoteProjects.has(project.id));
  }).slice(0, targetLimit);
}

function isWebhookUrl(link: string): boolean {
  const url = URL.parse(link);
  if (!url) return false;
  const host = url.hostname.replace(/\.$/u, "");
  const path = url.pathname;
  if (/^hooks\.slack(?:-gov)?\.com$/u.test(host)) return /^\/(?:services|triggers)\//iu.test(path);
  if (/(?:^|\.)discord(?:app)?\.com$/u.test(host)) return /^\/api\/(?:v\d+\/)?webhooks\//iu.test(path);
  if (host === "hooks.zapier.com") return /^\/hooks\/catch\//iu.test(path);
  if (/(?:^|\.)(?:office(?:365)?|teams\.microsoft)\.com$/u.test(host)) {
    return /^\/(?:webhook(?:b2)?|incomingwebhook)\//iu.test(path);
  }
  if (/(?:^|\.)(?:logic\.azure|api\.powerplatform|api\.flow\.microsoft)\.com$/u.test(host)) {
    return /\/workflows\//iu.test(path);
  }
  return false;
}

// Remove the whole endpoint, including query signatures, before clipping can split the credential.
export function redactWebhookUrls(text: string): string {
  return text.replace(/https?:\/\/(?:(?!https?:\/\/)[^\s<>"'`|\p{Cc}\p{Pi}\p{Pf}])+(?<![).,!?;:\]}*…])/giu,
    link => isWebhookUrl(link) ? "[redacted webhook]" : link);
}

export function redactSecrets(text: string): string {
  return redactWebhookUrls(text)
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi, "[redacted]")
    .replace(/\bBearer[ \t]+[a-z0-9._~+/-]+=*/gi, "Bearer [redacted]")
    .replace(/\b(?:gh[pousr]_|github_pat_|sk-(?:proj-)?|xox[baprs]-|AKIA)[a-z0-9_-]{12,}/gi, "[redacted]")
    .replace(/(\b(?:[\w-]{0,80}[_-])?(?:token|password|passwd|secret|api[_-]?key|access[_-]?key|authorization|cookie)["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s,;]+)/gi, "$1[redacted]");
}

export function pollInterval(activeBurstUntil: number, active: boolean, now = Date.now()) {
  return now < activeBurstUntil ? 2_000 : active ? 5_000 : 15_000;
}

import { createHash } from "node:crypto";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { FULL_REPORT_LIMIT, httpsUrl, SAFE_THREAD_PARAM_RE, SUMMARY_LIMIT, targetLimit, type OpenThread, type Report } from "./protocol.ts";

const SUMMARY_TRUNCATION_MARKER = "\n\n[… earlier detail omitted …]\n\n";
const PR_URL_RE = /https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/[1-9]\d*(?=$|[\s)\]>,.!?#`"'])/gu;
const PR_ACTION_RE = /^\s*(?:i(?:['’]ve|\s+have)?\s+)?(opened|created|pushed|submitted|merged|closed|reopened)(?:\s+(?:(?:(?:the|a)\s+)?(?:draft\s+)?(?:pr|pull\s+request)(?:\s+#([1-9]\d*))?|#([1-9]\d*)))?(?:\s+at|\s*:)?\s*$/iu;
const PR_PRIOR_NEGATION_RE = /\b(?:not|never|none|without|cannot|would|could|should|if|unless)\b|n['’]t\b|\bno\s+one\b|\bno\s*$/iu;
const PR_TRAILING_QUESTION_RE = /\?(?!\w)/u;
const PR_TRAILING_CONDITIONAL_RE = /\b(?:if|unless)\b/iu;
const PR_NON_GITHUB_PAREN_RE = /[(,]\s*not\s+on\s+github\b/iu;
const PR_BASE_DIRECT_TERMINAL_RE = /^(?:i\s+)?[a-z]+(?:\s+the\s+pr:?)?\s*$/iu;
const PR_SIMPLE_INTO_BRANCH_RE = /^>?\)?\s+into\s+[\w./-]+\s*$/iu;
const PR_SIMPLE_CLOSE_REASON_RE = /^>?\)?\s+as\s+a\s+duplicate\s*$/iu;
const PR_TRAILING_END_RE = /\.(?!\S)|[!;]|\n\n|\n\s*(?:[-*+]|\d+[.)])\s/gu;
const PR_TRAILING_CLAUSE_SPLIT_RE = /\b(?:and|but)\s+(?:i|we|will|can|may|might|should|won['’]t)\b/iu;
const NON_CONDITIONAL_PAREN_RE = /\((?!\s*(?:(?:and|but)\s+)?(?:if|unless)\b)(?![^()\n]*\bonly\s+(?:if|unless)\b)[^()\n]*\)/giu;
const PR_FIXED_IN_RE = /^\s*fixed\s+in\s*$/iu;
const QUOTE_PREFIX_RE = /^(?: {0,3}> ?)+/u;
const LIST_MARKER_RE = /^(?:[-*+]|[*_]*\d+[*_]*[.)][*_]*)\s/u;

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
export type Progress = Pick<Report, "status" | "summary" | "fullReport" | "question" | "turnId" | "turnStartedAt" | "archived" | "pendingInteraction" | "prUrl" | "prState">;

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
    const inner = paragraph.slice(open.start + open.len, close.start).trim();
    const match = inner.match(PR_URL_RE);
    if (match) {
      out += paragraph.slice(pos, open.start);
      if (match[0] === inner) out += inner;
      pos = close.start + close.len;
    }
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

function normalizePrPrefix(raw: string): string {
  return raw
    .replace(/<$/u, "")
    .replace(/(:\s*)?\[([^\]\n]*)\]\($/u, (_full, colon: string | undefined, label: string, offset: number, str: string) => {
      const cleanLabel = label.replace(/`/gu, "");
      const before = str.slice(0, offset);
      const titleMatch = cleanLabel.match(/^((?:(?:the|a)\s+)?(?:pr|pull\s+request)(?:\s+#[1-9]\d*)?)\s*:/iu);
      const headLabel = titleMatch ? titleMatch[1] : cleanLabel;
      if (colon && /\b(?:pr|pull\s+request)\s*$/iu.test(before) && !PR_PRIOR_NEGATION_RE.test(headLabel)) return "";
      if (/\b(?:opened|created|pushed|submitted|fixed\s+in)\s+$/iu.test(before) && !PR_PRIOR_NEGATION_RE.test(headLabel)) return "";
      return colon ? ` ${headLabel}` : headLabel;
    })
    .replace(/\s\($/u, "");
}

export function parsePrReference(
  text: string,
  knownPrUrls?: readonly (string | null | undefined)[],
): { prUrl: string; prState: NonNullable<Report["prState"]>; explicit: boolean } | undefined {
  const prose = stripMarkdownCode(text);
  let fallbackUrl: string | undefined;
  for (const match of prose.matchAll(PR_URL_RE)) {
    const prUrl = match[0];
    if (prose === prUrl || prose === `<${prUrl}>`) return { prUrl, prState: "open", explicit: false };
    const urlEnd = match.index + prUrl.length;
    const windowStart = Math.max(0, match.index - 256);
    const rawPrefix = prose.slice(windowStart, match.index);
    const prefix = normalizePrPrefix(rawPrefix);
    const sentences = prefix.split(/(?<!^\s*[*_]*\d+[*_]*)\.(?!\s+[a-z])|[!?;]|\n\n/mu);
    const rawLines = sentences.at(-1)!.split("\n");
    const itemLines: string[] = [];
    let isListItem = false;
    let hasListBoundary = false;
    for (let i = rawLines.length - 1; i >= 0 && itemLines.length < 8; i -= 1) {
      const line = rawLines[i].trimStart();
      itemLines.unshift(line.replace(LIST_MARKER_RE, "").replace(/[*_]/gu, ""));
      if (LIST_MARKER_RE.test(line)) {
        isListItem = true;
        hasListBoundary = i > 0;
        break;
      }
    }
    if (windowStart === 0 || sentences.length > 1 || hasListBoundary) {
      for (const [i] of itemLines.entries()) {
        const phrase = itemLines.slice(i).join(" ");
        const actionMatch = phrase.match(PR_ACTION_RE);
        const action = actionMatch?.[1].toLowerCase();
        const isTerminal = action === "merged" || action === "closed" || action === "reopened";
        const isOpenAction = action === "opened" || action === "created" || action === "pushed" || action === "submitted";
        if (!isTerminal && !isOpenAction && !PR_FIXED_IN_RE.test(phrase)) continue;
        const mentionedNum = actionMatch?.[2] ?? actionMatch?.[3];
        if (mentionedNum && mentionedNum !== prUrl.slice(prUrl.lastIndexOf("/") + 1)) break;
        PR_TRAILING_END_RE.lastIndex = urlEnd;
        const endMatch = PR_TRAILING_END_RE.exec(prose);
        const trailingItem = prose.slice(urlEnd, endMatch ? endMatch.index : prose.length);
        const trailingClause = trailingItem.split(PR_TRAILING_CLAUSE_SPLIT_RE)[0];
        const trailingLineParts = trailingClause.split(/\n(?![a-z])/u)[0].split(NON_CONDITIONAL_PAREN_RE);
        const trailingClauseParts = trailingClause.split(NON_CONDITIONAL_PAREN_RE);
        const blockedByTrailing = trailingLineParts.some(part => PR_TRAILING_QUESTION_RE.test(part)) ||
          trailingClauseParts.some(part => PR_TRAILING_CONDITIONAL_RE.test(part));
        if (blockedByTrailing) break;
        if (isTerminal) {
          if (i === 0 && !trailingClauseParts.some(part => PR_TRAILING_QUESTION_RE.test(part)) &&
            !trailingClauseParts.some(part => /\b(?:not|never)\b|n['’]t\b/iu.test(part)) &&
            !PR_NON_GITHUB_PAREN_RE.test(trailingClause)) {
            const trailingAfterQuery = trailingItem.replace(/^\?[^\s)\]>,.!?#`"']*/u, "");
            const hasTrailingWords = /[a-z0-9]/iu.test(trailingAfterQuery);
            const isAllowedNonBaseTrailing =
              (action === "merged" && PR_SIMPLE_INTO_BRANCH_RE.test(trailingAfterQuery)) ||
              (action === "closed" && PR_SIMPLE_CLOSE_REASON_RE.test(trailingAfterQuery));
            if (
              isListItem ||
              (hasTrailingWords && (sentences.length > 1 || (!PR_BASE_DIRECT_TERMINAL_RE.test(rawPrefix) && !isAllowedNonBaseTrailing)))
            ) {
              fallbackUrl ??= prUrl;
              break;
            }
            const prState = action === "reopened" ? "open" : action;
            return { prUrl, prState, explicit: true };
          }
          break;
        }
        const prior = itemLines.slice(0, i).join(" ");
        const continuesSentence = /^[a-z]/u.test(phrase) && Boolean(prior);
        if (!continuesSentence && !PR_PRIOR_NEGATION_RE.test(prior)) {
          return { prUrl, prState: "open", explicit: false };
        }
        break;
      }
    }
    if (!fallbackUrl && knownPrUrls?.includes(prUrl)) fallbackUrl = prUrl;
  }
  if (fallbackUrl) return { prUrl: fallbackUrl, prState: "open", explicit: false };
  return undefined;
}

export function resolvePullRequestState(options: {
  prUrl: string;
  linked?: { url: string; state: NonNullable<Report["prState"]> };
  inferredState?: Report["prState"];
  inferredExplicit?: boolean;
  trackedUrl?: string | null;
  trackedState?: Report["prState"] | null;
}): NonNullable<Report["prState"]> {
  if (options.linked?.url === options.prUrl) return options.linked.state;
  const sameTracked = options.trackedUrl === options.prUrl && options.trackedState ? options.trackedState : undefined;
  if (sameTracked && !options.inferredExplicit) return sameTracked;
  return options.inferredState ?? sameTracked ?? "open";
}

export function idleProgress(
  lastAssistantText: string | null,
  status: "running" | "idle" | "done" = "idle",
  knownPrUrls?: readonly (string | null | undefined)[],
): Progress {
  const text = lastAssistantText?.trim() ?? "";
  const ref = parsePrReference(text, knownPrUrls);
  if (ref) {
    const summary = text === ref.prUrl ? undefined : boundSummary(text, SUMMARY_LIMIT);
    return summary ? { status: "pr_opened", prUrl: ref.prUrl, prState: ref.prState, summary } : { status: "pr_opened", prUrl: ref.prUrl, prState: ref.prState };
  }
  return text ? { status, summary: boundSummary(text, SUMMARY_LIMIT) } : { status };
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

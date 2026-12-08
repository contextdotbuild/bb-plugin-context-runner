import { createHash } from "node:crypto";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { httpsUrl, SUMMARY_LIMIT, type OpenThread, type Report } from "./protocol.ts";

const SUMMARY_TRUNCATION_MARKER = "\n\n[… earlier detail omitted …]\n\n";

type Sdk = BbPluginApi["sdk"];
type Project = Awaited<ReturnType<Sdk["projects"]["list"]>>[number];
export type Thread = Awaited<ReturnType<Sdk["threads"]["get"]>>;
export type Progress = Pick<Report, "status" | "summary" | "question" | "prUrl" | "prState">;

export function fingerprint(...parts: unknown[]): string {
  return createHash("sha256").update(JSON.stringify(parts)).digest("hex");
}

export function threadUrl(base: string | null, id: string): string | undefined {
  const parsed = httpsUrl.safeParse(base);
  if (!parsed.success) return undefined;
  const url = new URL(parsed.data);
  url.hash = "";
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

export function isObservingTaskStatus(status: Report["status"]): boolean {
  return status === "running" || status === "idle" || status === "waiting_for_input" || status === "pr_opened";
}

export function isAutomatedContinuationInitiator(initiator: string | undefined): boolean {
  return initiator === "agent" || initiator === "system";
}

export function idleProgress(lastAssistantText: string | null, completed = false): Progress {
  const text = lastAssistantText?.trim() ?? "";
  const prUrl = text.match(/https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/pull\/[1-9]\d*(?=$|[\s)\]>,.!?#`"'])/)?.[0];
  if (prUrl) {
    const heading = text.slice(0, text.indexOf(prUrl)).trim().toLowerCase().split(/\s+/);
    const verb = heading[0] === "i" ? 1 : 0;
    const object = heading.slice(verb + 1).join(" ");
    const action = heading[verb];
    const directReference = ["", "the pr", "the pr:"].includes(object);
    const prState = directReference && action === "merged" ? "merged"
      : directReference && action === "closed" ? "closed" : "open";
    const summary = text === prUrl ? undefined : boundSummary(text, SUMMARY_LIMIT);
    return summary ? { status: "pr_opened", prUrl, prState, summary } : { status: "pr_opened", prUrl, prState };
  }
  const status = completed ? "done" : "idle";
  return text ? { status, summary: boundSummary(text, SUMMARY_LIMIT) } : { status };
}

export function openStatus(thread: Pick<Thread, "status"> & { hasPendingInteraction: boolean }): OpenThread["status"] {
  if (thread.hasPendingInteraction) return "waiting_for_input";
  if (thread.status === "idle") return "idle";
  if (thread.status === "error") return "failed";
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
  }).slice(0, 100);
}

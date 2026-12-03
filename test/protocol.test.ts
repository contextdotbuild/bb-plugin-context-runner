import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { CODING_AGENT_CONTRACT_VERSION, gitHubPullRequestUrl, reportInput, syncInput, syncResult } from "../src/protocol.ts";

export const fixture = JSON.parse(readFileSync(new URL("./wire-v1.json", import.meta.url), "utf8"));

test("wire v1 validates and round-trips Context sync and reports", () => {
  assert.equal(CODING_AGENT_CONTRACT_VERSION, 1);
  assert.deepEqual(syncInput.parse(fixture.sync), fixture.sync);
  const { openThreads: _snapshot, ...policyOnly } = fixture.sync;
  assert.deepEqual(syncInput.parse({ ...policyOnly, claimLimit: 0 }), { ...policyOnly, claimLimit: 0 });
  assert.deepEqual(syncResult.parse(fixture.commands), fixture.commands);
  assert.deepEqual(reportInput.parse(fixture.report), fixture.report);
  assert.deepEqual(reportInput.parse(fixture.prReport), fixture.prReport);
  for (const status of ["queued", "running", "idle", "waiting_for_input", "pr_opened", "done", "failed", "cancelled"]) {
    assert.equal(reportInput.parse({ ...fixture.report, status }).status, status);
  }
  for (const prState of ["open", "draft", "merged", "closed"]) {
    assert.equal(reportInput.parse({ ...fixture.report, prState }).prState, prState);
  }
  assert.ok(reportInput.safeParse({ ...fixture.report, taskId: undefined }).success);
  assert.ok(reportInput.safeParse({ ...fixture.report, reportId: "ack-id" }).success);
  const { title, ...start } = fixture.commands.commands[0];
  assert.deepEqual(syncResult.parse({ ...fixture.commands, commands: [start] }).commands[0], start);
  for (const kind of ["message", "cancel"]) {
    const command = { ...start, kind, externalThreadId: "thr_existing" };
    assert.deepEqual(syncResult.parse({ ...fixture.commands, commands: [command] }).commands[0], command);
    assert.ok(!syncResult.safeParse({ ...fixture.commands, commands: [{ ...command, externalThreadId: undefined }] }).success);
  }
});

test("task-only progress needs a report ID and a task ID", () => {
  const progress = fixture.prReport;
  for (const reportId of [undefined, "", " ", 1, "x".repeat(257)]) {
    assert.ok(!reportInput.safeParse({ ...progress, reportId }).success);
  }
  assert.ok(reportInput.safeParse({ ...progress, reportId: "x".repeat(256) }).success);
  assert.ok(!reportInput.safeParse({ ...progress, taskId: undefined }).success);
});

test("start titles follow the Context title bounds", () => {
  const commands = (title: unknown) => ({ ...fixture.commands, commands: [{ ...fixture.commands.commands[0], title }] });
  const [start] = syncResult.parse(commands("  Approved title  ")).commands;
  assert.equal(start.kind, "start");
  assert.equal(start.title, "Approved title");
  assert.ok(syncResult.safeParse(commands("x".repeat(256))).success);
  for (const title of ["", " ", "x".repeat(257), 3]) {
    assert.ok(!syncResult.safeParse(commands(title)).success);
  }
});

test("rejects invalid versions, unsafe URLs, unrecognized fields and enum values", () => {
  assert.ok(!syncResult.safeParse({ ...fixture.commands, contractVersion: 2 }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, runnerKind: "cursor" }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, extra: true }).success);
  assert.ok(!reportInput.safeParse({ ...fixture.report, status: "completed" }).success);
  assert.ok(!reportInput.safeParse({ ...fixture.report, taskId: undefined, outboxId: undefined }).success);
  for (const externalThreadUrl of [
    "http://example.test", " https://example.test/", "https://account@example.test", "https://bad:port", "https://example.test/a path",
    "https://example.test/" + "x".repeat(2028), "https://example.test/\\path",
  ]) {
    assert.ok(!reportInput.safeParse({ ...fixture.report, externalThreadUrl }).success, externalThreadUrl);
  }
  assert.ok(reportInput.safeParse({ ...fixture.report, externalThreadUrl: "https://x.test/?thread=thr_1#turn" }).success);
  assert.ok(reportInput.safeParse({ ...fixture.report, externalThreadUrl: "https://x.test" }).success);
  assert.deepEqual(reportInput.parse({ ...fixture.report, taskId: " task-1 " }).taskId, "task-1");
  for (const externalThreadId of ["prefix_thr_1", "thr_1!"]) {
    assert.ok(!syncInput.safeParse({ ...fixture.sync, openThreads: [{ ...fixture.sync.openThreads[0], externalThreadId }] }).success);
  }
  for (const status of ["running", "idle", "waiting_for_input", "done", "failed"]) {
    assert.ok(syncInput.safeParse({ ...fixture.sync, openThreads: [{ ...fixture.sync.openThreads[0], status }] }).success);
  }
});

test("wire bounds include the exact maximums and enforce unique advertisements", () => {
  const commands = fixture.commands.commands[0];
  const workspaces = Array.from({ length: 100 }, (_, i) => ({ id: String(i), name: "n".repeat(256), description: "d".repeat(1000) }));
  const openThreads = Array.from({ length: 200 }, (_, i) => ({ ...fixture.sync.openThreads[0], externalThreadId: `thr_${i}` }));
  assert.ok(syncInput.safeParse({ ...fixture.sync, workspaces, openThreads, claimLimit: 20 }).success);
  assert.ok(syncInput.safeParse({ ...fixture.sync, workspaces: [], openThreads: [], claimLimit: 0 }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, workspaces: [...workspaces, { id: "101", name: "extra" }] }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, workspaces: [workspaces[0], workspaces[0]] }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, openThreads: [...openThreads, { ...openThreads[0], externalThreadId: "thr_extra" }] }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, openThreads: [openThreads[0], openThreads[0]] }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, claimLimit: 21 }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, claimLimit: -1 }).success);
  assert.ok(syncResult.safeParse({ ...fixture.commands, commands: Array(20).fill({ ...commands, text: "x".repeat(8000) }) }).success);
  assert.ok(!syncResult.safeParse({ ...fixture.commands, commands: Array(21).fill(commands) }).success);
  assert.ok(!syncResult.safeParse({ ...fixture.commands, commands: [{ ...commands, text: "x".repeat(8001) }] }).success);
  assert.ok(reportInput.safeParse({ ...fixture.report, summary: "s".repeat(4000), question: "q".repeat(2000) }).success);
  assert.ok(!reportInput.safeParse({ ...fixture.report, summary: "s".repeat(4001) }).success);
  assert.ok(!reportInput.safeParse({ ...fixture.report, question: "q".repeat(2001) }).success);
  assert.ok(!reportInput.safeParse({ ...fixture.report, summary: " " }).success);
});

test("extended sync carries immutable targets and a bounded searchable thread page", () => {
  const row = { ...fixture.sync.openThreads[0], status: "idle", targetId: "proj_a" };
  const page = { id: "directory-1", threads: [row], nextOffset: 75 };
  const request = { id: page.id, query: "Context Mobile", offset: 50 };
  const sync = { ...fixture.sync, openThreads: [row], threadDirectoryPage: page };
  const result = { ...fixture.commands, disabledTargetIds: ["proj_b"], threadDirectoryRequest: request };
  assert.deepEqual(syncInput.parse(sync), sync);
  assert.deepEqual(syncResult.parse(result), result);
  for (const offset of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    assert.ok(!syncResult.safeParse({ ...result, threadDirectoryRequest: { ...request, offset } }).success);
  }
  assert.ok(!syncResult.safeParse({ ...result, disabledTargetIds: [" "] }).success);
  assert.ok(!syncInput.safeParse({ ...sync, threadDirectoryPage: { ...page, threads: [row, row] } }).success);
  assert.ok(!syncInput.safeParse({ ...sync, threadDirectoryPage: { ...page, threads: Array.from({ length: 51 }, (_, i) =>
    ({ ...row, externalThreadId: `thr_${i}` })) } }).success);
});

test("only a failed claimed start can omit the thread ID", () => {
  const { externalThreadId, externalThreadUrl, ...fields } = fixture.report;
  const report = { ...fields, status: "failed", summary: "The workspace is unavailable." };
  assert.deepEqual(reportInput.parse(report), report);
  for (const invalid of [{ outboxId: undefined }, { status: "idle" }, { summary: undefined }, { externalThreadUrl },
    { prUrl: "https://github.com/example/repo/pull/1" }, { prState: "open" }, { question: "Retry?" }]) {
    assert.ok(!reportInput.safeParse({ ...report, ...invalid }).success);
  }
});

test("only accepts exact GitHub pull request URLs for host lookup", () => {
  assert.equal(gitHubPullRequestUrl.parse("https://github.com/example/project/pull/42"), "https://github.com/example/project/pull/42");
  for (const url of ["https://github.com.example.test/example/project/pull/42", "https://github.com/example/project/pull/42/files",
    "http://github.com/example/project/pull/42", "https://github.com/example/project/pull/0"]) {
    assert.ok(!gitHubPullRequestUrl.safeParse(url).success, url);
  }
});

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { CODING_AGENT_CONTRACT_VERSION, FULL_REPORT_LIMIT, gitHubPullRequestUrl, parseClaimedSync, reportInput, syncInput, syncResult } from "../src/protocol.ts";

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

test("thread links in v1 sync and reports accept only credential-free HTTPS on a tailnet", () => {
  for (const [base, accepted] of [
    ["https://bb.team.ts.net", true],
    ["http://bb.team.ts.net", false],
    ["https://name@bb.team.ts.net", false],
    ["https://name:pass@bb.team.ts.net", false],
  ] as const) {
    const url = base + "/?thread=thr_existing";
    const openThreads = [{ ...fixture.sync.openThreads[0], url }];
    assert.equal(syncInput.safeParse({ ...fixture.sync, openThreads }).success, accepted);
    assert.equal(reportInput.safeParse({ ...fixture.report, externalThreadUrl: url }).success, accepted);
  }
});

test("run options with base branches round-trip only on start commands and are bounded on sync", () => {
  const options = { providerId: "custom-provider", model: "vendor/model@v1", reasoningLevel: "xhigh", baseBranch: "release/v1.2" };
  const start = fixture.commands.commands[0];
  const input = (options: unknown) => ({ ...fixture.commands, commands: [{ ...start, options }] });
  assert.deepEqual(syncResult.parse(input(options)).commands[0], { ...start, options });
  assert.deepEqual(syncResult.parse(input({})).commands[0], { ...start, options: {} });
  for (const [key, value] of Object.entries(options)) {
    const partial = { [key]: value };
    assert.deepEqual(syncResult.parse(input(partial)).commands[0], { ...start, options: partial });
  }
  for (const kind of ["message", "cancel"]) {
    const { title: _title, ...fields } = start;
    const followUp = { ...fields, kind, externalThreadId: "thr_existing" };
    assert.ok(!syncResult.safeParse({ ...fixture.commands, commands: [{ ...followUp, options }] }).success);
    assert.deepEqual(parseClaimedSync({ ...fixture.commands, commands: [{ ...followUp, options }] })?.commands[0],
      { ...followUp, optionRefusal: "Context returned invalid options for this thread command." });
  }

  const model = { id: options.model, providerId: options.providerId, name: "Vendor model",
    reasoningLevels: ["low", "high", "xhigh"], defaultReasoningLevel: "high" };
  const runOptions = { models: [model], supportsModel: true, supportsProviderId: true, supportsReasoningLevel: true, supportsBaseBranch: true };
  assert.deepEqual(syncInput.parse({ ...fixture.sync, runOptions }).runOptions, runOptions);
  assert.ok(syncInput.safeParse({ ...fixture.sync, runOptions: { supportsBaseBranch: false } }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, runOptions: { models: Array(101).fill(model) } }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, runOptions: { models: [{ ...model, name: "x".repeat(121) }] } }).success);
  assert.ok(!syncInput.safeParse({ ...fixture.sync, runOptions: { models: [{ ...model, reasoningLevels: ["bad effort"] }] } }).success);
});

test("claimed start run options refuse malformed IDs, reasoning levels and unsafe branch refs", () => {
  const input = (options: unknown) => ({ ...fixture.commands, commands: [{ ...fixture.commands.commands[0], options }] });
  assert.ok(syncResult.safeParse(input({ providerId: "p".repeat(120), model: "m".repeat(120), baseBranch: "b".repeat(256) })).success);
  for (const options of [null, [], "model", { configuration: "unknown" }]) {
    assert.ok(!syncResult.safeParse(input(options)).success);
  }
  for (const field of ["providerId", "model"]) {
    for (const value of ["", "x".repeat(121), "foo bar", "foo\n", "foo;pwd", 5, null]) {
      assert.ok(!syncResult.safeParse(input({ [field]: value })).success);
    }
  }
  for (const reasoningLevel of ["low", "medium", "high", "xhigh", "max", "High", "pro:v2"]) {
    assert.ok(syncResult.safeParse(input({ reasoningLevel })).success);
  }
  for (const reasoningLevel of ["bad effort", "a".repeat(41), "", null]) {
    assert.ok(!syncResult.safeParse(input({ reasoningLevel })).success);
  }
  for (const baseBranch of ["", "-main", "HEAD", "v1..v2", "/main", "main/", ".hidden", "foo/.hidden",
    "foo//bar", "foo.lock/bar", "main.", "foo bar", "foo\n", "foo;pwd", "foo$bar",
    "foo|bar", "foo&bar", "foo^", "foo~1", "foo@{1}", "foo\\bar", "x".repeat(257), null]) {
    assert.ok(!syncResult.safeParse(input({ baseBranch })).success);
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
  for (const suffix of ["#", "#turn", "?thread=thr_1#turn", "?thread=thr_a+b", "?thread=thr_a%2Bb", "?thread=",
    "?thread=thr_1&thread=thr_2", "?thread=thr_" + "a".repeat(121)]) {
    const url = "https://x.test/" + suffix;
    const openThreads = [{ ...fixture.sync.openThreads[0], url }];
    assert.equal(syncInput.safeParse({ ...fixture.sync, openThreads }).success, false, url);
    assert.equal(reportInput.safeParse({ ...fixture.report, externalThreadUrl: url }).success, false, url);
  }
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
  assert.ok(reportInput.safeParse({ ...fixture.report, summary: "s".repeat(7500), question: "q".repeat(2000) }).success);
  assert.equal(reportInput.parse({ ...fixture.report, fullReport: `  ${"f".repeat(20)}  ` }).fullReport, "f".repeat(20));
  assert.ok(reportInput.safeParse({ ...fixture.report, fullReport: "f".repeat(FULL_REPORT_LIMIT) }).success);
  assert.ok(!reportInput.safeParse({ ...fixture.report, fullReport: "f".repeat(FULL_REPORT_LIMIT + 1) }).success);
  assert.ok(!reportInput.safeParse({ ...fixture.report, fullReport: " " }).success);
  assert.ok(!reportInput.safeParse({ ...fixture.report, fullReport: "" }).success);
  assert.ok(!reportInput.safeParse({ ...fixture.report, summary: "s".repeat(7501) }).success);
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

test("failed claimed starts can omit the thread ID", () => {
  const { externalThreadId, externalThreadUrl, ...fields } = fixture.report;
  const report = { ...fields, status: "failed", summary: "The workspace is unavailable." };
  assert.deepEqual(reportInput.parse(report), report);
  for (const invalid of [{ outboxId: undefined }, { status: "idle" }, { summary: undefined }, { externalThreadUrl },
    { prUrl: "https://github.com/example/repo/pull/1" }, { prState: "open" }, { question: "Retry?" }]) {
    assert.ok(!reportInput.safeParse({ ...report, ...invalid }).success);
  }
});

test("only accepts exact GitHub pull request URLs for host lookup", () => {
  for (const number of [7, 42, 123]) {
    const url = `https://github.com/example/project/pull/${number}`;
    assert.equal(gitHubPullRequestUrl.parse(url), url);
  }
  for (const url of ["https://github.com.example.test/example/project/pull/42", "https://github.com/example/project/pull/42/files",
    "http://github.com/example/project/pull/42", "https://github.com/example/project/pull/0",
    "https://example.test/https://github.com/example/project/pull/42"]) {
    assert.ok(!gitHubPullRequestUrl.safeParse(url).success, url);
  }
});

test("parseClaimedSync preserves valid commands and maps invalid start option fields to specific refusals", () => {
  const baseCommand = fixture.commands.commands[0];
  const valid = parseClaimedSync(fixture.commands);
  assert.ok(valid);
  assert.equal(valid.commands.length, 1);

  assert.equal(parseClaimedSync({ not: "a sync response" }), undefined);
  for (const bad of ["bad", null, { kind: "unknown" }]) {
    assert.deepEqual(parseClaimedSync({ ...fixture.commands, commands: [bad, baseCommand] })?.commands, [baseCommand]);
  }
  let reads = 0;
  const shifting = Object.defineProperty({ ...baseCommand, options: { model: " " } }, "taskId", {
    enumerable: true,
    get() { return ++reads === 1 ? baseCommand.taskId : ""; },
  });
  assert.equal(parseClaimedSync({ ...fixture.commands, commands: [shifting] })?.commands.length, 0);

  const { title: _title, ...followUpBase } = baseCommand;
  const cases: Array<[Record<string, unknown>, string]> = [
    [{ ...followUpBase, kind: "message", externalThreadId: "thr_1", options: { model: "bad model" } }, "Context returned invalid options for this thread command."],
    [{ ...baseCommand, options: { baseBranch: "bad branch name" } }, "Context returned an invalid coding base branch."],
    [{ ...baseCommand, options: { model: " " } }, "Context returned an invalid coding model."],
    [{ ...baseCommand, options: { providerId: " " } }, "Context returned an invalid coding provider."],
    [{ ...baseCommand, options: { reasoningLevel: "bad effort" } }, "Context returned an unsupported coding reasoning level."],
    [{ ...baseCommand, options: { unknownKey: "x" } }, "Context returned an unknown coding start option."],
    [{ ...baseCommand, options: "not-an-object" }, "Coding start options must be an object."],
  ];
  for (const [cmd, expected] of cases) {
    const parsed = parseClaimedSync({ ...fixture.commands, commands: [cmd] });
    assert.ok(parsed);
    assert.equal(parsed.commands[0]?.optionRefusal, expected);
  }
});

test("Wave 1 remains v1 and validates structured reports, bounded reads and answers", () => {
  const { sync, commands, report } = fixture.v14;
  assert.deepEqual(syncInput.parse({ ...fixture.sync, ...sync }), { ...fixture.sync, ...sync });
  assert.deepEqual(syncResult.parse(commands), commands);
  assert.deepEqual(reportInput.parse(report), report);
  assert.equal(reportInput.safeParse({ ...report, status: "idle" }).success, false);
  assert.equal(reportInput.safeParse({ ...report, pendingInteraction: { ...report.pendingInteraction, kind: "approval" } }).success, false);
  for (const ability of ["read_only", "sandbox"]) {
    assert.equal(syncInput.safeParse({ ...fixture.sync, abilities: [ability] }).success, false);
  }
  const plan = { ...commands.commands[0], interactionResponse: { kind: "plan_confirmation", decision: "reject" } };
  assert.deepEqual(syncResult.parse({ ...commands, commands: [plan] }).commands, [plan]);
  const withNote = { ...plan, interactionResponse: { ...plan.interactionResponse, note: "Revise" } };
  assert.equal(syncResult.safeParse({ ...commands, commands: [withNote] }).success, false);
  const [question] = report.pendingInteraction.questions;
  for (const allowFreeText of [true, false, undefined, "yes"]) {
    const pendingInteraction = { ...report.pendingInteraction, questions: [{ ...question, allowFreeText }] };
    assert.equal(reportInput.safeParse({ ...report, pendingInteraction }).success, allowFreeText !== "yes");
  }
  for (const maxBytes of [0, 1023, 48001]) {
    assert.equal(syncResult.safeParse({ ...commands, readRequests: [{ ...commands.readRequests[0], maxBytes }] }).success, false);
  }
});

test("malformed reads, options and future command kinds never drop leased siblings", () => {
  const { commands: [answer], readRequests: [search, inspect] } = fixture.v14.commands;
  const [start] = fixture.commands.commands;
  const decoded = parseClaimedSync({ ...fixture.commands, commands: [
    start, { ...answer, kind: "future", outboxId: "unknown" }, null, answer,
    { ...answer, outboxId: "invalid", interactionResponse: {} }, { ...start, options: { model: " " } },
  ], readRequests: [null, search, { ...inspect, sections: ["future"] }, inspect] })!;
  assert.deepEqual(decoded.readRequests, [search, inspect]);
  assert.deepEqual(decoded.commands.slice(0, 2), [start, answer]);
  assert.match(decoded.commands[2].optionRefusal!, /invalid coding model/);
  assert.deepEqual(decoded.invalidCommands.map(c => [c.outboxId, c.taskId, c.externalThreadId]), [
    ["unknown", answer.taskId, answer.externalThreadId], ["invalid", answer.taskId, answer.externalThreadId],
  ]);
  assert.deepEqual(parseClaimedSync({ ...fixture.commands, readRequests: "bad" })?.commands, [start]);
});

test("Wave 2 adds bounded claim-only polling, settings receipts and model metadata to v1", () => {
  const claim = { contractVersion: 1, runnerName: "BB", runnerKind: "bb", claimLimit: 10, claimOnly: true, waitMs: 15_000 };
  assert.deepEqual(syncInput.parse(claim), claim);
  for (const patch of [{ claimOnly: false }, { workspaces: [] }, { runOptions: {} }, { openThreads: [] }, { waitMs: -1 },
    { waitMs: 20_001 }, { waitMs: 1.5 }]) assert.equal(syncInput.safeParse({ ...claim, ...patch }).success, false);
  const ack = { contractVersion: 1, outboxId: "config", status: "done", summary: "Saved" };
  assert.deepEqual(reportInput.parse(ack), ack);
  assert.equal(reportInput.safeParse({ ...fixture.report, archived: false, turnStartedAt: 0 }).success, true);
  assert.equal(reportInput.safeParse({ ...fixture.report, turnStartedAt: -1 }).success, false);
  const model = { id: "m", reasoningLevels: ["max"], serviceTiers: ["fast"] };
  const valid = (runOptions: unknown) => syncInput.safeParse({ ...fixture.sync, runOptions }).success;
  assert.ok(valid({ models: Array(100).fill(model) }));
  for (const patch of [{ reasoningLevels: Array(13).fill("max") }, { serviceTiers: Array(9).fill("fast") },
    { sessionOptions: Array(13).fill({ id: "id", kind: "boolean" }) },
    { sessionOptions: [{ id: "id", kind: "select", values: Array(17).fill("a") }] }]) {
    assert.ok(!valid({ models: [{ ...model, ...patch }] }));
  }
});

test("invalid settings, controls, and fork options never consume valid sibling commands", () => {
  const base = fixture.commands.commands[0];
  const control = { ...base, kind: "control", externalThreadId: "thr_existing", action: "archive" };
  const settings = { ...base, taskId: undefined, kind: "update_settings", settings: { priorityChain: null } };
  const commands = [control, { ...control, action: "queue_edit" }, { ...control, action: "other" },
    { ...settings, settings: { allowedRepos: "" } }, settings, { ...base, options: { forkFrom: { externalThreadId: "../" } } },
    { ...base, options: { sessionOptions: Object.fromEntries(Array.from({ length: 13 }, (_, i) => [i, true])) } }, base];
  const parsed = parseClaimedSync({ ...fixture.commands, commands })!;
  assert.deepEqual(parsed.commands.filter(c => !c.optionRefusal).map(c => c.kind), ["control", "update_settings", "start"]);
  assert.equal(parsed.commands.filter(c => c.optionRefusal).length, 2);
  assert.equal(parsed.invalidCommands.length, 3);
});

test("workspace capabilities are bounded, unique and exclude checkout details", () => {
  const accepts = (workspace: object) => syncInput.safeParse({ ...fixture.sync,
    workspaces: [{ ...fixture.sync.workspaces[0], workspace }] }).success;
  const sources = Array.from({ length: 32 }, (_, i) => ({ hostId: "host_" + i, git: i ? Boolean(i % 2) : "unknown" }));
  const metadata = { kind: "standard", defaultHostId: "host_0", sources };
  assert.ok(accepts(metadata));
  assert.ok(accepts({ kind: "personal" }));
  for (const extra of [{ kind: "other" }, { defaultHostId: "" }, { gitRemoteUrl: "https://example.test" },
    { sources: [...sources, { hostId: "extra", git: true }] }, { sources: [sources[0], sources[0]] },
    { sources: [{ ...sources[0], path: "/private" }] }, { sources: [{ ...sources[0], git: "yes" }] }]) {
    assert.equal(accepts({ ...metadata, ...extra }), false);
  }
});

test("only failed start acknowledgements accept the five start failure codes", () => {
  const failure = { contractVersion: 1, outboxId: "out", taskId: "task", status: "failed", summary: "Could not start." };
  for (const startFailureCode of ["worktree_requires_git", "branch_requires_git", "invalid_host", "invalid_workspace", "invalid_run_option"]) {
    const report = { ...failure, startFailureCode };
    assert.deepEqual(reportInput.parse(report), report);
    assert.ok(!reportInput.safeParse({ ...report, status: "done" }).success);
    assert.ok(!reportInput.safeParse({ ...report, externalThreadId: "thr_test" }).success);
  }
  assert.ok(!reportInput.safeParse({ ...failure, startFailureCode: "raw_failure" }).success);
});

test("delegation requires a consistent identity and cannot come from session settings", () => {
  const start = fixture.commands.commands[0];
  const parse = (fields: object) => parseClaimedSync({ ...fixture.commands, commands: [{ ...start, ...fields }] })!;
  for (const fields of [{ authority: "teammate" }, { grantRevision: 7 }, { softwareTargetId: "target" },
    { initiatorUserId: "--authority" }, { softwareGrantUserId: "u", softwareGrantRevision: 2 },
    { softwareTargetId: "target", softwareGrantUserId: "u", softwareGrantRevision: 1.5 }]) {
    assert.equal(parse(fields).invalidCommands.length, 1);
  }
  for (const key of ["authority", "BO_CHECK_AUTHORITY", "timiSaysRun"]) {
    const result = parse({ options: { sessionOptions: { [key]: "founder" } } });
    assert.ok(result.commands[0].optionRefusal);
    assert.ok(!("options" in result.commands[0]));
  }
});

test("only matching report modes and full commit IDs pass wire validation", () => {
  for (const [status, mode] of Object.entries({
    queued: "progress", running: "progress", idle: "progress", pr_opened: "progress", waiting_for_input: "needs_input",
    done: "terminal", cancelled: "terminal", failed: "terminal",
  })) {
    const report = { ...fixture.report, status, reportMode: mode, eventKind: mode };
    assert.ok(reportInput.safeParse(report).success);
    assert.ok(!reportInput.safeParse({ ...report, eventKind: mode === "terminal" ? "progress" : "terminal" }).success);
  }
  assert.ok(!reportInput.safeParse({ ...fixture.prReport, commitSha: "unknown" }).success);
});

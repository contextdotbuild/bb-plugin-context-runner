import assert from "node:assert/strict";
import test from "node:test";
import { canRecoverFailure, FAILED_RECOVERY_WINDOW_MS, appendReplyGuidance, bounded, boundFullReport, boundSummary, CLOSING_CHECK_GUIDANCE, CLOSING_CHECK_PROMPT, fingerprint, isAutomatedContinuationInitiator, isObservingTaskStatus, OPENING_REPLY_GUIDANCE, pollInterval, redactSecrets, openStatus, parsePrReference, projectTargets, repoAllowlist, resolvePullRequestState, threadUrl } from "../src/policy.ts";
import { FULL_REPORT_LIMIT, SUMMARY_LIMIT } from "../src/protocol.ts";

test("observes running or idle tasks, pending input and opened pull requests", () => {
  for (const status of ["queued", "running", "idle", "waiting_for_input", "pr_opened"] as const) assert.equal(isObservingTaskStatus(status), true);
  for (const status of ["done", "failed", "cancelled"] as const) {
    assert.equal(isObservingTaskStatus(status), false);
  }
});

test("observation fingerprints are stable and preserve field boundaries", () => {
  assert.equal(fingerprint("a", "b"), "0473ef2dc0d324ab659d3580c1134e9d812035905c4781fdd6d529b0c6860e13");
  assert.notEqual(fingerprint("a", "bc"), fingerprint("ab", "c"));
});

test("only builds credential-free HTTPS thread links with a safe thread parameter and no fragment", () => {
  assert.equal(threadUrl("https://bb.team.ts.net", "thr_1"), "https://bb.team.ts.net/?thread=thr_1");
  const base = "https://example.getbb.app/space";
  const longest = "thr_" + "a".repeat(120);
  assert.equal(threadUrl(base + "?stale=1", longest), base + "?thread=" + longest);
  assert.equal(threadUrl(base + "?thread=thr_old", "thr_A-b_1"), base + "?thread=thr_A-b_1");
  for (const id of ["thr_a+b", "thr_a b", "thr_", "other", longest + "x"]) {
    assert.equal(threadUrl(base, id), undefined, id);
  }
  for (const suffix of ["#", "?stale=1#fragment", "?thread=thr_a+b", "?thread=thr_a%2Bb"]) {
    assert.equal(threadUrl(base + suffix, "thr_1"), undefined, suffix);
  }
  for (const url of [null, "", "http://example.test", "https://me@example.test", "https://bad:port"]) assert.equal(threadUrl(url, "thr_1"), undefined);
  assert.equal(threadUrl("https://example.test/" + "a".repeat(2010), "thr_abcdefghijklmno"), undefined);
});

test("bounds summaries without splitting a surrogate pair", () => {
  assert.equal(bounded("  abc  ", 2), "ab");
  assert.equal(bounded("ab😀 ", 3), "ab");
  assert.equal(bounded("ab😀 ", 4), "ab😀");
  assert.equal(bounded("a\uD800b", 3), "a\uD800b");
  const longReport = `HEAD_START_${"a".repeat(5000)}_MID_${"b".repeat(5000)}_STAGING_WALK_PASSED`;
  const boundedLong = boundSummary(longReport, SUMMARY_LIMIT);
  assert.ok(boundedLong.length <= SUMMARY_LIMIT);
  assert.ok(boundedLong.startsWith("HEAD_START_"));
  assert.ok(boundedLong.includes("[… earlier detail omitted …]"));
  assert.ok(boundedLong.endsWith("_STAGING_WALK_PASSED"));
  assert.equal(boundFullReport("  hello  "), undefined);
  assert.equal(boundFullReport(`  ${"s".repeat(SUMMARY_LIMIT)}  `), undefined);
  assert.equal(boundFullReport("a".repeat(SUMMARY_LIMIT + 1)), "a".repeat(SUMMARY_LIMIT + 1));
  assert.equal(boundFullReport(`  ${"a".repeat(SUMMARY_LIMIT + 1)}  `), "a".repeat(SUMMARY_LIMIT + 1));
  const exactFull = "h".repeat(FULL_REPORT_LIMIT);
  assert.equal(boundFullReport(exactFull), exactFull);
  const overFull = `HEAD_${"m".repeat(FULL_REPORT_LIMIT)}_TAIL`;
  const boundedFull = boundFullReport(overFull);
  assert.ok(boundedFull);
  assert.ok(boundedFull.length <= FULL_REPORT_LIMIT);
  assert.ok(boundedFull.startsWith("HEAD_"));
  assert.ok(boundedFull.endsWith("_TAIL"));
  assert.ok(boundedFull.includes("[… earlier detail omitted …]"));
  const custom = boundFullReport("c".repeat(8_000), 7_600);
  assert.ok(custom && custom.length <= 7_600 && custom.includes("[… earlier detail omitted …]"));
  assert.equal(boundFullReport("a".repeat(100), 50), undefined);
  assert.equal(boundSummary("  hello  ", 10), "hello");
  assert.equal(boundSummary("a".repeat(60), 34), "a".repeat(34));
  assert.ok(boundSummary("a".repeat(60), 35).includes("[… earlier detail omitted …]"));
  // Marker length is 32; for limit 100, budget=68, headLength=27, tailLength=41.
  // Place an intact emoji inside head (index 0..1), a trailing space + split emoji at head boundary (index 25..27),
  // and a split emoji + leading space + intact emoji at tail boundary (length-42..length-39).
  const headPart = `😀${"a".repeat(23)} 😀`;
  const tailPart = `😀 ${"z".repeat(37)}😀`;
  const exactEmojiCut = boundSummary(`${headPart}${"b".repeat(80)}${tailPart}`, 100);
  assert.equal(exactEmojiCut, `😀${"a".repeat(23)}\n\n[… earlier detail omitted …]\n\n${"z".repeat(37)}😀`);
  const midLone = boundSummary(`a\uD800${"b".repeat(120)}\uDC00z`, 100);
  assert.ok(midLone.startsWith("a\uD800") && midLone.endsWith("\uDC00z"));
});

test("automated continuation initiators are explicit", () => {
  assert.equal(isAutomatedContinuationInitiator("system"), true);
  assert.equal(isAutomatedContinuationInitiator("agent"), true);
  assert.equal(isAutomatedContinuationInitiator("user"), false);
  assert.equal(isAutomatedContinuationInitiator(undefined), false);
});

test("PR mentions select only a known URL outside Markdown code and never supply state", () => {
  const url = "https://github.com/owner-org/repo.with_underscore/pull/123";
  const other = "https://github.com/example/test/pull/456";
  for (const text of [url, `<${url}>`, `Merged ${url}`, `I did not open ${url}`, `Closed [PR](${url}).`, `Reopened ${url}`]) {
    assert.equal(parsePrReference(text, [null, other]), undefined);
    assert.equal(parsePrReference(text, [url]), url);
  }
  assert.equal(parsePrReference(`${other} and ${url}`, [url]), url);
  for (const text of ["`" + url + "`", "See ``code " + url + "``", "```\n" + url + "\n```",
    "> ~~~\n> " + url + "\n> ~~~", "    " + url, "- ```\n  " + url + "\n  ```", url + "x", url + "/files"]) {
    assert.equal(parsePrReference(text, [url]), undefined, text);
  }
});

test("only matching provider data or verified history supplies PR state and moves the privacy cursor", () => {
  const url = "https://github.com/example/test/pull/123";
  const other = "https://github.com/example/test/pull/456";
  const tracked = { prUrl: url, prState: "merged", prStateVerified: 0, prUnsent: 0, prSeq: 20 } as const;
  assert.equal(resolvePullRequestState(tracked, undefined, `Merged ${url}`, true), undefined);
  assert.equal(resolvePullRequestState(tracked, { url: other, state: "merged" }, "", false), undefined);
  const verified = { ...tracked, prStateVerified: 1 } as const;
  assert.deepEqual(resolvePullRequestState(verified, undefined, `Reopened ${url}`, true, 21),
    { url, state: "merged", changed: false, advancesPrSeq: false });
  assert.deepEqual(resolvePullRequestState(verified, { url: other, state: "closed" }, other, true, 19),
    { url, state: "merged", changed: false, advancesPrSeq: false });
  assert.deepEqual(resolvePullRequestState(tracked, { url, state: "open" }, `Closed ${url}`, true, 21),
    { url, state: "open", changed: true, advancesPrSeq: true });
  assert.deepEqual(resolvePullRequestState(verified, { url, state: "merged" }, "", true, 21),
    { url, state: "merged", changed: false, advancesPrSeq: true });
});

test("appends head+tail reply guidance without duplicating existing instructions", () => {
  assert.equal(appendReplyGuidance("Update the parser."), `Update the parser.\n\n${CLOSING_CHECK_PROMPT}`);
  assert.equal(
    appendReplyGuidance(`Update the parser.\n\n${CLOSING_CHECK_GUIDANCE}`),
    `Update the parser.\n\n${CLOSING_CHECK_GUIDANCE}\n\n${OPENING_REPLY_GUIDANCE}`,
  );
  assert.equal(
    appendReplyGuidance(`Update the parser.\n\n${OPENING_REPLY_GUIDANCE.toUpperCase()}`),
    `Update the parser.\n\n${OPENING_REPLY_GUIDANCE.toUpperCase()}\n\n${CLOSING_CHECK_GUIDANCE}`,
  );
  assert.equal(
    appendReplyGuidance(`Update the parser.\n\n${CLOSING_CHECK_PROMPT}`),
    `Update the parser.\n\n${CLOSING_CHECK_PROMPT}`,
  );
  assert.equal(
    appendReplyGuidance("Open your final reply with the ticket number."),
    `Open your final reply with the ticket number.\n\n${CLOSING_CHECK_PROMPT}`,
  );
});

test("maps BB status and pending input into the advertisement", () => {
  assert.equal(openStatus({ status: "idle", hasPendingInteraction: true }), "waiting_for_input");
  assert.equal(openStatus({ status: "idle", hasPendingInteraction: false }), "idle");
  assert.equal(openStatus({ status: "idle", hasPendingInteraction: false, activity: { activeBackgroundAgentCount: 0 } }), "idle");
  assert.equal(openStatus({ status: "idle", hasPendingInteraction: false, activity: { activeBackgroundAgentCount: 1 } }), "running");
  assert.equal(openStatus({ status: "error", hasPendingInteraction: false }), "failed");
  assert.equal(openStatus({ status: "error", hasPendingInteraction: false, activity: { activeBackgroundAgentCount: 1 } }), "failed");
  assert.equal(openStatus({ status: "active", hasPendingInteraction: false }), "running");
});

test("targets real BB projects, applies the repo allowlist and caps advertisements", () => {
  const source = { id: "source", path: "/home/example/projects/my-repo", projectId: "proj_1", hostId: "host_1", isDefault: true, createdAt: 0, updatedAt: 0, type: "local_path" as const };
  const git = { id: "proj_1", name: "Project 1", createdAt: 0, updatedAt: 0, kind: "standard" as const, gitRemoteUrl: "https://github.com/example/test", sources: [source] };
  const plain = { ...git, id: "proj_2", gitRemoteUrl: null };
  const all = { ...git, id: "proj_all", name: "All", gitRemoteUrl: "https://github.com/example-org/example-repo",
    sources: [{ ...source, path: "/home/example/projects" }] };
  const mixed = { ...all, sources: [source, { ...source, path: "/home/example/projects/" }] };
  const projects = [
    git, plain, all, mixed,
    { ...git, kind: "personal" as const },
    { ...git, sources: [] },
  ];
  const verified = new Set([git.id]);
  assert.deepEqual(repoAllowlist(" , proj_2, "), ["proj_2"]);
  assert.deepEqual(projectTargets(projects, [], verified), [git, plain, all, mixed]);
  assert.deepEqual(projectTargets(projects, ["proj_2"], verified), [plain]);
  assert.deepEqual(projectTargets(projects, [git.gitRemoteUrl], verified), [git]);
  assert.deepEqual(projectTargets(projects, [all.gitRemoteUrl], verified), []);
  assert.deepEqual(projectTargets(projects, [all.id], verified), [all, mixed]);
  assert.deepEqual(projectTargets(projects, [git.gitRemoteUrl], new Set()), []);
  assert.deepEqual(projectTargets(projects, ["unrelated"], verified), []);
  const nested = { ...git, sources: [{ ...source, path: "/mnt/home/example/projects" }] };
  assert.deepEqual(projectTargets([nested], [], verified), [nested]);
  assert.equal(projectTargets(Array.from({ length: 101 }, (_, id) => ({ ...git, id: String(id) })), [], verified).length, 100);
});

test("active burst expires at 60 seconds and returns to the active or idle interval", () => {
  const until = 60_000;
  assert.equal(pollInterval(until, false, 0), 2_000);
  assert.equal(pollInterval(until, true, 59_999), 2_000);
  assert.equal(pollInterval(until, true, 60_000), 5_000);
  assert.equal(pollInterval(until, false, 60_000), 15_000);
});

test("redacts credentials and multiline or unfinished PEM blocks before clipping", () => {
  const text = 'ok\nBearer PRIVATE1\nAPI_KEY="PRIVATE2"\n{"password":"PRIVATE3"}\n' +
    '-----BEGIN RSA PRIVATE KEY-----\nPRIVATE4\n-----END RSA PRIVATE KEY-----\n' +
    'ghp_PRIVATE555555555\n-----BEGIN PRIVATE KEY-----\nPRIVATE6';
  const safe = redactSecrets(text);
  assert.match(safe, /^ok\nBearer \[redacted\]/);
  assert.doesNotMatch(safe, /PRIVATE/);
});

test("redacts webhook paths and signatures without hiding ordinary links or nearby prose", () => {
  for (const url of [
    "https://hooks.slack.com/services/T123/B456/fixtureSecret",
    "https://hooks.slack-gov.com/services/T123/B456/fixtureSecret",
    "https://discord.com/api/webhooks/123/fixtureSecret_-",
    "https://discordapp.com/api/webhooks/123/fixtureSecret/slack",
    "https://canary.discord.com/api/v10/webhooks/123/fixtureSecret?wait=true",
    "https://outlook.office.com/webhook/fixtureSecret/IncomingWebhook/key/id",
    "https://tenant.webhook.office.com/webhookb2/fixtureSecret/IncomingWebhook/key/id",
    "https://prod-01.westus.logic.azure.com:443/workflows/fixtureSecret/triggers/manual/paths/invoke?sig=signature",
    "https://tenant.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/fixtureSecret/triggers/manual/paths/invoke?api-version=1&sig=signature",
    "HTTPS://HOOKS.ZAPIER.COM/hooks/catch/123/fixtureSecret/",
  ]) {
    assert.equal(redactSecrets(`See [hook](${url}), then \`${url}\`.`), "See [hook]([redacted webhook]), then `[redacted webhook]`.");
  }
  const ordinary = "https://discord.com/developers/docs/resources/webhook https://hooks.slack.com/help " +
    "https://hooks.slack.com.example.org/services/a/b/c https://example.org/api/webhooks/123/public";
  assert.equal(redactSecrets(ordinary), ordinary);
});

test("a failed task is recoverable only inside its own window", () => {
  const failed = { status: "failed" as const, failedAt: 1_000, failedSeq: 0 };
  assert.equal(FAILED_RECOVERY_WINDOW_MS, 86_400_000);
  assert.equal(canRecoverFailure(failed, 1_000), true);
  assert.equal(canRecoverFailure(failed, 1_000 + FAILED_RECOVERY_WINDOW_MS - 1), true);
  assert.equal(canRecoverFailure(failed, 1_000 + FAILED_RECOVERY_WINDOW_MS), false);
  assert.equal(canRecoverFailure({ ...failed, failedAt: null }, 1_000), false);
  assert.equal(canRecoverFailure({ ...failed, failedSeq: null }, 1_000), false);
  for (const status of ["queued", "running", "idle", "waiting_for_input", "pr_opened", "done", "cancelled"] as const) {
    assert.equal(canRecoverFailure({ ...failed, status }, 1_000), false, status);
  }
  assert.equal(canRecoverFailure({ ...failed, failedAt: Date.now() }), true);
});

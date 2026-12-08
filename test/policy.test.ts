import assert from "node:assert/strict";
import test from "node:test";
import { bounded, boundSummary, fingerprint, idleProgress, isAutomatedContinuationInitiator, isObservingTaskStatus, openStatus, parsePrReference, projectTargets, repoAllowlist, resolvePullRequestState, threadUrl } from "../src/policy.ts";
import { SUMMARY_LIMIT } from "../src/protocol.ts";

test("observes running or idle tasks, pending input and opened pull requests", () => {
  for (const status of ["running", "idle", "waiting_for_input", "pr_opened"] as const) assert.equal(isObservingTaskStatus(status), true);
  for (const status of ["queued", "done", "failed", "cancelled"] as const) {
    assert.equal(isObservingTaskStatus(status), false);
  }
});

test("observation fingerprints are stable and preserve field boundaries", () => {
  assert.equal(fingerprint("a", "b"), "0473ef2dc0d324ab659d3580c1134e9d812035905c4781fdd6d529b0c6860e13");
  assert.notEqual(fingerprint("a", "bc"), fingerprint("ab", "c"));
});

test("only builds public HTTPS thread URLs and replaces any existing query and fragment", () => {
  assert.equal(threadUrl("https://example.getbb.app/?stale=1#fragment", "thr_1"), "https://example.getbb.app/?thread=thr_1");
  assert.equal(threadUrl("https://example.getbb.app/space", "thr_a+b"), "https://example.getbb.app/space?thread=thr_a%2Bb");
  for (const url of [null, "", "http://example.test", "https://me@example.test", "https://bad:port"]) assert.equal(threadUrl(url, "thr_1"), undefined);
  assert.equal(threadUrl("https://example.test/" + "a".repeat(2010), "thr_abcdefghijklmno"), undefined);
});

test("bounds summaries without splitting a surrogate pair", () => {
  assert.equal(bounded("  abc  ", 2), "ab");
  assert.equal(bounded("ab😀 ", 3), "ab");
  assert.equal(bounded("ab😀 ", 4), "ab😀");
  assert.equal(bounded("a\uD800b", 3), "a\uD800b");
  assert.deepEqual(idleProgress("  "), { status: "idle" });
  assert.deepEqual(idleProgress(null), { status: "idle" });
  assert.deepEqual(idleProgress(null, true), { status: "done" });
  assert.deepEqual(idleProgress(" Finished. ", true), { status: "done", summary: "Finished." });
  assert.equal(idleProgress("x".repeat(SUMMARY_LIMIT)).summary, "x".repeat(SUMMARY_LIMIT));
  const longReport = `HEAD_START_${"a".repeat(5000)}_MID_${"b".repeat(5000)}_STAGING_WALK_PASSED`;
  const boundedLong = boundSummary(longReport, SUMMARY_LIMIT);
  assert.ok(boundedLong.length <= SUMMARY_LIMIT);
  assert.ok(boundedLong.startsWith("HEAD_START_"));
  assert.ok(boundedLong.includes("[… earlier detail omitted …]"));
  assert.ok(boundedLong.endsWith("_STAGING_WALK_PASSED"));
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
  assert.deepEqual(idleProgress("Progress\n  Shall I proceed? "), { status: "idle", summary: "Progress\n  Shall I proceed?" });
  assert.deepEqual(idleProgress("q".repeat(2001) + "?"), { status: "idle", summary: "q".repeat(2001) + "?" });
  const prUrl = "https://github.com/owner-org/repo.with_underscore/pull/123";
  assert.deepEqual(idleProgress(`Opened [the PR](${prUrl}).`), { status: "pr_opened", prUrl, prState: "open", summary: `Opened [the PR](${prUrl}).` });
  assert.deepEqual(idleProgress(prUrl), { status: "pr_opened", prUrl, prState: "open" });
  assert.deepEqual(idleProgress(`MERGED\n${prUrl}`), { status: "pr_opened", prUrl, prState: "merged", summary: `MERGED\n${prUrl}` });
  assert.deepEqual(idleProgress(`The tests closed successfully on ${prUrl}`), { status: "pr_opened", prUrl, prState: "open", summary: `The tests closed successfully on ${prUrl}` });
  assert.deepEqual(idleProgress(`I   merged ${prUrl}`), { status: "pr_opened", prUrl, prState: "merged", summary: `I   merged ${prUrl}` });
  assert.deepEqual(idleProgress(`I merged the PR: ${prUrl}`), { status: "pr_opened", prUrl, prState: "merged", summary: `I merged the PR: ${prUrl}` });
  assert.deepEqual(idleProgress(`Closed the PR ${prUrl}`), { status: "pr_opened", prUrl, prState: "closed", summary: `Closed the PR ${prUrl}` });
  assert.deepEqual(idleProgress(`I opened ${prUrl}`), { status: "pr_opened", prUrl, prState: "open", summary: `I opened ${prUrl}` });
  assert.deepEqual(idleProgress(`I closed ${prUrl}`), { status: "pr_opened", prUrl, prState: "closed", summary: `I closed ${prUrl}` });
  assert.deepEqual(idleProgress(`I closed the editor after opening ${prUrl}`), { status: "pr_opened", prUrl, prState: "open", summary: `I closed the editor after opening ${prUrl}` });
  assert.deepEqual(idleProgress(`Closed ${prUrl}`), { status: "pr_opened", prUrl, prState: "closed", summary: `Closed ${prUrl}` });
  assert.deepEqual(idleProgress(`Opened ${prUrl}.\nWho should review it?`), { status: "pr_opened", prUrl, prState: "open", summary: `Opened ${prUrl}.\nWho should review it?` });
  assert.equal(isAutomatedContinuationInitiator("system"), true);
  assert.equal(isAutomatedContinuationInitiator("agent"), true);
  assert.equal(isAutomatedContinuationInitiator("user"), false);
  assert.equal(isAutomatedContinuationInitiator(undefined), false);
  assert.deepEqual(parsePrReference(`Reopened ${prUrl}`), { prUrl, prState: "open", explicit: true });
  assert.deepEqual(parsePrReference(`I reopened the PR: ${prUrl}`), { prUrl, prState: "open", explicit: true });
  assert.deepEqual(parsePrReference(`I reopened the discussion on ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Merged ${prUrl}`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Closed ${prUrl}`), { prUrl, prState: "closed", explicit: true });
  assert.equal(parsePrReference("No pull request here"), undefined);
  assert.equal(resolvePullRequestState({ prUrl, linked: { url: prUrl, state: "closed" }, inferredState: "open", inferredExplicit: true, trackedUrl: prUrl, trackedState: "merged" }), "closed");
  assert.equal(resolvePullRequestState({ prUrl, linked: { url: prUrl.replace("123", "999"), state: "open" }, inferredState: "open", inferredExplicit: false, trackedUrl: prUrl, trackedState: "merged" }), "merged");
  assert.equal(resolvePullRequestState({ prUrl, inferredState: "open", inferredExplicit: false, trackedUrl: prUrl, trackedState: "merged" }), "merged");
  assert.equal(resolvePullRequestState({ prUrl, inferredState: "open", inferredExplicit: false, trackedUrl: prUrl, trackedState: "closed" }), "closed");
  assert.equal(resolvePullRequestState({ prUrl, inferredState: "open", inferredExplicit: true, trackedUrl: prUrl, trackedState: "closed" }), "open");
  assert.equal(resolvePullRequestState({ prUrl, inferredState: "merged", inferredExplicit: true, trackedUrl: prUrl, trackedState: "open" }), "merged");
  assert.equal(resolvePullRequestState({ prUrl, inferredState: undefined, trackedUrl: prUrl, trackedState: "merged" }), "merged");
  assert.equal(resolvePullRequestState({ prUrl, inferredState: "open", trackedUrl: prUrl.replace("123", "999"), trackedState: "merged" }), "open");
  assert.equal(resolvePullRequestState({ prUrl, inferredState: "open", trackedUrl: prUrl, trackedState: null }), "open");
  assert.equal(resolvePullRequestState({ prUrl }), "open");
  for (const invalid of [prUrl + "x", prUrl.replace("123", "0"), prUrl.replace("github.com", "github.com.example.test")]) {
    assert.equal(idleProgress(invalid).status, "idle");
  }
});

test("maps BB status and pending input into the advertisement", () => {
  assert.equal(openStatus({ status: "idle", hasPendingInteraction: true }), "waiting_for_input");
  assert.equal(openStatus({ status: "idle", hasPendingInteraction: false }), "idle");
  assert.equal(openStatus({ status: "error", hasPendingInteraction: false }), "failed");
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

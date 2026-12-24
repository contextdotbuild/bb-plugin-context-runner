import assert from "node:assert/strict";
import test from "node:test";
import { canRecoverFailure, FAILED_RECOVERY_WINDOW_MS, appendReplyGuidance, bounded, boundFullReport, boundSummary, CLOSING_CHECK_GUIDANCE, CLOSING_CHECK_PROMPT, fingerprint, idleProgress, isAutomatedContinuationInitiator, isObservingTaskStatus, OPENING_REPLY_GUIDANCE, pollInterval, redactSecrets, openStatus, parsePrReference, projectTargets, repoAllowlist, resolvePullRequestState, threadUrl } from "../src/policy.ts";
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
  assert.deepEqual(idleProgress("  "), { status: "idle" });
  assert.deepEqual(idleProgress(null), { status: "idle" });
  assert.deepEqual(idleProgress(null, "done"), { status: "done" });
  assert.deepEqual(idleProgress(" Finished. ", "done"), { status: "done", summary: "Finished." });
  assert.deepEqual(idleProgress(" Waiting on child. ", "running"), { status: "running", summary: "Waiting on child." });
  assert.equal(idleProgress("x".repeat(SUMMARY_LIMIT)).summary, "x".repeat(SUMMARY_LIMIT));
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
  assert.deepEqual(idleProgress("Progress\n  Shall I proceed? "), { status: "idle", summary: "Progress\n  Shall I proceed?" });
  assert.deepEqual(idleProgress("q".repeat(2001) + "?"), { status: "idle", summary: "q".repeat(2001) + "?" });
  const prUrl = "https://github.com/owner-org/repo.with_underscore/pull/123";
  const otherPrUrl = "https://github.com/owner-org/repo.with_underscore/pull/456";
  assert.deepEqual(idleProgress(`Opened [the PR](${prUrl}).`), { status: "pr_opened", prUrl, prState: "open", summary: `Opened [the PR](${prUrl}).` });
  assert.deepEqual(idleProgress(prUrl), { status: "pr_opened", prUrl, prState: "open" });
  assert.deepEqual(idleProgress(`  ${prUrl}  `), { status: "pr_opened", prUrl, prState: "open" });
  assert.deepEqual(idleProgress(`MERGED\n${prUrl}`), { status: "pr_opened", prUrl, prState: "merged", summary: `MERGED\n${prUrl}` });
  assert.deepEqual(idleProgress(`The tests closed successfully on ${prUrl}`), { status: "idle", summary: `The tests closed successfully on ${prUrl}` });
  assert.deepEqual(idleProgress(`See PR #123: ${prUrl}`), { status: "idle", summary: `See PR #123: ${prUrl}` });
  assert.deepEqual(idleProgress(`Delayed notice for ${prUrl}`, "idle", [prUrl]), { status: "pr_opened", prUrl, prState: "open", summary: `Delayed notice for ${prUrl}` });
  assert.deepEqual(idleProgress(`I   merged ${prUrl}`), { status: "pr_opened", prUrl, prState: "merged", summary: `I   merged ${prUrl}` });
  assert.deepEqual(idleProgress(`I merged the PR: ${prUrl}`), { status: "pr_opened", prUrl, prState: "merged", summary: `I merged the PR: ${prUrl}` });
  assert.deepEqual(idleProgress(`Closed the PR ${prUrl}`), { status: "pr_opened", prUrl, prState: "closed", summary: `Closed the PR ${prUrl}` });
  assert.deepEqual(idleProgress(`I opened ${prUrl}`), { status: "pr_opened", prUrl, prState: "open", summary: `I opened ${prUrl}` });
  assert.deepEqual(idleProgress(`I closed ${prUrl}`), { status: "pr_opened", prUrl, prState: "closed", summary: `I closed ${prUrl}` });
  assert.deepEqual(idleProgress(`I closed the editor after opening ${prUrl}`), { status: "idle", summary: `I closed the editor after opening ${prUrl}` });
  assert.deepEqual(idleProgress(`Closed ${prUrl}`), { status: "pr_opened", prUrl, prState: "closed", summary: `Closed ${prUrl}` });
  assert.deepEqual(idleProgress(`Opened ${prUrl}.\nWho should review it?`), { status: "pr_opened", prUrl, prState: "open", summary: `Opened ${prUrl}.\nWho should review it?` });
  assert.equal(isAutomatedContinuationInitiator("system"), true);
  assert.equal(isAutomatedContinuationInitiator("agent"), true);
  assert.equal(isAutomatedContinuationInitiator("user"), false);
  assert.equal(isAutomatedContinuationInitiator(undefined), false);
  assert.deepEqual(parsePrReference(`  ${prUrl}  `), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened  the  pull  request  #123: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened #123: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Opened #0: ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`I opened [the fix](${prUrl}).`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened  [the fix](${prUrl}).`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`OPENED [the fix](${prUrl}).`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Unopened [the fix](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I opened something [the fix](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I opened a draft. I merged [the fix](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I opened [not the PR](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I merged [the base branch, not the PR](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I merged: [the base branch, not the PR](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I merged: [the base branch instead of the PR](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`[Merged: main into my feature branch](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I merged [the PR: not ready](${prUrl}).`)?.prState, "merged");
  assert.deepEqual(parsePrReference(`I merged [the PR: retry if the socket closes](${prUrl}).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged [the  PR : fix auth](${prUrl}).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged [pull  request: fix auth](${prUrl}).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged: [the PR](${prUrl}).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged [the PR](${prUrl}) into main.`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged [the PR](<${prUrl}>)  INTO  release/v1.2-rc .`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged PR #123 ${prUrl} into main.`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged [the PR](${prUrl}) into main only.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged [the PR](${prUrl}) x into main.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I closed [the PR](${prUrl}) as a duplicate.`), { prUrl, prState: "closed", explicit: true });
  assert.deepEqual(parsePrReference(`I closed [the PR](${prUrl}) as a duplicate.`, [prUrl]), { prUrl, prState: "closed", explicit: true });
  assert.deepEqual(parsePrReference(`I closed [the PR](<${prUrl}>)  AS  a  duplicate .`), { prUrl, prState: "closed", explicit: true });
  assert.deepEqual(parsePrReference(`I closed PR #123 ${prUrl} as a duplicate.`), { prUrl, prState: "closed", explicit: true });
  assert.deepEqual(parsePrReference(`I closed [the PR](${prUrl}) x as a duplicate.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I closed [the PR](${prUrl}) as a duplicate only.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I closed [the PR](${prUrl}) into main.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged [the PR](${prUrl}) as a duplicate.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I reopened [the PR](${prUrl}) as a duplicate.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I closed [the PR](${prUrl}) during a dry run.`, [prUrl]), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I closed [the PR](${prUrl}) tab in my browser.`, [prUrl]), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged [the PR](${prUrl}) in a dry run. I opened ${otherPrUrl}.`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged [the PR](${prUrl}) in a dry run. I merged [the PR](${otherPrUrl}) in a dry run.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`- I merged ${prUrl}.\n\nSee also ${otherPrUrl} for background.`, [otherPrUrl]), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`The PR under review is ${otherPrUrl}.\n\nI merged [the PR](${prUrl}) in a dry run only.`, [otherPrUrl]), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged [the PR](${prUrl}) in a simulation only.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged [the PR](${prUrl}) in a simulation only.`, [prUrl]), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I have merged ${prUrl} in a simulation only.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged the PR ${prUrl} on GitHub after testing locally.`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I  MERGED  THE  PR:  ${prUrl} on GitHub.`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged: [the PR](${prUrl}) in a dry run.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged: [the PR](${prUrl}) in a dry run.`, [prUrl]), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I merged PR #123 ${prUrl} (locally only, not on GitHub).`), undefined);
  assert.deepEqual(parsePrReference(`I merged PR #123 ${prUrl} (locally only, not on GitHub).`, [prUrl]), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I merged \`${prUrl}\` (  not  on  GitHub).`), undefined);
  assert.deepEqual(parsePrReference(`I merged \`${prUrl}\` (not on GitHub).`, [prUrl]), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged ${prUrl} (release notes are not on GitHub).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged ${prUrl} (not on GitHubx).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged the PR ${prUrl} (not deployed yet).`), { prUrl, prState: "merged", explicit: true });
  assert.equal(parsePrReference(`I merged ${prUrl} (note) not yet.`), undefined);
  assert.equal(parsePrReference(`I merged [the PR: retry if the socket closes](${prUrl}) locally, not on GitHub.`), undefined);
  assert.deepEqual(parsePrReference(`I merged [the PR: retry if the socket closes](${prUrl}) locally, not on GitHub.`, [prUrl]), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged ${prUrl} knot`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged ${prUrl} noted`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged ${prUrl} don'tx`), { prUrl, prState: "merged", explicit: true });
  assert.equal(parsePrReference(`I merged ${prUrl} locally, didn't push.`), undefined);
  assert.equal(parsePrReference(`I merged [PR #13: retry if disconnected](${prUrl}).`), undefined);
  assert.deepEqual(parsePrReference(`I merged [PR #13: retry if disconnected](${prUrl}).`, [prUrl]), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I merged #13 ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`I merged [PR  #123: fix auth](${prUrl}).`), { prUrl, prState: "merged", explicit: true });
  assert.equal(parsePrReference(`I checked the PR. I merged: [the base branch instead of the PR](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I merged [PR #0: fix auth](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I merged [not the PR: fix auth](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I merged [the PR extra: fix auth](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I merged [: fix auth](${prUrl}).`), undefined);
  assert.deepEqual(parsePrReference(`I opened a pull  request : [PR #12](${prUrl}).`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I opened expr: [PR #12](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I opened a PR extra: [PR #12](${prUrl}).`), undefined);
  assert.equal(parsePrReference(`I opened a PR: [not this PR](${prUrl}).`), undefined);
  assert.deepEqual(parsePrReference(`I merged [the PR: fix auth](${prUrl}).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Fixed  in [the PR](${prUrl}).`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`[Merged the PR](${prUrl}).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Merged [\`PR #123\`](${prUrl})`), { prUrl, prState: "merged", explicit: true });
  assert.equal(parsePrReference(`Opened [the PR](   ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have not merged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have not yet merged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have not yet\nmerged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have not yet\nMerged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have not yet\nMERGED\n  ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have not  yet  \nMerged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have **not**\nMerged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have __not__\nMerged ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`I have not\n- Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I have not\n* Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I've opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I’ve opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I  have  opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I have not\nfixed in ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Have you merged ${prUrl}?`), undefined);
  assert.equal(parsePrReference(`Have you merged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl}?`), undefined);
  assert.equal(parsePrReference(`Merged [the PR](${prUrl})?`), undefined);
  assert.equal(parsePrReference(`Merged [the PR](${prUrl}) yet?`), undefined);
  assert.equal(parsePrReference(`Merged [the PR](${prUrl}?tab=conversation)?`), undefined);
  assert.deepEqual(parsePrReference(`Merged ${prUrl}?tab=conversation`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`-  Opened PR #123: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`* Opened PR #123: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`- No blockers\n- Opened PR #123: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`- No blockers\n  * Opened PR #123: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`No issues\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened **the PR**: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened __the PR__: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`- No blockers\n-merged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I - opened ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`Opened \`${prUrl}\``), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`\`Opened ${prUrl}\``), undefined);
  assert.equal(parsePrReference(`  \`\`\`\n  Merged ${prUrl}\n  \`\`\``), undefined);
  assert.equal(parsePrReference(`Example:\n  \`\`\`\n  Merged ${prUrl}\n  \`\`\``), undefined);
  assert.equal(parsePrReference(`-  \`\`\`text\n   Merged ${prUrl}\n   \`\`\``), undefined);
  assert.deepEqual(parsePrReference(`Note - \`\`\`\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`* \`\`\`\n  Merged ${prUrl}\n  \`\`\``), undefined);
  assert.equal(parsePrReference(`> \`\`\`\n> Merged ${prUrl}\n> \`\`\``), undefined);
  assert.equal(parsePrReference(`12. \`\`\`\n    Merged ${prUrl}\n    \`\`\``), undefined);
  assert.equal(parsePrReference(`1) \`\`\`\n   Merged ${prUrl}\n   \`\`\``), undefined);
  assert.equal(parsePrReference(`+ \`\`\`\n  Merged ${prUrl}\n  \`\`\``), undefined);
  assert.equal(parsePrReference(`Example:\n\n    Merged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Example:\n   \n    Opened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Example:\n\n\tOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Example:\n\n  \tOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`\`\`\`\n- \`\`\`\nOpened ${prUrl}\n\`\`\``), undefined);
  assert.equal(parsePrReference(`\`\`\`\n> \`\`\`\nOpened ${prUrl}\n\`\`\``), undefined);
  assert.deepEqual(parsePrReference(`\`\`\`\nexample\n  \`\`\`\nOpened ${otherPrUrl}`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`  > > \`\`\`\n  > > example\n  >  >  \`\`\`\n> > Done. Opened ${otherPrUrl}`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`> \`\`\`\n> \`\`\` > \n> Done. Opened ${prUrl}\n> \`\`\``), undefined);
  assert.equal(parsePrReference(`> \`\`\`\n> Done. Opened ${prUrl}\n> \`\`\``), undefined);
  assert.deepEqual(parsePrReference(`> \`\`\`\n> \`\`\`\n> Done. Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`   > \`\`\`\n   >\`\`\`\n> Done. Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Example:\n> ~~~\n> sample\n\n> Done. Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`    line 1\n    Opened ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`    code\n${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened    ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`MERGED\n  ${prUrl}`), { prUrl, prState: "merged", explicit: true });
  assert.equal(parsePrReference(`${prUrl} trailing`), undefined);
  assert.equal(parsePrReference(`I have not\n**Opened** ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`Example:\n    Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`    \nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Example:\n\n   Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Example:\n\n    code\n\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I have not\n\n    code\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`> - \`\`\`\n> Opened ${prUrl}\n> \`\`\``), undefined);
  assert.equal(parsePrReference(`> \`\`\`\n> \`\`\` > \n> Opened ${prUrl}\n> \`\`\``), undefined);
  assert.equal(parsePrReference(`\`\`\`\n    \`\`\`\nOpened ${prUrl}\n\`\`\``), undefined);
  assert.equal(parsePrReference(`> \`\`\`\n>     \`\`\`\n> Opened ${prUrl}\n> \`\`\``), undefined);
  assert.deepEqual(parsePrReference(`   > \`\`\`\n   >\`\`\`\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Example:\n> ~~~\n> sample\n\nI opened a PR: ${prUrl}.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`\`\`\`\nexample\n   \`\`\`\nOpened ${otherPrUrl}`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Example:\n> ~~~\n> sample\nDone. Opened ${prUrl} > `), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`> > ~~~\n> > Done. Opened ${prUrl}\n> > ~~~`), undefined);
  assert.equal(parsePrReference(`>~~~\n> Done. Opened ${prUrl}\n>~~~`), undefined);
  assert.equal(parsePrReference(`Review: \`\`a \`b\`. Opened ${prUrl}\`\``), undefined);
  assert.equal(parsePrReference(`  - item\n     ~~~\n     Example. Merged ${prUrl}\n     ~~~`), undefined);
  assert.equal(parsePrReference(`  - item\n     ~~~\n     Opened ${prUrl}\n     ~~~`), undefined);
  assert.equal(parsePrReference(`  - item\n    cont\n      ~~~\n      Opened ${prUrl}\n      ~~~`), undefined);
  assert.equal(parsePrReference(`12. item\n       ~~~\n       Opened ${prUrl}\n       ~~~`), undefined);
  assert.deepEqual(parsePrReference(`Note - item\n     \`\`\`\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`   \`\`\`\nOpened ${prUrl}\n   \`\`\``), undefined);
  assert.deepEqual(parsePrReference(`  - item\n\n    Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`\`${prUrl}\``), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened a PR  at ${prUrl}.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened a PR : ${prUrl}.`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I have not, e.g.  opened ${prUrl}.`), undefined);
  assert.deepEqual(parsePrReference(`Opened ${prUrl}. ${"a".repeat(260)}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I${" ".repeat(248)}merged ${prUrl}`), { prUrl, prState: "merged", explicit: true });
  assert.equal(parsePrReference(`I${" ".repeat(250)}merged ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`  - item\nNote\n    \`\`\`\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`> - \`\`\`\n>       \`\`\`\n>   Opened ${prUrl}\n>   \`\`\``), undefined);
  assert.equal(parsePrReference(`- \`\`\`text\n        \`\`\`\n  Opened ${prUrl}\n  \`\`\``), undefined);
  assert.equal(parsePrReference(`- \`\`\`text\n      \`\`\`\n  Opened ${prUrl}\n  \`\`\``), undefined);
  assert.deepEqual(parsePrReference(`- \`\`\`text\n  Merged ${prUrl}\n     \`\`\`\nOpened ${otherPrUrl}`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`-     \`\`\`\n      Opened ${prUrl}\n      \`\`\``), undefined);
  assert.deepEqual(parsePrReference(`1. \`\`\`\n   Merged ${prUrl}\n      \`\`\`\nOpened ${otherPrUrl}`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`- ~~~\n  example\n\nI opened a PR: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Note - item\n     ~~~\n     Opened ${prUrl}\n     ~~~`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`  - item\nNote\n    ~~~\n    Opened ${prUrl}\n    ~~~`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`-  ~~~\n   example\n      ~~~\n   Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`- ~~~\n\n  Opened ${prUrl}\n  ~~~`), undefined);
  assert.equal(parsePrReference(`I \`never\` merged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I \`never\`\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`- Merged ${prUrl}\nOnly if CI had passed.`), undefined);
  assert.equal(parsePrReference(`- Merged ${prUrl}\nOr did I?`), undefined);
  assert.equal(parsePrReference(`Merged [the PR](${prUrl}) if CI passes.`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} only  if CI passes.`), undefined);
  assert.deepEqual(parsePrReference(`Merged ${prUrl} iff`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I opened [PR #12](${prUrl}) and will merge it if CI passes.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Verdict: shipped. I merged ${prUrl}`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Verdict: shipped.\n \nI merged ${prUrl}`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Verdict: shipped. I closed ${prUrl}`), { prUrl, prState: "closed", explicit: true });
  assert.deepEqual(parsePrReference(`Verdict: shipped. I reopened ${prUrl}`), { prUrl, prState: "open", explicit: true });
  assert.equal(parsePrReference(`Release note:\nMerged ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`None of these happened:\n- Merged ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`None of these happened:\n1. Merged ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`None of these happened:\n  1. Merged ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`None of these happened:\n12. Merged ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Step 1. Merged ${prUrl}`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`None of these happened:\n- ${"long description ".repeat(21)}\n- Merged ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Do not deploy yet:\n- Merged ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Merged ${prUrl} into main only if CI passed.`), undefined);
  assert.equal(parsePrReference(`- Merged ${prUrl} into main and release only if CI passed.`), undefined);
  assert.equal(parsePrReference(`- Merged ${prUrl} into release/v1.2 only if CI passed.`), undefined);
  assert.deepEqual(parsePrReference(`Merged ${prUrl} (see CI logs if needed).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Merged ${prUrl} (a) (see CI logs if needed).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Merged ${prUrl} (iffy logs if needed).`), { prUrl, prState: "merged", explicit: true });
  assert.equal(parsePrReference(`Merged ${prUrl} (IF CI passes).`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} ( if CI passes).`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} (only  if CI passes).`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} (note\nif CI passes).`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} (note (if CI passes)).`), undefined);
  assert.equal(parsePrReference(`Verdict. Merged ${prUrl} (but only if CI passed).`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} (but  if CI passes).`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} (and if CI passes).`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} (see note only  if CI passes).`), undefined);
  assert.deepEqual(parsePrReference(`Merged ${prUrl} (see onlyx if needed).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Merged ${prUrl} (see only iff needed).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Verdict. Merged ${prUrl}?tab=conversation`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Verdict: shipped. I merged (${prUrl}).`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Verdict: shipped. I merged ${prUrl} ?tab=1`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Fixed in detail: ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`Verdict. Merged ${prUrl} into main`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`None of these happened:\n**1.** Merged ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`None of these happened:\n**1**. Merged ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Verdict. Merged ${prUrl} into ${"release-component-".repeat(15)}main only if CI passed.`), undefined);
  assert.deepEqual(parsePrReference(`I merged ${prUrl} and will revert it if CI fails.`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged ${prUrl} and  will revert it if CI fails.`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I opened ${prUrl} and can merge it if CI passes.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I merged ${prUrl} and can revert it if necessary.`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I merged ${prUrl} and will deploy, OK?`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`I opened ${prUrl} but won’t merge unless approved.`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I opened ${prUrl} but willx merge if CI passes.`), undefined);
  assert.equal(parsePrReference(`${"a".repeat(80)}. Merged ${prUrl}?`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} (note)?`), undefined);
  assert.equal(parsePrReference(`Opened ${prUrl} (note)?`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} (note) if CI passes.`), undefined);
  assert.equal(parsePrReference(`Opened ${prUrl} (note) if CI passes.`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} (note)\nOr did I?`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} (note) and release if CI passes.`), undefined);
  assert.deepEqual(parsePrReference(`I opened ${prUrl} but will merge if CI passes.`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Merged ${prUrl} hand if CI passes.`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} android if CI passes.`), undefined);
  assert.deepEqual(parsePrReference(`- Merged ${prUrl}\n- Should I deploy?`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`- Merged ${prUrl}\n  * Should I deploy?`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`- Merged ${prUrl}\n12) Should I deploy?`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`- Merged ${prUrl}\n+ Should I deploy?`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`- Merged ${prUrl}\n-Should I deploy?`), undefined);
  assert.deepEqual(parsePrReference(`- ${"long description ".repeat(21)}\n- Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`${"a".repeat(9)}- ${" ".repeat(247)}Opened ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`I opened PR #123 (${prUrl}).`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened PR #123  (<${prUrl}>).`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Opened(${prUrl})`), undefined);
  assert.equal(parsePrReference(`I opened  (PR #123 ${prUrl})`), undefined);
  assert.equal(parsePrReference(`I have not\nOpened ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`${"`a` ".repeat(1000)}. Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Note\n    \`\`\`\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Review example: \`Status: OK. Opened ${prUrl}\``), undefined);
  assert.equal(parsePrReference(`Review: \`foo \`\`\`\` . Opened ${prUrl} here\``), undefined);
  assert.equal(parsePrReference(`A literal \\\` followed by an example: \`Result. Opened ${prUrl} here\``), undefined);
  assert.equal(parsePrReference(`Escaped backslash \\\\\`Result. Opened ${prUrl} here\``), undefined);
  assert.deepEqual(parsePrReference(`Code \`foo\\\`. Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Note \`a \`\`b. Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Example: \`Status: OK.\nOpened ${prUrl}\nend\``), undefined);
  assert.deepEqual(parsePrReference(`Note \`unclosed\n\nOpened ${prUrl}\n\nEnd \`other`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Review: \`\`Status\`. Opened ${prUrl}\`\``), undefined);
  assert.deepEqual(parsePrReference(`I opened a PR: [PR #12](${prUrl}).`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened a PR: [PR #12](<${prUrl}>).`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened a PR at ${prUrl}.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened a PR:[PR #12](${prUrl}).`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened a PR:  [PR #12](${prUrl}).`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Opened:[a]( ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`I\nhave\nopened\na\ndraft\npull\nrequest\n#123: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I\nhave\nopened\na\ndraft\npull\nrequest\n#123:\n${prUrl}`), undefined);
  assert.equal(parsePrReference(`Opened \`${prUrl} extra\``), undefined);
  assert.deepEqual(parsePrReference(`Opened \` ${prUrl} \``), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened [\`PR #123\`](${prUrl})`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened <${prUrl}>`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I < opened ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`<${prUrl}>`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`\`I opened <${prUrl}>\``), undefined);
  assert.equal(parsePrReference(`\`\`\`\n\`\`\` - \nOpened ${prUrl}\n\`\`\``), undefined);
  assert.deepEqual(parsePrReference(`1a \`\`\`\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`\`\`\`\`\n\`\`\`\nOpened ${prUrl}\n\`\`\`\n\`\`\`\``), undefined);
  assert.equal(parsePrReference(`\`\`\`\n~~~\nOpened ${prUrl}\n\`\`\``), undefined);
  assert.equal(parsePrReference(`\`\`\`\n\`\`\`info\nOpened ${prUrl}\n\`\`\``), undefined);
  assert.equal(parsePrReference(`\`\`\`\nfoo \`\`\`\nOpened ${prUrl}\n\`\`\``), undefined);
  assert.deepEqual(parsePrReference(`Note \`\`\`\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`~note\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`\`\`\`\nexample\n\`\`\`   \nOpened ${otherPrUrl}`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`\`\`\`\nexample\n\`\`\`\`\nOpened ${otherPrUrl}`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`\`\`\`\nexample\n\`\`\`\n${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I have not\n\`\`\`\nexample\n\`\`\`\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Example:\n\`\`\`\nOpened ${prUrl}\n\`\`\`\nDone.`), undefined);
  assert.equal(parsePrReference(`Example:\n\`\`\`\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Example:\n~~~\nOpened ${prUrl}\n~~~`), undefined);
  assert.deepEqual(parsePrReference(`~~~\nMerged ${prUrl}\n~~~\nOpened ${otherPrUrl}`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`\`\`\`\nMerged ${prUrl}\n\`\`\`\nOpened ${otherPrUrl}`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`  -  Fixed in ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`* Fixed in ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`-Opened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`-Fixed in ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Fixed in ${prUrl}?`), undefined);
  assert.deepEqual(parsePrReference(`I opened a PR: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened a draft PR: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened  draft  PR: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened a pull request: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened ${prUrl}. Review?`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened ${prUrl}! Review?`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened [the PR](${prUrl}); review?`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened ${prUrl}\nReview?`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Opened ${prUrl}\n\nonly if needed`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Release note:\nMerged ${prUrl}\nonly if CI had passed.`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl}\nonly if CI had passed.`), undefined);
  assert.equal(parsePrReference(`I have not, e.g. merged ${prUrl}.`), undefined);
  assert.equal(parsePrReference(`I have not, e.g. opened ${prUrl}.`), undefined);
  assert.equal(parsePrReference(`I haven't actually\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I haven’t\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I haven’t merged ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have not\nyet\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have not yet actually\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I have not\nyet\nFixed in ${prUrl}`), undefined);
  assert.equal(parsePrReference(`No one has\nopened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`No one has\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`No  one\nOpened ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`No oneNote\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I would have\nmerged ${prUrl} if CI had passed.`), undefined);
  assert.equal(parsePrReference(`I would have\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Could\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Should\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`If approved\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Unless blocked\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`He has\nopened ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`Done.\n   \nopened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Merged ${prUrl} if CI passes.`), undefined);
  assert.equal(parsePrReference(`Merged ${prUrl} unless blocked.`), undefined);
  assert.deepEqual(parsePrReference(`Merged ${prUrl} gift`), { prUrl, prState: "merged", explicit: true });
  assert.equal(parsePrReference(`No   \nOpened ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`piano\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`+ Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`12) Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`12. Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`1a Opened ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`Done.\n  + I opened\nthe PR: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Done.\n  1) I opened\nthe PR: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened\nthe pull\nrequest: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Fixed in\n${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I opened\nthe PR: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Done.\n  - I opened\nthe PR: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Done.\n  * I opened\nthe PR: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Fixed\nin ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`I - opened\nthe PR: ${prUrl}`), undefined);
  assert.equal(parsePrReference(`I cannot\nOpened ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`Not a blocker.  Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`No issues! Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Not ready? Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`No issues; opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`No issues\n\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Done.\n  I  opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`knot\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`noted\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`don'tx\nOpened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`Never\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Without\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`No\nOpened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`${"a".repeat(260)} Merged ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`${"a".repeat(260)}. Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`**Merged**  the  PR: ${prUrl}`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`- **Merged**  the  PR: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`I have not yet\nmerged ${prUrl}`, [prUrl]), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`### Outcome\nFixed  in  ${prUrl}.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Fixed in ${prUrl}.`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Fixed in [the PR](${prUrl})`), { prUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`This was already fixed in ${prUrl}.`), undefined);
  assert.deepEqual(parsePrReference(`Reopened ${prUrl}`), { prUrl, prState: "open", explicit: true });
  assert.deepEqual(parsePrReference(`I reopened the PR: ${prUrl}`), { prUrl, prState: "open", explicit: true });
  assert.equal(parsePrReference(`I reopened the discussion on ${prUrl}`), undefined);
  assert.deepEqual(parsePrReference(`Opened ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Created pull request ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Pushed PR #123: ${prUrl}`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Submitted [PR #123](${prUrl})`), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Merged ${prUrl}`), { prUrl, prState: "merged", explicit: true });
  assert.deepEqual(parsePrReference(`Closed ${prUrl}`), { prUrl, prState: "closed", explicit: true });
  assert.equal(parsePrReference(`Unopened ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Opened PR #0: ${prUrl}`), undefined);
  assert.equal(parsePrReference(`Opened [the\nPR](${prUrl})`), undefined);
  assert.equal(parsePrReference(`Opened [the PR](https://example.test) and extra\n${otherPrUrl}`), undefined);
  assert.deepEqual(parsePrReference(`See ${prUrl}. Opened ${otherPrUrl}`), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`See ${prUrl} and ${otherPrUrl}`, [prUrl, otherPrUrl]), { prUrl, prState: "open", explicit: false });
  assert.deepEqual(parsePrReference(`Supersedes ${prUrl}. Opened ${otherPrUrl}`, [prUrl]), { prUrl: otherPrUrl, prState: "open", explicit: false });
  assert.equal(parsePrReference(`See ${prUrl}`, [null, undefined, otherPrUrl]), undefined);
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

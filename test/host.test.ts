import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import host from "../host.ts";
import { hostContract } from "../src/rpc.ts";

const { gitSupport } = host.handlers;
const probe = async (path: string, signal = new AbortController().signal) =>
  gitSupport({ path }, { signal } as Parameters<typeof gitSupport>[1]);

test("Git support accepts only a bounded path and returns only the verdict", () => {
  const { input, output } = hostContract.gitSupport;
  for (const path of ["", "x".repeat(4097)]) assert.equal(input.safeParse({ path }).success, false);
  assert.equal(input.safeParse({ path: "/repo", args: [] }).success, false);
  assert.equal(output.safeParse({ git: "unknown", stderr: "private" }).success, false);
});

test("host distinguishes worktrees, ordinary folders, bare repos and missing paths", async t => {
  const folder = await mkdtemp(join(tmpdir(), "context-git-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const repo = join(folder, "repo with spaces");
  const bare = join(folder, "bare");
  execFileSync("git", ["init", "-q", repo]);
  execFileSync("git", ["init", "-q", "--bare", bare]);
  assert.deepEqual(await probe(repo), { git: true });
  assert.deepEqual(await probe(folder), { git: false });
  assert.deepEqual(await probe(bare), { git: "unknown" });
  assert.deepEqual(await probe(join(folder, "missing")), { git: "unknown" });
  const reason = new Error("Cancelled");
  await assert.rejects(probe(repo, AbortSignal.abort(reason)), error => error === reason);
});

test("host suppresses missing Git and unrelated failures, and requires exit 128 for non-Git", async t => {
  const folder = await mkdtemp(join(tmpdir(), "context-git-cli-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const oldPath = process.env.PATH;
  t.after(() => { process.env.PATH = oldPath; });
  process.env.PATH = folder;
  assert.deepEqual(await probe(folder), { git: "unknown" });
  for (const [code, message, git] of [
    [128, "permission denied", "unknown"],
    [1, "not a git repository", "unknown"],
    [128, "NOT A GIT REPOSITORY", false],
  ] as const) {
    await writeFile(join(folder, "git"), `#!/bin/sh
echo "PRIVATE_STDERR ${message}" >&2
exit ${code}
`, { mode: 0o700 });
    assert.deepEqual(await probe(folder), { git });
  }
});

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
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
  assert.deepEqual(await probe(bare), { git: false });
  assert.deepEqual(await probe(join(repo, ".git")), { git: false });
  execFileSync("git", ["-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.com",
    "commit", "-qm", "Initial", "--allow-empty"]);
  const linked = join(folder, "linked");
  execFileSync("git", ["-C", repo, "worktree", "add", "-q", "--detach", linked]);
  assert.deepEqual(await probe(linked), { git: true });
  const misleading = join(folder, "not a git repository");
  assert.deepEqual(await probe(misleading), { git: "unknown" });
  await mkdir(misleading);
  assert.deepEqual(await probe(misleading), { git: false });
  const nested = join(misleading, "nested");
  const alias = join(folder, "alias");
  await mkdir(nested);
  await symlink(nested, alias);
  const marker = join(misleading, ".git");
  await mkdir(marker);
  assert.deepEqual(await probe(alias), { git: "unknown" });
  await rm(marker, { recursive: true });
  await writeFile(marker, "gitdir: /private/missing");
  assert.deepEqual(await probe(alias), { git: "unknown" });
  assert.deepEqual(await probe(marker), { git: "unknown" });
  assert.deepEqual(await probe(join(folder, "missing")), { git: "unknown" });
  const reason = new Error("Cancelled");
  await assert.rejects(probe(repo, AbortSignal.abort(reason)), error => error === reason);
});

test("host ignores ambient repository overrides and never exposes command diagnostics", async t => {
  const folder = await mkdtemp(join(tmpdir(), "context-git-cli-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const repo = join(folder, "repo");
  execFileSync("git", ["init", "-q", repo]);
  const original = process.env;
  t.after(() => { process.env = original; });
  process.env = { ...original, GIT_DIR: join(repo, ".git"), GIT_WORK_TREE: folder,
    GIT_COMMON_DIR: join(repo, ".git"), GIT_INDEX_FILE: join(folder, "private") };
  assert.deepEqual(await probe(folder), { git: false });
  process.env.PATH = folder;
  assert.deepEqual(await probe(folder), { git: "unknown" });
  for (const [code, message] of [[128, "permission denied"], [1, "not a git repository"], [0, "true"]] as const) {
    await writeFile(join(folder, "git"), `#!/bin/sh
echo "PRIVATE_STDERR ${message}" >&2
exit ${code}
`, { mode: 0o700 });
    assert.deepEqual(await probe(folder), { git: code === 0 ? "unknown" : false });
    assert.deepEqual(await probe(repo), { git: "unknown" });
  }
});

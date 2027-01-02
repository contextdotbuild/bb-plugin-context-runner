import { execFile } from "node:child_process";
import { access, constants, lstat, realpath, stat } from "node:fs/promises";
import { dirname, join } from "node:path";
import { promisify } from "node:util";
import { experimental_defineHostEntry } from "@get-bb/plugin-sdk/host";
import { z } from "zod";
import { commitSha } from "./src/protocol.ts";
import { hostContract } from "./src/rpc.ts";

const run = promisify(execFile);
const pullRequest = z.object({ state: z.enum(["OPEN", "CLOSED", "MERGED"]), isDraft: z.boolean(), headRefOid: commitSha.optional().catch(undefined) });

export default experimental_defineHostEntry({
  contract: hostContract,
  handlers: {
    async gitSupport({ path }, { signal }): Promise<z.infer<typeof hostContract.gitSupport.output>> {
      signal.throwIfAborted();
      try {
        const resolved = await realpath(path);
        const start = await stat(resolved);
        if (!start.isDirectory()) return { git: "unknown" };
        await access(resolved, constants.R_OK | constants.X_OK);
        const env = { ...process.env };
        for (const key of ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
          "GIT_CEILING_DIRECTORIES", "GIT_DISCOVERY_ACROSS_FILESYSTEM"]) delete env[key];
        try {
          const { stdout } = await run("git", ["-C", resolved, "rev-parse", "--is-inside-work-tree"], {
            signal, timeout: 2_000, maxBuffer: 4_096, env,
          });
          signal.throwIfAborted();
          const verdict = stdout.trim();
          return { git: verdict === "true" ? true : verdict === "false" ? false : "unknown" };
        } catch (error) {
          signal.throwIfAborted();
          const failure = error as { code?: number | string; killed?: boolean; signal?: string };
          if (typeof failure.code !== "number" || failure.killed || failure.signal) return { git: "unknown" };
        }

        // A failed command alone cannot distinguish an ordinary folder from a broken repository.
        for (let dir = resolved; ; dir = dirname(dir)) {
          signal.throwIfAborted();
          const current = await stat(dir);
          if (dir === resolved && (current.dev !== start.dev || current.ino !== start.ino)) return { git: "unknown" };
          if (current.dev !== start.dev) break;
          await access(dir, constants.R_OK | constants.X_OK);
          try {
            await lstat(join(dir, ".git"));
            return { git: "unknown" };
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
          }
          if (dirname(dir) === dir) break;
        }
        signal.throwIfAborted();
        return { git: false };
      } catch {
        signal.throwIfAborted();
        return { git: "unknown" };
      }
    },
    async pullRequestState({ url }, { signal }): Promise<z.infer<typeof hostContract.pullRequestState.output>> {
      try {
        const { stdout } = await run("gh", ["pr", "view", url, "--json", "state,isDraft,headRefOid"], {
          signal, timeout: 5_000, maxBuffer: 8_192,
        });
        const { state, isDraft, headRefOid } = pullRequest.parse(JSON.parse(stdout));
        const status = state === "OPEN" ? isDraft ? "draft" : "open" : state === "MERGED" ? "merged" : "closed";
        return { kind: "available", state: status, ...(headRefOid && { commitSha: headRefOid }) };
      } catch (error) {
        if (signal.aborted) throw signal.reason;
        const failure = error as { code?: string | number; killed?: boolean };
        if (failure.code === "ENOENT") return { kind: "missing_cli" };
        if (failure.code === 4) return { kind: "auth_required" };
        if (failure.killed) return { kind: "timeout" };
        return { kind: "unavailable" };
      }
    },
  },
});

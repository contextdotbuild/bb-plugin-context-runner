import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { experimental_defineHostEntry } from "@get-bb/plugin-sdk/host";
import { z } from "zod";
import { hostContract } from "./src/rpc.ts";

const run = promisify(execFile);
const pullRequest = z.object({ state: z.enum(["OPEN", "CLOSED", "MERGED"]), isDraft: z.boolean() });

export default experimental_defineHostEntry({
  contract: hostContract,
  handlers: {
    async gitSupport({ path }, { signal }): Promise<z.infer<typeof hostContract.gitSupport.output>> {
      try {
        const { stdout } = await run("git", ["-C", path, "rev-parse", "--is-inside-work-tree"], {
          signal, timeout: 2_000, maxBuffer: 4_096,
        });
        signal.throwIfAborted();
        return { git: stdout.trim() === "true" ? true : "unknown" };
      } catch (error) {
        signal.throwIfAborted();
        const failure = error as { code?: number; stderr?: string };
        if (failure.code === 128 && /not a git repository/i.test(failure.stderr ?? "")) return { git: false };
        return { git: "unknown" };
      }
    },
    async pullRequestState({ url }, { signal }): Promise<z.infer<typeof hostContract.pullRequestState.output>> {
      try {
        const { stdout } = await run("gh", ["pr", "view", url, "--json", "state,isDraft"], {
          signal, timeout: 5_000, maxBuffer: 8_192,
        });
        const { state, isDraft } = pullRequest.parse(JSON.parse(stdout));
        const status = state === "OPEN" ? isDraft ? "draft" : "open" : state === "MERGED" ? "merged" : "closed";
        return { kind: "available", state: status };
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

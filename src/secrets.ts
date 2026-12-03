import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { chmod, lstat, mkdir, open, readFile, realpath, rename, unlink } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { promisify } from "node:util";
import { RunnerError } from "./oauth.ts";

// BB 0.47.1's secret settings already used these filenames in this directory.
type Secret = "credentials" | "pendingBrowser";
const missing = (error: unknown) => (error as NodeJS.ErrnoException)?.code === "ENOENT";
const run = promisify(execFile);

type ReadAccounts = (path: "/etc/passwd" | "/etc/group") => Promise<string>;

function accountEntries(contents: string) {
  return contents.split("\n")
    .filter(line => line.trim() && !line.trimStart().startsWith("#"))
    .map(line => line.split(":"));
}

function isPrivateGroup(uid: number, gid: number, passwd: string, group: string) {
  const users = accountEntries(passwd);
  const groups = accountEntries(group);
  // macOS includes negative IDs for system accounts such as nobody.
  const accountId = /^-?\d+$/;
  if (users.some(([name, , id, primaryGid, ...rest]) =>
    !name || !accountId.test(id) || !accountId.test(primaryGid) || rest.length !== 3)) return false;
  if (groups.some(([name, , id, ...rest]) =>
    !name || !accountId.test(id) || rest.length !== 1)) return false;

  const primaryUsers = users.filter(entry => Number(entry[3]) === gid);
  const matchingGroups = groups.filter(entry => Number(entry[2]) === gid);
  if (primaryUsers.length !== 1 || Number(primaryUsers[0][2]) !== uid || matchingGroups.length !== 1) return false;

  const members = matchingGroups[0][3];
  return members === "" || members.split(",").every(member => member === primaryUsers[0][0]);
}

async function hasModeOnlyPermissions(path: string) {
  // Linux ls marks extended ACLs with '+'. On macOS, -e lists ACLs even
  // when '@' in the mode column indicates extended attributes.
  const flags = process.platform === "darwin" ? "-bdlen" : "-bdln";
  const { stdout } = await run("/bin/ls", [flags, "--", path]);
  return /^d[rwxstST-]{9}[.@]? [^\r\n]+\n$/.test(stdout);
}

export class Secrets {
  constructor(
    private readonly dataDir: string,
    private readonly pluginId: string,
    private readonly readAccounts: ReadAccounts = path => readFile(path, "utf8"),
  ) {}

  private unsafe(detail = "") {
    return new RunnerError("Context Runner secret storage has an unsafe path or permissions." + detail);
  }

  private async directory(create: boolean) {
    if (!/^[\w-]+$/.test(this.pluginId)) throw this.unsafe();
    const configuredRoot = resolve(this.dataDir);
    // Resolve aliases above BB's data directory. lstat still checks the data directory itself.
    const root = join(await realpath(dirname(configuredRoot)), basename(configuredRoot));
    const plugins = join(root, "plugins");
    const plugin = join(plugins, this.pluginId);
    const secrets = join(plugin, "secrets");
    const owner = process.getuid?.();
    const group = process.getgid?.();
    let privateGroup: boolean | undefined;
    let privateParent = false;
    for (const path of [root, plugins, plugin, secrets]) {
      if (create && path !== root) {
        await mkdir(path, { mode: 0o700 }).catch(error => {
          if (error.code !== "EEXIST") throw error;
        });
      }
      const info = await lstat(path).catch(error => {
        if (!create && path !== root && missing(error)) return undefined;
        throw error;
      });
      if (!info) return undefined;
      if (!info.isDirectory() || info.uid !== owner || (info.mode & 0o002)) throw this.unsafe();
      if (info.mode & 0o020) {
        const modeOnly = await hasModeOnlyPermissions(path).catch(() => {
          throw this.unsafe(" Could not check the directory for extended access permissions.");
        });
        if (!modeOnly) throw this.unsafe();
      }
      // A legacy secrets directory can be tightened behind an owner-only ancestor.
      if ((info.mode & 0o020) && !(path === secrets && privateParent)) {
        if (info.gid !== group) throw this.unsafe();
        if (privateGroup === undefined) {
          const [passwd, groups] = await Promise.all([
            this.readAccounts("/etc/passwd"), this.readAccounts("/etc/group"),
          ]).catch(() => { throw this.unsafe(" Could not read the local account files to verify group privacy."); });
          privateGroup = isPrivateGroup(info.uid, info.gid, passwd, groups);
        }
        if (!privateGroup) throw this.unsafe();
      }
      if (path === secrets && (info.mode & 0o7777) !== 0o700) await chmod(path, 0o700);
      privateParent ||= (info.mode & 0o011) === 0;
    }
    return secrets;
  }

  async read(name: Secret) {
    const directory = await this.directory(false);
    if (!directory) return undefined;
    const file = await open(join(directory, name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
      .catch(error => { if (!missing(error)) throw error; });
    if (!file) return undefined;
    try {
      const info = await file.stat();
      if (!info.isFile() || info.uid !== process.getuid?.() || info.nlink !== 1 ||
          (info.mode & 0o777) !== 0o600) throw this.unsafe();
      return await file.readFile("utf8");
    } finally {
      await file.close();
    }
  }

  async write(name: Secret, value: string) {
    const directory = (await this.directory(true))!;
    const path = join(directory, name);
    const temporary = join(directory, `.${name}.${randomUUID()}.tmp`);
    const file = await open(temporary,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try {
      try {
        await file.chmod(0o600);
        await file.writeFile(value, "utf8");
      } finally {
        await file.close();
      }
      await rename(temporary, path);
    } finally {
      await this.unlink(temporary);
    }
  }

  async clear(name: Secret) {
    const directory = await this.directory(false);
    if (directory) await this.unlink(join(directory, name));
  }

  private async unlink(path: string) {
    await unlink(path).catch(error => { if (!missing(error)) throw error; });
  }
}

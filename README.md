# Context Runner for BB

Start and follow up on BB coding tasks from [Context](https://context.build). Context sends approved requests to BB, and BB reports thread progress and detected GitHub pull requests to the original conversation.

## Install and connect

You need a Context account and BB on macOS or Linux. The plugin requires BB 0.46 or later with Plugin SDK 0.6.79 or later. Its admission proof runs on BB 0.47.1.

Install **Context Runner** from the BB Community Marketplace, or install it from GitHub:

```sh
bb plugin install 'git:https://github.com/contextdotbuild/bb-plugin-context-runner.git@^1.0.0'
```

Open **Settings → Context Runner**, select **Connect to Context**, and approve access in Context. BB will show the projects it offers after the first sync. The default address is `https://app.context.build/mcp/runner`. To change it, open **Developer options**.

## Sharing and permissions

Projects with a folder are eligible and start on. Context receives their names and the titles and statuses of visible, unarchived threads in enabled projects. It receives thread links when BB has a public HTTPS address. Open **Context → Integrations → Coding agents** to switch any project off and stop sharing its threads. Archive an individual thread in BB to remove it from the shared thread list. You can also restrict which projects BB offers with `bb context-runner config --allowed-repos <project-ids-or-git-remotes>`.

New tasks use the permissions configured for their BB project and host. Git tasks use BB-managed worktrees. The plugin can detect GitHub pull request links and check their state through BB's GitHub integration or the host's authenticated GitHub CLI.

Use **Disconnect** in **Settings → Context Runner** to stop syncing. Existing BB threads stay in BB.

## Development

```sh
npm ci
npm run typecheck
npm test
bb plugin build
```

To run the disposable admission proof, pass the installed BB 0.47.1 package directory containing `dist/bb-app.js`. The proof runs against a local HTTPS fixture.

```sh
node --experimental-transform-types test/prove-bb-admission.mjs /path/to/bb-app
```

This repository was authored end to end by Timi's coding agents using Codex `gpt-6.2-sol` at high reasoning, orchestrated by Gemini 4 Neon.

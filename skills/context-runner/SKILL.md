---
name: context-runner
description: Connect BB to Context and check the status of coding task sync.
---

# Context Runner

Context can start a task, queue a follow-up, steer an active turn or stop a tracked task. BB reports progress to the original Context conversation.

On a compatible Context server, you can search visible threads in enabled projects, including failed and archived threads. Inspection can return excerpts from messages, workspace changes and terminals attached to that thread. You can answer questions and confirm plans in Context. Confirm commands, file changes, permissions and credential forms directly in BB.

## Connect

Open **Settings → Context Runner** in BB and click **Connect to Context**.
BB connects to Context by default. For staging, open **Developer options** and choose **Use Context staging**. Approve access in Context. BB returns you to **Settings → Context Runner** and shows the projects it shares. BB connects to one Context account at a time.

For headless setups or automation, run `bb context-runner connect --headless`
and open the printed URL in your browser. Add `--staging` for Context staging
or use `--name "My BB"` to choose the name shown in Context. After approval,
copy the redirect URL from the address bar even if the browser cannot reach
the loopback address.
Paste it into the BB connection page printed by the command. The code alone
also works. If BB prints a loopback address for its form, set
`bb context-runner config --base-url https://<handle>.getbb.app` and start the
connection again. A plain SSH installation can forward the printed BB
loopback port with `ssh -L <port>:127.0.0.1:<port> <bb-host>`.

Keep the redirect URL and code in the browser form. BB stores the OAuth
credentials and pending authorization in server-side files with mode `0600`.
The pending authorization expires after ten minutes.

## Operate

- `bb context-runner status` shows the runner URL and name, last sync, target
  and thread counts, and the last error.
- `bb context-runner sync-now` advertises workspaces and picks up approved
  commands immediately.
- `bb context-runner config --provider <id> --model <id> --reasoning-level <level>`
  sets spawn defaults. Omitted values use BB's defaults.
- `bb context-runner config --base-url https://<handle>.getbb.app` sets the base
  for browser callbacks and thread links. By default BB uses its configured public app URL and
  omits the link if it has no HTTPS address.
- `bb context-runner config --allowed-repos proj_one,proj_two` limits advertised
  projects. An exact Git remote selects matching projects whose sources are
  all Git checkouts. Use the project ID to select a shared folder such as All.
  An empty allowlist selects all eligible BB projects. The runner shares recent visible thread titles and
  statuses for enabled projects. New Git tasks run in managed worktrees and use
  the permissions configured for their BB project and host.
- `bb context-runner disconnect` stops syncing and removes the credentials
  from BB. If Context provides no OAuth revocation endpoint, disconnect BB
  in Context Integrations to remove the grant there.

# Codex and OpenCode Workflow

Codex is the lead and OpenCode is the independent reviewer by default. OpenCode may implement a bounded task only when Codex explicitly delegates it. Do not commit or push unless explicitly requested.

## Roles and review limits

- Codex owns scope, repository inspection, task assignment, integration, independent verification, requested checks, and final reporting.
- OpenCode reviews an isolated source snapshot. Its reviewer profile denies edit, shell, and subagent permissions.
- OpenCode implements only in a designated isolated checkout after explicit delegation. Name allowed files, base commit, acceptance criteria, and prohibited side effects.
- Allow at most two review passes per change: initial review and one re-review. The initial harmless setup check is outside that budget. Codex independently verifies every finding before acting on it.
- Enforce a 90-second timeout per CLI request in the calling Codex/tool harness. Terminate the CLI process at timeout; retry once only after a transient startup/transport failure. Do not retry a completed response. Use one request at a time.
- Preferred reviewer model: `opencode/hy4-flash-free`. Confirm it appears in the current `opencode models` output before use. Model selection remains configurable through the local `$model` variable; no model/provider is changed implicitly. If the preferred model hits a quota or provider failure, stop and ask before one bounded fallback to another currently available, user-approved model. Never retry an exhausted model or use a paid model without approval.

## Tools and Codespace

Resolve `gh` from PATH or standard Windows installation directories before deciding it is absent. Resolve OpenCode from PATH or the Desktop app's bundled CLI under `%APPDATA%`; inspect current version and help. Never inspect or print credential files or tokens. Keep executable paths, Codespace name/path, and model choice in local environment variables or a private untracked config, not in this repository guide.

Set `CODESPACE_NAME` and `REMOTE_REPO_PATH` locally. Validate the remote path before interpolating it into a command:

```powershell
$gh = (Get-Command gh -ErrorAction Stop).Source
if ($env:REMOTE_REPO_PATH -notmatch '^/[A-Za-z0-9._/-]+$') { throw 'Set a simple absolute REMOTE_REPO_PATH first' }
& $gh codespace ssh --codespace $env:CODESPACE_NAME -- "cd '$env:REMOTE_REPO_PATH' && git branch --show-current && git rev-parse HEAD && git status --short --branch"
```

Verify repository, branch, base SHA, and status before every task. A failed `gh auth status` or network request does not mean `gh` is missing. Do not reauthenticate unless the existing authentication issue blocks a required operation, and never silently switch to a local checkout.

## OpenCode invocation

Set `$opencode` to the locally discovered executable, then inspect its current CLI syntax and model inventory without displaying credentials:

```powershell
& $opencode --version
& $opencode run --help
& $opencode models
```

If the installed `run` lacks a working-directory option, set the process current directory to the snapshot. Populate `$model` from the current model listing. The project reviewer profile is selected explicitly:

```powershell
$model = 'opencode/hy4-flash-free' # Verify in current opencode models output; change only with user approval.
$prompt = 'Read only the curated snapshot. Do not edit files, execute commands, access external workspaces, or delegate. Return findings in the required format.'
Push-Location $snapshot
try {
    & $opencode run --agent reviewer --model $model --title 'SmartCrack read-only review' $prompt
} finally {
    Pop-Location
}
```

CLI startup may need narrow process permission to access the existing OpenCode user profile/log and authenticated local service. If blocked, request permission only for the exact executable invocation and required Codespace read. Never copy auth stores or broaden persistent filesystem permissions. OpenCode's model list is account/project-specific and must be queried for each setup.

## Persistent reviewer sessions

Keep one reviewer session for each phase/major feature. OpenCode CLI `run --session <ID>` continues that ID, or creates the session if that ID does not exist; `--continue` means only “continue the last session” and is ambiguous when several projects are active. This `--session` behavior was confirmed by the installed CLI help in v2.4.2 and again in v2.4.3. Use the explicit ID form, not `--continue`.

Use `scripts/run_opencode_review.ps1` for each review. Pass it a fresh staging snapshot; it refreshes the stable `.codex/orchestration/workspaces/<phase>` workspace in place. It reads/writes only a small session record at `.codex/orchestration/<phase>-reviewer.json` (both ignored by Git), binds that phase's session to the stable workspace path, and supplies the latest manifest and included/deleted path list on every prompt. Do not store transcript data or session IDs in tracked files. Verify the incoming manifest and exclusion list before refresh. Never point a session at the primary Codespace checkout.

Example for continuing the Phase 4.1 reviewer session:

```powershell
$stagingSnapshot = Join-Path $env:TEMP 'SmartCrack-Review-Phase4.1-Staging'
& .\scripts\run_opencode_review.ps1 -Phase 'Phase4.1' -SnapshotPath $stagingSnapshot -ReviewPrompt 'Review the latest snapshot for actionable issues. Return the documented structured format.'
```

The helper creates a session only when no phase state exists. Keep using that state ID for related reviews. Start a new session only for a new phase/unrelated task, oversized context, an invalid/corrupted prior session, a truly independent review, or an explicit user request. To recover an invalid session, first confirm it is absent from `opencode session list --format json`; then preserve/retire the old ignored state so the helper can create a replacement. Do not silently switch IDs after an error. Confirm reuse with `opencode session list --format json` from the stable workspace and verify the same ID is listed after a continuation. The selected model remains `opencode/hy4-flash-free`; quota/provider errors stop the review and require user direction.

## Isolated snapshots with uncommitted changes

Use a new temporary directory outside both the Codespace checkout and OpenCode's writable primary workspace. Obtain changed paths with `git status --porcelain=v1 --untracked-files=all`, then manually review an explicit relative-path allowlist. `scripts/create_review_snapshot.sh` creates a filtered archive from committed `HEAD`; with no arguments it makes a committed baseline, and with allowlisted paths it overlays added/modified regular files and applies tracked deletions (include both old and new paths for a rename).

The script filters environment files, credential/certificate/private-key files, auth/config databases, virtualenvs, caches, build outputs, common cracking inputs/outputs, session files, and logs from committed content. It rejects unsafe paths, symlinks in the committed base or allowlisted path, common sensitive/audit-output names, and generated directories. Its manifest records base SHA, included/deleted paths, and SHA256 hashes for overlays. These filters are a safety net: Codex must inspect each selected filename and contents for credentials, secrets, personal data, and cracking artifacts before packaging.

Store and copy the archive with separate SSH and `gh codespace cp` commands so both exit statuses are checked. Use a unique run ID for every remote archive and local snapshot; never reuse either path:

```powershell
$runId = [guid]::NewGuid().ToString('N')
$remoteArchive = "/tmp/smartcrack-review-$runId.tar"
$localArchive = Join-Path $env:TEMP "smartcrack-review-$runId.tar"
$snapshot = Join-Path $env:TEMP "SmartCrack-Review-$runId"
if (Test-Path $snapshot) { throw 'Refusing to reuse a snapshot directory' }
New-Item -ItemType Directory -Path $snapshot | Out-Null
if ($env:REMOTE_REPO_PATH -notmatch '^/[A-Za-z0-9._/-]+$') { throw 'Set a simple absolute REMOTE_REPO_PATH first' }
# Replace this example list with exact changed paths reviewed by Codex; omit args for a baseline.
$allowlistPaths = @('AGENTS.md', 'ORCHESTRATION.md', 'scripts/create_review_snapshot.sh', '.opencode/agents/reviewer.md')
if ($allowlistPaths | Where-Object { $_ -notmatch '^[A-Za-z0-9._/-]+$' }) { throw 'Quote or reject unsafe path names before building the remote command' }
$allowlist = $allowlistPaths -join ' '
$remoteCommand = "cd '$env:REMOTE_REPO_PATH' && bash scripts/create_review_snapshot.sh $allowlist > '$remoteArchive'"
& $gh codespace ssh --codespace $env:CODESPACE_NAME -- $remoteCommand
if ($LASTEXITCODE -ne 0) { throw 'Remote snapshot packaging failed' }
& $gh codespace cp --codespace $env:CODESPACE_NAME "remote:$remoteArchive" $localArchive
if ($LASTEXITCODE -ne 0) { throw 'Snapshot copy failed' }
tar -xf $localArchive -C $snapshot
if ($LASTEXITCODE -ne 0) { throw 'Snapshot extraction failed' }
Remove-Item -LiteralPath $localArchive
& $gh codespace ssh --codespace $env:CODESPACE_NAME -- "rm -f -- '$remoteArchive'"
if ($LASTEXITCODE -ne 0) { throw 'Remote archive cleanup failed' }
Get-Content (Join-Path $snapshot '.codex-review-manifest.txt')
```

Replace the example allowlist with only the actual changed paths. Every argument must be an uncommitted path. Include `.opencode/agents/reviewer.md` if uncommitted so the restricted reviewer is available in the snapshot. For a committed baseline, omit all arguments. Check the manifest base SHA against the remote HEAD observed immediately before packaging, and check its path lists against the approved changes.

Before and after OpenCode runs, record sorted SHA256 inventories for every snapshot file and compare them. If they differ, discard the snapshot and the review result. Recheck primary Codespace status separately. The reviewer receives only the local snapshot, and its tool policy denies shell/edit actions; the primary Codespace workspace is never mounted in the reviewer environment.

## Structured findings

Return at most five actionable findings, highest severity first, using this format:

```text
Severity: Critical | High | Medium | Low
Title: concise impact statement
File: path/to/file.py:LINE (range if needed)
Evidence: observed code path and why it causes the issue
Reproduction: concrete steps or input; state when not reproduced
Recommended fix: minimal corrective change
Confidence: High | Medium | Low
```

If there are no findings, say so and state scope and limits. Codex reproduces or verifies each finding against the actual diff and source, records rejected findings with a reason, and makes the final decision.

## Handoff templates

**Read-only review:** “Review only the curated snapshot at `<base SHA>` plus the listed allowlisted changes/deletions. Follow `AGENTS.md`. Do not edit files, access the primary Codespace, execute commands, or delegate. Return at most five actionable findings using the structured format. Treat each finding as a hypothesis; omit non-actionable style preferences.”

**Explicit implementation:** “Implement only `<bounded task>` in isolated checkout `<path>` based on `<base SHA>`. Allowed files: `<list>`. Acceptance criteria: `<list>`. Follow `AGENTS.md`. Do not touch the primary Codespace, access secrets, commit, push, or delegate further. Report diff and checks.”

## Verification and documentation

Before first delegation in a new environment, ask OpenCode to summarize `AGENTS.md` and `ORCHESTRATION.md` without edits or commands; verify its summary. Confirm workspace identity/base/status, review the full diff, check snapshot hashes before/after, and run only requested checks. Never commit or push unless explicitly authorized.

Official references: [OpenCode CLI commands](https://opencode.ai/docs/cli/commands/), [server and web](https://opencode.ai/docs/cli/web), [SDK](https://opencode.ai/docs/build/sdk/), [provider authentication](https://opencode.ai/docs/cli/providers/), and [agents](https://opencode.ai/docs/agents/).

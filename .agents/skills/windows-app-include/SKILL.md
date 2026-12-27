---
name: windows-app-include
description: Verify AmneziaVPN Windows App Include, Directly UDP or HTTP/3, Xray IPv6, and the ON and OFF MSI jobs. Use for split routing changes and CI failures.
---

# Windows App Include

Start at the repository root with the Go version in `client/tests/windows/go.mod`.
Use these portable tests after changing routing. For runner or CI edits also run
the two simulations on Linux with Python 3 and PowerShell 7.

```sh
(cd recipes/windows-direct && go test -count=1 -mod=readonly -timeout=3m ./...)
(cd client/tests/windows && go test -count=1 -mod=readonly -timeout=8m ./...)
python3 -B client/tests/windows/testWindowsRunner.py
pwsh -NoProfile -NonInteractive -File client/tests/windows/testWindowsMsiFeedback.ps1
```

For an authorized push, locate the Deploy run for the exact commit. Inspect
the failed step and its annotation first. Keep the full logs private.

```sh
run=$(gh run list -w deploy.yml --commit "$(git rev-parse HEAD)" -L 1 --json databaseId --jq '.[0].databaseId // empty')
test -n "$run" && gh run view "$run" --json headSha,jobs --jq '.headSha, (.jobs[] | select(.conclusion != "skipped" or (.name | test("^(Detect-Changes|Directly |Build-Windows|Build Windows MSI|Verify Windows MSI|Test Windows desktop)"))) | [.databaseId,.name,.status,.conclusion] | @tsv)'
```

Match both build jobs to their own MSI verification jobs. Treat missing or
skipped jobs as unverified. Check the digest, GUI, installed probes and removal.
Check the Desktop job for required routing rows. Use native scripts only on
disposable GitHub-hosted Windows x64 with the workflow's runner checks.

Consult the relevant heading in `docs/windows-app-include.md`. Start with
“Automated routing checks” for scope or “Check both paths at the receiver”
for an isolated network trial. Report OS, build mode, protocol, address
families, skips and whether an independent receiver verified each path.

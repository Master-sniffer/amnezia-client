# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: 8c57f9c14fc57a0747061ba05e53b90b95ac7c84
- Goal: Resolve remaining [Windows App Include](windows-app-include.md) failures and verify compliance with Amnezia policy and upstream CI.
- Criteria: No 804/603, Qt timeouts, OFF HTTP/3 loss or other failures on first attempts. Preserve bounded cleanup and restrictions. Verify Directly, Via VPN, IPv6 and both MSI installations on Windows. Repeat GitHub Actions. Account for every upstream check, including skips.
- Transfer: CI changes committed. Push with this record and verify a fresh clone. See [handoff](../.agents/skills/continue-task/SKILL.md).
- Limits: Master-sniffer fork branch only. GitHub-hosted CI and isolated evaluation VM. Downloads allowed. No global changes, external publication or deadline. Only GPT-6.3 Astra if delegating.
- Evidence: Baseline da97d6f1 ON 1056/1056, OFF 934/936. [aa9258d7](https://github.com/Master-sniffer/amnezia-client/actions/runs/53150997865) both MSI installs passed on Server 2025, 24/24 cold HTTP/3 and Xray IPv6. Windows 959 passes, two skips. Linux 922 passes, six skips. Receipts amnezia-windows-aa9258d7.
- Interruption: Four VPS failures, Apple runner capacity. Added Docker readiness, safe error reporting, Intel builders and Server 2022 checks. Upstream c7323d9d inventory retained. Driver signing constraint in PR 2598.
- Next: Check Deploy for the pushed revision and net-owner-strict-01 on the isolated Server 2022 VM. Repeat installation, reboots, receiver paths and Qt. No signing credentials, subscription accounts or independent VPS.

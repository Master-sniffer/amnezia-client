# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: 37285e7ee230e5b2d4198a4c6acc4cb6393ae005
- Goal: Resolve remaining [Windows App Include](windows-app-include.md) failures and verify compliance with Amnezia policy and upstream CI.
- Criteria: No 804/603, Qt timeouts, OFF HTTP/3 loss or other failures on first attempts. Preserve bounded cleanup and restrictions. Verify Directly, Via VPN, IPv6 and both MSI installations on Windows. Repeat GitHub Actions. Account for every upstream check, including skips.
- Transfer: Code commit plus this record. Verify origin and clean clone. See [handoff](../.agents/skills/continue-task/SKILL.md).
- Limits: Master-sniffer fork branch only. GitHub-hosted CI and isolated evaluation VM. Downloads allowed. No global changes, external publication or deadline. Only GPT-6.3 Astra if delegating.
- Evidence: Baseline da97d6f1 OFF 934/936. [53172526747](https://github.com/Master-sniffer/amnezia-client/actions/runs/53172526747) succeeded after ARM capacity retry. 36 jobs passed, six skipped. ON/OFF 2022/2025 cold HTTP/3 48/48. Windows Qt 960 passes including 38 mandatory, Linux 922, macOS 170 each, VPS 51. Skips and checks in amnezia-windows-7670a678.
- Interruption: 7670a678 Server 2022 TCG 3801e6a419b8 exited 139. VM e830aaf961a6 ON verified. Qt AWG2 failed, AWG/Xray late. GUI full 804 then 101. Via 105 after stop and capability timeout after restart. Xray 72/72 after retries, Via 603 then disconnected at 44.743s. See windows-2022/{westmere,via-start-stop,qt-times,routing}.json.
- Local: Xray release model 8/8, five mutants rejected. Two Qt suites and 14 reporter tests passed. Delayed Qt sources both ready at 3.45s, second correctly rejected at 2.7s.
- Next: Check push-triggered deploy.yml by SHA. Verify 43 required Windows cases and both MSI modes including OFF and reboots. Check receiver 19184, VM 89743, test_common 71359 first. Pending KVM licensing, SIGTERM and idle Mullvad. PR 2598 signing. No subscription accounts, signing credentials or dedicated VPS.

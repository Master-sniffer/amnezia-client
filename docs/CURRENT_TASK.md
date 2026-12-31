# Windows App Include

- Status: active
- Branch: codex/windows-include-activation
- Revision: d1a787c02fcaadd8eb8121f6825de901ae621e09
- Goal: Fix four [Windows App Include](windows-app-include.md) failures, starting with ON automatic startup.
- Criteria: Automatic service, driver and expected pipe after reboot. Resolve Xray 101/804, AWG2 adapter timeout and stuck Disconnecting. Keep startup cleanup, saved selections, Directly HTTP/3, Xray IPv6 and Via VPN. Verify CI, both MSIs and upgrades on final revision.
- Transfer: Code revision above plus this record. Check the branch tip and any local evidence per the [handoff](../.agents/skills/continue-task/SKILL.md).
- Limits: Commit and push only this fork branch as Master-sniffer. GitHub-hosted CI, isolated Windows Server 2022 Evaluation and GPT-6.3 Astra allowed. No global changes or new dependencies. No deadline.
- Evidence: Baseline 52538966010 had 1824 receipts after retries, ON failed twice with SCM 7009/7000. [Deploy 53052554305](https://github.com/Master-sniffer/amnezia-client/actions/runs/53052554305) passed four Directly jobs. MSVC ignored DELAYLOAD (LNK4199), OFF failed the idle module check. New ON/OFF cross-build objects have no Xray imports. Linux keeps all six.
- Interruption: Isolated amnezia-local-win22 preflight net-preflight-ff1afb51-01 started. New packages unverified.
- Next: Identify Deploy for the branch tip. Verify digests, idle modules and reboots before GUI startup. Check saved lists and independent receiver.

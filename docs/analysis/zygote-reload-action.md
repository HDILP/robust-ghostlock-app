# Zygote reload after a run — plan (2026-11-28)

Status: **approved by the user ("做进去"), implemented in the app layer only.** Not an attack-path
change: no native source, no profile/wire field, no route. The root command runs through KernelSU's
own `su` after the run, not through the exploit's root shell.

## 现状与问题

On a 5.10.226 OPlus device the chain reaches a uid-0 root shell, unloads `oplus_security_guard`, and
`ksud late-load` brings KernelSU up (run `20261128-152138`: `GUARD-UNLOAD … after=0`, `late-load
exit=0`, `[+] KernelSU module loaded`, `DFRC=0`). What the run does **not** do is give zygote-hooking
modules a zygote that started after KernelSU was loaded:

- KernelSU is an LKM here, so it is loaded *after* boot; `post-fs-data` / `service` already passed.
- `ksud late-load` replays the stages but does not restart zygote, and the run's own root shell
  (`u:r:oppo_shell:s0`) loses `/proc/modules`, `/data/adb` and `dmesg` at the module's
  `setenforce(true)`, so it cannot restart anything either.
- Result on the device: `zygote` and `system_server` keep their boot pids, and Zygisk Next never
  injects — its own `log/znctx` and `log/modules_info` stopped at the last working boot
  (2026-11-22 17:06), while today's logcat carries no `zn-daemon` line. The working sample from
  2026-11-22 shows the missing step: a `stop` restarted the framework, then `zn-daemon64` attached
  init, the payload loaded, and the new zygote preloaded `zygisk_lsposed`.

So the missing step is: **replay the KernelSU stages, then restart zygote — as root in the ksu
domain, after the enforcing flip.**

## 设计

One explicit action on the app side, never automatic:

1. The run-log sheet shows `让模块生效` next to the verdict after **any** finished run, and the home
   shows the same entry as a card so it stays reachable after the sheet is closed. Not only a
   "success": the run verdict reads `/proc/modules` after the enforcing flip and is known to report
   failure on a run that did get root (`docs/analysis/device-gates/oplus-5.10.226-ksu-2026-11-15.md`),
   so gating on it would hide the action exactly when it is needed. The action probes for `su` and
   reports its own failure.
2. Tapping asks for confirmation (a new `DialogType.ZYGOTE_RELOAD`), because every app — including
   this one — is killed by the restart.
3. The repository runs, through KernelSU's `su`:

   ```
   su -c '<ksud> post-fs-data; <ksud> services; sleep 2; setprop ctl.restart zygote'
   ```

   - `su` is resolved from `/data/adb/ksu/bin/su`, `/system/bin/su`, `/debug_ramdisk/su`, then
     `PATH`. KernelSU's manager answers the grant prompt; uid 0 is always allowed.
   - `ksud` is resolved from `/data/adb/ksu/bin/ksud`, then the copy the run already staged in the
     app's files dir.
   - The stages are non-fatal (`;`), and the two-second pause exists only so the app can log the
     verdict before it is killed.
4. Every line is logged into the run sheet, and failures become a toast with the reason (no `su`,
   exit code).

Why the app and not the root script: the script's shell has already lost its access at the enforcing
flip, and restarting zygote from inside the run would kill the app before `DFRC` and the verdict
reach it. The app's `su` path enters `u:r:ksu:s0`, which is the domain that survives the flip.

## 影响文件

- `data/ZygoteReload.kt` (new): the command shape, pure and unit-tested.
- `domain/model/GhostlockModels.kt`: `ZygoteReloadOutcome`.
- `domain/repository/GhostlockRepository.kt`: `reloadZygote(onLog)`.
- `data/AndroidGhostlockRepository.kt`: resolution + `ProcessBuilder` + log relay.
- `ui/GhostlockViewModel.kt`: the confirm dialog, the action, the log lines.
- `ui/GhostlockUI.kt`: `DialogType.ZYGOTE_RELOAD`, the sheet button, the home card.
- `res/values/strings.xml` + `res/values-zh/strings.xml`: the new strings.
- `app/src/test/kotlin/.../ZygoteReloadTest.kt`: command-shape test.

## 验证

- `./gradlew :app:testDebugUnitTest --tests '*ZygoteReloadTest'` (needs an Android SDK; run on CI or
  a machine with the SDK).
- CI `:app:assembleRelease` is the compile gate.
- Device: after a run, tap the action; expect `post-fs-data rc=…`, `services rc=…`,
  `zygote-restart rc=…`, one restart of every app, and then
  `/data/adb/modules/zygisksu/bin/zygiskd64 status` showing `zygote_states:1`.

## 风险与边界

- The restart kills every app, this one included: the sheet's log is retained on the device, but the
  live screen goes away. The confirmation dialog says so.
- If the user denies the manager's `su` prompt, the action logs the refusal and changes nothing.
- If Zygisk Next's own install is damaged (on this device `zygisksu/module.prop` is empty and the
  manager lists no version), the reload cannot repair it — reinstall Zygisk Next separately.
- LSPosed modules with `system` scope can crash-loop `system_server` after a zygote restart; that is
  a Zygisk-side hazard this action does not change, and the confirmation names the restart.

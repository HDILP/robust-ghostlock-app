package com.ghostlock.app.data

import java.io.File

/**
 * The command shape of the post-run "apply KernelSU modules" action.
 *
 * KernelSU is an LKM here, so it is loaded after boot and its `post-fs-data` /
 * `service` stages have already passed; `ksud late-load` replays them but leaves
 * the zygote that started at boot in place. Zygote-hooking modules (Zygisk Next,
 * LSPosed) need a zygote that started *after* the module was loaded, so the
 * action replays the stages once more and then restarts zygote alone.
 *
 * Not `stop`/`start` (that also takes SurfaceFlinger and the launcher down) and
 * not `ksud soft-reboot` (that unloads the LKM and loses root). The caller runs
 * the argv through KernelSU's `su`: `u:r:ksu:s0` is the domain that keeps its
 * access after the module's `setenforce(true)`, which is exactly what the run's
 * own root shell loses. See `docs/analysis/zygote-reload-action.md`.
 */
object ZygoteReload {
    /** Lets the caller flush its log before zygote takes it down. */
    const val RestartDelaySeconds = 2

    /* The manager's grant prompt is part of the flow; leave room for it. */
    const val TimeoutSeconds = 90L

    /** KernelSU first, then the paths Magisk and an LKM install use. */
    val suCandidates = listOf(
        "/data/adb/ksu/bin/su",
        "/system/bin/su",
        "/debug_ramdisk/su",
    )

    /**
     * KernelSU's own ksud first, then the copy the run already staged in the
     * app's files dir (the manager's libksud.so, renamed by `stageKsud`).
     */
    fun ksudCandidates(appFilesDir: File): List<File> = listOf(
        File("/data/adb/ksu/bin/ksud"),
        File(appFilesDir, "ksud"),
    )

    /**
     * The script handed to `su -c`. Every step is `;`-joined on purpose: a
     * module's failing stage must not stop the restart, and each step reports
     * its own exit code into the run log. [delaySeconds] 0 restarts at once.
     */
    fun shellScript(ksudPath: String, delaySeconds: Int = RestartDelaySeconds): String =
        buildString {
            val ksud = shellQuote(ksudPath)
            append("echo ksud=").append(ksud).append('\n')
            append(ksud).append(" post-fs-data; echo post-fs-data rc=\$?\n")
            append(ksud).append(" services; echo services rc=\$?\n")
            if (delaySeconds > 0) append("sleep ").append(delaySeconds).append('\n')
            append("setprop ctl.restart zygote; echo zygote-restart rc=\$?\n")
        }

    fun argv(
        suPath: String,
        ksudPath: String,
        delaySeconds: Int = RestartDelaySeconds,
    ): List<String> = listOf(suPath, "-c", shellScript(ksudPath, delaySeconds))

    /**
     * Single-quote for POSIX sh. The paths are fixed, but the app must not
     * assume that, and the staged copy lives under a path the user could change.
     */
    private fun shellQuote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}

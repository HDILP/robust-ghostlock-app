package com.ghostlock.app.data

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The reload command is the whole contract with KernelSU: replay the stages,
 * then restart zygote and nothing else. A wrong order, or an `&&` that lets a
 * failing stage skip the restart, leaves Zygisk without its zygote — the exact
 * state this action exists to fix.
 */
class ZygoteReloadTest {
    @Test
    fun `the stages run before the zygote restart`() {
        val script = ZygoteReload.shellScript("/data/adb/ksu/bin/ksud")
        val postFsData = script.indexOf("post-fs-data")
        val services = script.indexOf("services")
        val restart = script.indexOf("setprop ctl.restart zygote")
        assertTrue(postFsData in 0 until services)
        assertTrue(services in 0 until restart)
    }

    @Test
    fun `a failing stage does not short-circuit the restart`() {
        val script = ZygoteReload.shellScript("/data/adb/ksu/bin/ksud")
        assertFalse(script.contains("&&"))
        assertTrue(script.contains("post-fs-data rc=\$?"))
        assertTrue(script.contains("services rc=\$?"))
        assertTrue(script.contains("zygote-restart rc=\$?"))
    }

    @Test
    fun `the pause exists only when one is asked for`() {
        assertTrue(ZygoteReload.shellScript("/data/adb/ksu/bin/ksud", delaySeconds = 2).contains("sleep 2"))
        assertFalse(ZygoteReload.shellScript("/data/adb/ksu/bin/ksud", delaySeconds = 0).contains("sleep"))
    }

    @Test
    fun `su receives the whole script as one argument`() {
        val argv = ZygoteReload.argv("/data/adb/ksu/bin/su", "/data/adb/ksu/bin/ksud")
        assertEquals(3, argv.size)
        assertEquals("/data/adb/ksu/bin/su", argv[0])
        assertEquals("-c", argv[1])
        assertTrue(argv[2].startsWith("echo ksud="))
    }

    @Test
    fun `a path with a quote stays one shell word`() {
        val script = ZygoteReload.shellScript("/a b/it's ksud")
        assertTrue(script.contains("'/a b/it'\\''s ksud' post-fs-data"))
    }

    @Test
    fun `ksud falls back to the copy the run staged`() {
        val dir = File("/data/user/0/com.ghostlock.app/files")
        val candidates = ZygoteReload.ksudCandidates(dir)
        assertEquals("/data/adb/ksu/bin/ksud", candidates[0].path)
        assertEquals(File(dir, "ksud").path, candidates[1].path)
    }
}

package com.vijyvj.vantivirus

import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Runs on a real or virtual phone, with the published lists. */
class PhoneTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun checksInstalledAppsAndFiles() {
        val definitions = Definitions(File(context.cacheDir, "definitions"))
        definitions.update()
        val lists = definitions.load()

        val apps = AppScanner(context, lists).scan()
        assertTrue(apps.checked > 20)
        assertEquals(emptyList<Finding>(), apps.findings.filter { it.isThreat })

        val folder = File(context.cacheDir, "scan").apply { mkdirs() }
        File(folder, "eicar.txt").writeText(
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!\$H+H*"
        )
        File(folder, "good.txt").writeText("hello")
        val files = scanFiles(folder, lists)
        assertEquals(listOf("eicar.txt"), files.findings.map { it.title })
        assertEquals(2, files.checked)
    }
}

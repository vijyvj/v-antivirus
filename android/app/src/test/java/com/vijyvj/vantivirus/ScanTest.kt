package com.vijyvj.vantivirus

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.net.ServerSocket
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

private const val NO_APPS = """{"packages":{},"certificates":{},"samples":{}}"""

/** Builds a file list the way tools/definitions.py does. */
fun fileList(vararg bad: Pair<ByteArray, String>): ByteArray {
    val names = bad.map { it.second }.distinct().sorted()
    val bytes = ByteArrayOutputStream()
    val out = DataOutputStream(bytes)
    out.writeBytes("VAF1")
    out.writeShort(names.size)
    names.forEach { out.writeByte(it.length); out.writeBytes(it) }
    out.writeInt(bad.size)
    bad.map { (data, name) -> fingerprint(data.inputStream()) to name }
        .sortedBy { it.first.md5.toHex() }
        .forEach { (print, name) ->
            out.write(print.md5, 0, 8)
            out.writeInt(print.size.toInt())
            out.writeShort(names.indexOf(name))
        }
    return bytes.toByteArray()
}

class ScanTest {
    @get:Rule val temporary = TemporaryFolder()

    @Test fun findsEveryListedFileAndNothingElse() {
        val bad = List(300) { "bad file $it".toByteArray() }
        val list = FileList(fileList(*bad.map { it to "Test.Bad" }.toTypedArray()))
        bad.forEach { assertEquals("Test.Bad", list.find(fingerprint(it.inputStream()))) }
        assertEquals(null, list.find(fingerprint("good file 1".byteInputStream())))
    }

    @Test fun scansFolders() {
        val folder = temporary.newFolder("a", "b")
        File(folder, "bad.txt").writeText("evil")
        File(folder, "same size.txt").writeText("good")
        File(folder, "app.APK").writeText("an app")
        val sample = fingerprint("an app".byteInputStream()).sha256
        val apps = """{"packages":{},"certificates":{},"samples":{"$sample":"Malware"}}"""
        val lists = ThreatLists(FileList(fileList("evil".toByteArray() to "Test.Evil")), AppsList(apps))
        val result = scanFiles(temporary.root, lists)
        assertEquals(3, result.checked)
        assertEquals(
            setOf("bad.txt" to "Test.Evil", "app.APK" to "Malware"),
            result.findings.map { it.title to it.reason }.toSet(),
        )
    }

    @Test fun updateDownloadsOnceAndKeepsGoodLists() {
        val site = temporary.newFolder("site")
        val phone = File(temporary.root, "phone")
        fun publish(files: ByteArray, sum: String = sha256(files)) {
            File(site, "files.bin").writeBytes(files)
            File(site, "apps.json").writeText(NO_APPS)
            File(site, "index.json").writeText(
                """{"files.bin":"$sum","apps.json":"${sha256(NO_APPS.toByteArray())}"}"""
            )
        }
        val definitions = Definitions(phone, site.toURI().toString())
        assertTrue(definitions.due)
        val good = fileList("evil".toByteArray() to "Test.Evil")
        publish(good)
        definitions.update()
        assertFalse(definitions.due)
        assertEquals(1, definitions.load().files.count)

        publish(good + 1, sum = "wrong")
        assertThrows(IOException::class.java) { definitions.update() }
        publish(good.copyOf(good.size - 3)) // Right sum, but cut short.
        assertThrows(IOException::class.java) { definitions.update() }
        assertEquals(1, definitions.load().files.count)
    }

    @Test fun triesAgainWhenTheServerIsBusy() {
        val answers = listOf("503 Busy", "200 OK")
        ServerSocket(0).use { server ->
            val visits = thread {
                for (answer in answers) server.accept().use { visitor ->
                    val request = visitor.getInputStream().bufferedReader()
                    while (!request.readLine().isNullOrEmpty()) Unit
                    visitor.getOutputStream().write(
                        "HTTP/1.1 $answer\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".toByteArray()
                    )
                }
            }
            val data = download("http://127.0.0.1:${server.localPort}/")
            visits.join()
            assertEquals("hello", data.decodeToString())
        }
    }

    /** Set DEFINITIONS to the output of tools/definitions.py to run this one. */
    @Test fun readsTheRealLists() {
        val folder = System.getenv("DEFINITIONS") ?: return
        val lists = ThreatLists.load(File(folder))
        assertTrue(lists.files.count > 400_000)
        val eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!\$H+H*"
        assertEquals("Eicar-Test-Signature", lists.find(fingerprint(eicar.byteInputStream())))
        assertEquals("Spyware: TheTruthSpy", lists.apps.findPackage("com.apspy.app"))
    }
}

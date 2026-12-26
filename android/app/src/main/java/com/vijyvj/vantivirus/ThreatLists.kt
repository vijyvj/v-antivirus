package com.vijyvj.vantivirus

import java.io.File
import java.io.InputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import org.json.JSONObject

/** Fingerprints of one file: two different sums over its bytes. */
class Fingerprint(val md5: ByteArray, val sha256: String, val size: Long)

fun fingerprint(input: InputStream): Fingerprint {
    val md5 = MessageDigest.getInstance("MD5")
    val sha256 = MessageDigest.getInstance("SHA-256")
    val buffer = ByteArray(64 * 1024)
    var size = 0L
    while (true) {
        val count = input.read(buffer)
        if (count < 0) break
        md5.update(buffer, 0, count)
        sha256.update(buffer, 0, count)
        size += count
    }
    return Fingerprint(md5.digest(), sha256.digest().toHex(), size)
}

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

/** Known bad files, from ClamAV. tools/definitions.py describes the format. */
class FileList(data: ByteArray) {
    private val names: List<String>
    private val keys: LongArray
    private val sizes: IntArray
    private val nameNumbers: ShortArray
    private val sortedSizes: IntArray

    init {
        val buffer = ByteBuffer.wrap(data)
        require(ByteArray(4).also(buffer::get).decodeToString() == "VAF1") {
            "Not a V Antivirus file list"
        }
        names = List(buffer.short.toInt() and 0xFFFF) {
            ByteArray(buffer.get().toInt() and 0xFF).also(buffer::get).decodeToString()
        }
        val count = buffer.int
        require(count >= 0 && buffer.remaining() == count * 14) {
            "The file list is cut short"
        }
        keys = LongArray(count)
        sizes = IntArray(count)
        nameNumbers = ShortArray(count)
        for (i in 0 until count) {
            // Flipping the top bit makes Long order match unsigned byte order,
            // which binarySearch needs.
            keys[i] = buffer.long xor Long.MIN_VALUE
            sizes[i] = buffer.int
            nameNumbers[i] = buffer.short
        }
        sortedSizes = sizes.copyOf().also { it.sort() }
    }

    val count get() = keys.size

    /** Most files have a size that no known threat has, so they need no reading. */
    fun mayContain(size: Long): Boolean =
        size in 0..Int.MAX_VALUE && sortedSizes.binarySearch(size.toInt()) >= 0

    fun find(file: Fingerprint): String? {
        val key = ByteBuffer.wrap(file.md5).long xor Long.MIN_VALUE
        val at = keys.binarySearch(key)
        if (at < 0 || sizes[at].toLong() != file.size) return null
        return names[nameNumbers[at].toInt() and 0xFFFF]
    }
}

/** Known bad and spying apps. */
class AppsList(json: String) {
    private val data = JSONObject(json)
    private val packages = data.getJSONObject("packages")
    private val certificates = data.getJSONObject("certificates")
    private val samples = data.getJSONObject("samples")

    fun findPackage(name: String): String? = packages.textOrNull(name)

    fun findCertificate(sha1: String): String? = certificates.textOrNull(sha1)

    fun findSample(sha256: String): String? = samples.textOrNull(sha256)

    private fun JSONObject.textOrNull(key: String) = if (has(key)) getString(key) else null
}

class ThreatLists(val files: FileList, val apps: AppsList) {
    fun find(file: Fingerprint): String? =
        apps.findSample(file.sha256) ?: files.find(file)

    companion object {
        fun load(folder: File) = ThreatLists(
            FileList(File(folder, "files.bin").readBytes()),
            AppsList(File(folder, "apps.json").readText()),
        )
    }
}

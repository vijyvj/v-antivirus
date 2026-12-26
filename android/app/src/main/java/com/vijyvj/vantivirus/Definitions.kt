package com.vijyvj.vantivirus

import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import org.json.JSONException
import org.json.JSONObject

const val REPOSITORY = "https://raw.githubusercontent.com/vijyvj/v-antivirus/"

/** Downloads one file. GitHub is sometimes busy for a moment, so it tries 3 times. */
fun download(address: String, limit: Int = 64 * 1024 * 1024): ByteArray {
    for (pause in listOf(2_000L, 6_000L)) {
        try {
            return downloadOnce(address, limit)
        } catch (_: ServerBusy) {
            Thread.sleep(pause)
        }
    }
    return downloadOnce(address, limit)
}

private class ServerBusy(code: Int) : IOException("The server answered $code")

private fun downloadOnce(address: String, limit: Int): ByteArray {
    val connection = URL(address).openConnection()
    connection.connectTimeout = 30_000
    connection.readTimeout = 30_000
    if (connection is HttpURLConnection) {
        val code = connection.responseCode
        if (code == 429 || code >= 500) throw ServerBusy(code)
        if (code != 200) throw IOException("The server answered $code")
    }
    return connection.getInputStream().use { input ->
        val data = input.readNBytesCompat(limit + 1)
        if (data.size > limit) throw IOException("The download is larger than expected")
        data
    }
}

private fun java.io.InputStream.readNBytesCompat(limit: Int): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val buffer = ByteArray(64 * 1024)
    while (out.size() < limit) {
        val count = read(buffer, 0, minOf(buffer.size, limit - out.size()))
        if (count < 0) break
        out.write(buffer, 0, count)
    }
    return out.toByteArray()
}

fun sha256(data: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(data).toHex()

/** The threat lists on this phone, and how they stay up to date. */
class Definitions(
    private val folder: File,
    private val source: String = REPOSITORY + "definitions/",
) {
    private val stamp = File(folder, "last-update")

    val ready get() = NAMES.all { File(folder, it).isFile }

    /** When the lists were last checked, in milliseconds. 0 means never. */
    val lastUpdate get() = stamp.lastModified()

    val due get() = !ready || System.currentTimeMillis() - lastUpdate !in 0 until UPDATE_EVERY

    fun load(): ThreatLists = synchronized(LOCK) { ThreatLists.load(folder) }

    /** Downloads only the lists that changed. */
    fun update() = synchronized(LOCK) {
        folder.mkdirs()
        try {
            val index = JSONObject(download(source + "index.json").decodeToString())
            val fresh = mutableMapOf<String, ByteArray>()
            for (name in NAMES) {
                val wanted = index.getString(name)
                val current = File(folder, name)
                if (current.isFile && sha256(current.readBytes()) == wanted) continue
                val data = download(source + name)
                if (sha256(data) != wanted) throw IOException("$name was damaged on the way")
                fresh[name] = data
            }
            // Read them before saving, so a bad list never replaces a good one.
            fresh["files.bin"]?.let(::FileList)
            fresh["apps.json"]?.let { AppsList(it.decodeToString()) }
            for ((name, data) in fresh) {
                val temporary = File(folder, "$name.new")
                temporary.writeBytes(data)
                if (!temporary.renameTo(File(folder, name))) throw IOException("Could not save $name")
            }
        } catch (error: JSONException) {
            throw IOException("The threat lists could not be read", error)
        } catch (error: RuntimeException) {
            throw IOException("The threat lists could not be read", error)
        }
        stamp.writeText("")
        stamp.setLastModified(System.currentTimeMillis())
    }

    companion object {
        private val NAMES = listOf("files.bin", "apps.json")
        private const val UPDATE_EVERY = 6 * 60 * 60 * 1000L
        private val LOCK = Any()
    }
}

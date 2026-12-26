package com.vijyvj.vantivirus

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import java.io.IOException
import org.json.JSONException
import org.json.JSONObject

/** Installs new versions of this app from its GitHub page. */
class AppUpdate(private val context: Context) {

    /** Returns the new version's name if Android was asked to install one. */
    fun installNewest(): String? {
        try {
            val latest = JSONObject(download(SOURCE + "latest.json").decodeToString())
            val version = latest.getString("version")
            if (latest.getInt("code") <= BuildConfig.VERSION_CODE) return null
            if (!Regex("""\d+\.\d+\.\d+""").matches(version)) throw IOException("Bad version")
            val data = download("${SOURCE}releases/V-Antivirus-$version.apk")
            if (sha256(data) != latest.getString("sha256")) {
                throw IOException("The new version was damaged on the way")
            }
            install(data)
            return version
        } catch (error: JSONException) {
            throw IOException("The version file could not be read", error)
        }
    }

    // Android itself refuses the file unless it has our signature.
    private fun install(data: ByteArray) {
        val installer = context.packageManager.packageInstaller
        val settings = PackageInstaller.SessionParams(
            PackageInstaller.SessionParams.MODE_FULL_INSTALL
        )
        settings.setAppPackageName(context.packageName)
        if (Build.VERSION.SDK_INT >= 31) {
            settings.setRequireUserAction(
                PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED
            )
        }
        installer.openSession(installer.createSession(settings)).use { session ->
            session.openWrite("app", 0, data.size.toLong()).use {
                it.write(data)
                session.fsync(it)
            }
            val mutable = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
            val answer = PendingIntent.getBroadcast(
                context,
                0,
                Intent(context, InstallReceiver::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or mutable,
            )
            session.commit(answer.intentSender)
        }
    }

    companion object {
        private const val SOURCE = REPOSITORY + "main/android/"
    }
}

/** Android calls this when it needs your yes for an update. */
class InstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -1)
        if (status != PackageInstaller.STATUS_PENDING_USER_ACTION) return
        @Suppress("DEPRECATION")
        val question = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT) ?: return
        question.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (MainActivity.visible) {
            context.startActivity(question)
        } else {
            notify(context, "A new version is ready", "Tap to install it.", question)
        }
    }
}

fun notify(context: Context, title: String, text: String, open: Intent) {
    val manager = context.getSystemService(NotificationManager::class.java)
    manager.createNotificationChannel(
        NotificationChannel("alerts", "Alerts", NotificationManager.IMPORTANCE_HIGH)
    )
    val tap = PendingIntent.getActivity(
        context,
        title.hashCode(),
        open,
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )
    manager.notify(
        title.hashCode(),
        Notification.Builder(context, "alerts")
            .setSmallIcon(R.drawable.icon)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(tap)
            .setAutoCancel(true)
            .build(),
    )
}

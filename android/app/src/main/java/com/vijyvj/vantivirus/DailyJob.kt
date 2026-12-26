package com.vijyvj.vantivirus

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread

/** Once a day: update the lists, check every app, and look for a new version. */
class DailyJob : JobService() {
    @Volatile private var stopped = false

    override fun onStartJob(params: JobParameters): Boolean {
        thread {
            val again = try {
                check()
                false
            } catch (_: IOException) {
                true // No connection, or GitHub was away. Try again later.
            }
            if (!stopped) jobFinished(params, again)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        stopped = true
        return true
    }

    private fun check() {
        val definitions = Definitions(File(filesDir, "definitions"))
        if (definitions.due) definitions.update()
        val threats = AppScanner(this, definitions.load()).scan({ stopped })
            .findings.filter { it.isThreat }
        if (stopped) return
        if (threats.isNotEmpty()) {
            notify(
                this,
                "Dangerous app found",
                threats.joinToString { it.title },
                Intent(this, MainActivity::class.java),
            )
        }
        if (packageManager.canRequestPackageInstalls()) AppUpdate(this).installNewest()
    }

    companion object {
        private const val ID = 1

        fun schedule(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java)
            if (scheduler.getPendingJob(ID) != null) return
            scheduler.schedule(
                JobInfo.Builder(ID, ComponentName(context, DailyJob::class.java))
                    .setPeriodic(24 * 60 * 60 * 1000L)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(true)
                    .build()
            )
        }
    }
}

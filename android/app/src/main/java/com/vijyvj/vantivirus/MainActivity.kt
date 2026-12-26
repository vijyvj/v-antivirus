package com.vijyvj.vantivirus

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import android.text.format.DateUtils
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.widget.Button
import android.widget.ListView
import android.widget.ProgressBar
import android.widget.SimpleAdapter
import android.widget.TextView
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var detail: TextView
    private lateinit var bar: ProgressBar
    private lateinit var footer: TextView
    private lateinit var buttons: List<Button>
    private val definitions by lazy { Definitions(File(filesDir, "definitions")) }
    private var findings = listOf<Finding>()
    private var note = ""
    private var busy = false
    private var shownMode = 0
    @Volatile private var closed = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.main)
        // Keep clear of the status bar and the navigation buttons.
        findViewById<View>(R.id.root).setOnApplyWindowInsetsListener { view, insets ->
            val bars = insets.getInsets(
                WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout()
            )
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsets.CONSUMED
        }
        actionBar?.hide()
        showStatusBarIcons()
        status = findViewById(R.id.status)
        detail = findViewById(R.id.detail)
        bar = findViewById(R.id.bar)
        footer = findViewById(R.id.footer)
        val scanApps = findViewById<Button>(R.id.scan_apps)
        val scanFiles = findViewById<Button>(R.id.scan_files)
        val update = findViewById<Button>(R.id.update)
        buttons = listOf(scanApps, scanFiles, update)
        scanApps.setOnClickListener { scanApps() }
        scanFiles.setOnClickListener { scanFiles() }
        update.setOnClickListener { updateLists() }
        findViewById<Button>(R.id.allow_updates).setOnClickListener {
            open(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES)
        }
        findViewById<ListView>(R.id.findings).setOnItemClickListener { _, _, position, _ ->
            ask(findings[position])
        }

        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        DailyJob.schedule(this)
        showReady()
        if (definitions.due) updateLists() else lookForNewVersion()
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        // Dark mode was switched, so start again with the other colours. A
        // running scan is more important, so leave that alone.
        val dark = newConfig.uiMode and Configuration.UI_MODE_NIGHT_MASK
        if (dark != shownMode && !busy) recreate()
    }

    /** Dark icons on a light screen, and the other way round. */
    private fun showStatusBarIcons() {
        shownMode = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
        val light = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
            WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        val wanted = if (shownMode == Configuration.UI_MODE_NIGHT_YES) 0 else light
        window.insetsController?.setSystemBarsAppearance(wanted, light)
    }

    override fun onResume() {
        super.onResume()
        visible = true
        // Leave out apps and files that were removed in the meantime.
        showFindings(findings.filter(::stillThere))
        showFooter()
    }

    override fun onPause() {
        visible = false
        super.onPause()
    }

    override fun onDestroy() {
        closed = true
        super.onDestroy()
    }

    // ----- Slow work -----
    // It runs in a second thread, or the screen would freeze. Only the first
    // thread may touch the screen, so results go back with runOnUiThread.

    private fun <T> work(title: String, job: () -> T, show: (T) -> Unit) {
        if (busy) return
        setBusy(true)
        status.text = title
        detail.text = ""
        thread {
            val result = runCatching(job)
            runOnUiThread {
                if (closed) return@runOnUiThread
                setBusy(false)
                result.onSuccess(show).onFailure {
                    status.text = "That did not work"
                    detail.text = if (it is IOException) {
                        "Check your internet connection, then try again. (${it.message})"
                    } else {
                        "Unexpected problem: $it"
                    }
                }
                showFooter()
            }
        }
    }

    private fun setBusy(value: Boolean) {
        busy = value
        buttons.forEach { it.isEnabled = !value }
        bar.visibility = if (value) View.VISIBLE else View.INVISIBLE
        bar.isIndeterminate = true
        if (value) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
    }

    private fun progress(done: Int, total: Int, name: String) = runOnUiThread {
        if (!busy || closed) return@runOnUiThread
        detail.text = if (total > 0) "$done of $total: $name" else "$done files checked: $name"
        bar.isIndeterminate = total == 0
        bar.max = total
        bar.progress = done
    }

    // ----- Buttons -----

    private fun updateLists() = work("Updating threat lists", definitions::update) {
        showReady()
        lookForNewVersion()
    }

    private fun scanApps() {
        showFindings(emptyList())
        work("Checking apps", {
            AppScanner(this, lists()).scan({ closed }, ::progress)
        }) { showResult(it, "apps") }
    }

    private fun scanFiles() {
        if (!Environment.isExternalStorageManager()) {
            AlertDialog.Builder(this)
                .setTitle("Allow file access")
                .setMessage(
                    "To check your files, V Antivirus needs \"All files access\". " +
                        "Files are checked on this phone and never sent anywhere. " +
                        "Turn it on, come back, and press Scan files again."
                )
                .setPositiveButton("Open settings") { _, _ ->
                    open(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION)
                }
                .setNegativeButton("Cancel", null)
                .show()
            return
        }
        showFindings(emptyList())
        work("Checking files", {
            scanFiles(Environment.getExternalStorageDirectory(), lists(), { closed }, ::progress)
        }) { showResult(it, "files") }
    }

    private fun lists(): ThreatLists {
        if (!definitions.ready) definitions.update()
        return definitions.load()
    }

    private fun lookForNewVersion() {
        if (!packageManager.canRequestPackageInstalls()) return
        thread {
            note = try {
                AppUpdate(this).installNewest()?.let { "Installing version $it." } ?: ""
            } catch (_: IOException) {
                "Could not check for a new app version."
            }
            runOnUiThread { if (!closed) showFooter() }
        }
    }

    private fun open(setting: String) =
        startActivity(Intent(setting, Uri.parse("package:$packageName")))

    // ----- Showing things -----

    private fun showReady() {
        if (definitions.ready) {
            status.text = "Ready to scan"
            detail.text = "Keep Google Play Protect on. This is a second check."
        } else {
            status.text = "Threat lists needed"
            detail.text = "They download by themselves the first time."
        }
    }

    private fun showResult(result: ScanResult, what: String) {
        showFindings(result.findings)
        val threats = result.findings.count { it.isThreat }
        val hints = result.findings.size - threats
        status.text = when (threats) {
            0 -> "No known threats found"
            1 -> "1 threat found"
            else -> "$threats threats found"
        }
        detail.text = buildString {
            append("${result.checked} $what checked.")
            if (result.notChecked > 0) append(" ${result.notChecked} could not be read.")
            if (hints > 0) append(" $hints worth checking.")
            if (result.findings.isNotEmpty()) append(" Tap one to see what you can do.")
        }
    }

    private fun showFindings(list: List<Finding>) {
        findings = list
        findViewById<ListView>(R.id.findings).adapter = SimpleAdapter(
            this,
            list.map { mapOf("title" to it.title, "reason" to it.reason) },
            android.R.layout.simple_list_item_2,
            arrayOf("title", "reason"),
            intArrayOf(android.R.id.text1, android.R.id.text2),
        )
    }

    private fun showFooter() {
        val last = definitions.lastUpdate
        val age = if (last == 0L) {
            "Threat lists not checked yet"
        } else {
            "Threat lists checked " + DateUtils.getRelativeTimeSpanString(
                last, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS
            ).toString().replaceFirstChar(Char::lowercase)
        }
        footer.text = listOf("$age. Version ${BuildConfig.VERSION_NAME}.", note)
            .filter(String::isNotEmpty).joinToString("\n")
        findViewById<View>(R.id.allow_updates).visibility =
            if (packageManager.canRequestPackageInstalls()) View.GONE else View.VISIBLE
    }

    private fun stillThere(finding: Finding): Boolean {
        finding.file?.let { return it.exists() }
        return try {
            packageManager.getPackageInfo(finding.packageName!!, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    private fun ask(finding: Finding) {
        val dialog = AlertDialog.Builder(this)
            .setTitle(finding.title)
            .setMessage("${finding.reason}\n\n${finding.packageName ?: finding.file}")
            .setNegativeButton("Close", null)
        val file = finding.file
        if (file != null) {
            dialog.setPositiveButton("Delete file") { _, _ ->
                if (!file.delete()) detail.text = "Could not delete ${file.name}."
                showFindings(findings.filter(::stillThere))
            }
        } else {
            val app = Uri.parse("package:${finding.packageName}")
            dialog.setPositiveButton("Uninstall") { _, _ ->
                startActivity(Intent(Intent.ACTION_DELETE, app))
            }
            dialog.setNeutralButton("App info") { _, _ ->
                startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, app))
            }
        }
        dialog.show()
    }

    companion object {
        @Volatile var visible = false
    }
}

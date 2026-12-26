package com.vijyvj.vantivirus

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.view.accessibility.AccessibilityManager
import java.io.File
import java.io.IOException
import java.security.MessageDigest

/** Something to show the person. An app has a packageName, a file has a file. */
data class Finding(
    val title: String,
    val reason: String,
    val isThreat: Boolean,
    val packageName: String? = null,
    val file: File? = null,
)

class ScanResult(val findings: List<Finding>, val checked: Int, val notChecked: Int)

typealias Progress = (done: Int, total: Int, name: String) -> Unit

/** Checks files against the lists. Stops early when cancelled() is true. */
fun scanFiles(
    folder: File,
    lists: ThreatLists,
    cancelled: () -> Boolean = { false },
    progress: Progress = { _, _, _ -> },
): ScanResult {
    val findings = mutableListOf<Finding>()
    var checked = 0
    var notChecked = 0
    val files = folder.walkTopDown().onFail { _, _ -> notChecked++ }.filter { it.isFile }
    for (file in files) {
        if (cancelled()) break
        val isApp = file.extension.lowercase() in setOf("apk", "apks", "xapk", "apkm")
        if (isApp || lists.files.mayContain(file.length())) {
            progress(checked, 0, file.name)
            try {
                file.inputStream().use { lists.find(fingerprint(it)) }?.let {
                    findings += Finding(file.name, it, isThreat = true, file = file)
                }
            } catch (_: IOException) {
                notChecked++
                continue
            }
        }
        checked++
        if (checked % 200 == 0) progress(checked, 0, file.name)
    }
    return ScanResult(findings, checked, notChecked)
}

class AppScanner(private val context: Context, private val lists: ThreatLists) {
    private val packages = context.packageManager

    fun scan(
        cancelled: () -> Boolean = { false },
        progress: Progress = { _, _, _ -> },
    ): ScanResult {
        val findings = mutableListOf<Finding>()
        var checked = 0
        var notChecked = 0
        val powerful = appsWithPower()
        val apps = packages.getInstalledPackages(PackageManager.GET_SIGNING_CERTIFICATES)
            .filter { it.packageName != context.packageName }
        for ((number, app) in apps.withIndex()) {
            if (cancelled()) break
            val info = app.applicationInfo ?: continue
            val label = info.loadLabel(packages).toString()
            progress(number, apps.size, label)
            try {
                val threat = findThreat(app, info)
                if (threat != null) {
                    findings += Finding(label, threat, isThreat = true, packageName = app.packageName)
                } else {
                    worthChecking(app.packageName, info, powerful)?.let {
                        findings += Finding(label, it, isThreat = false, packageName = app.packageName)
                    }
                }
                checked++
            } catch (_: IOException) {
                notChecked++
            }
        }
        return ScanResult(findings.sortedByDescending { it.isThreat }, checked, notChecked)
    }

    private fun findThreat(app: PackageInfo, info: ApplicationInfo): String? {
        lists.apps.findPackage(app.packageName)?.let { return it }
        // Apps that came with the phone cannot be read cheaply or removed.
        if (info.isBuiltIn) return null
        val signing = app.signingInfo
        val signers = signing?.apkContentsSigners.orEmpty().toList() +
            signing?.signingCertificateHistory.orEmpty().toList()
        for (signer in signers) {
            val sha1 = MessageDigest.getInstance("SHA-1").digest(signer.toByteArray()).toHex()
            lists.apps.findCertificate(sha1)?.let { return it }
        }
        for (path in listOf(info.sourceDir) + info.splitSourceDirs.orEmpty().toList()) {
            val print = File(path).inputStream().use(::fingerprint)
            lists.find(print)?.let { return it }
        }
        return null
    }

    /**
     * New malware is on no list yet. It often comes from outside an app store,
     * and hides or takes strong permissions. That is a hint, not proof.
     */
    private fun worthChecking(
        name: String,
        info: ApplicationInfo,
        powerful: Map<String, String>,
    ): String? {
        if (info.isBuiltIn || installer(name) in STORES) return null
        val hidden = packages.getLaunchIntentForPackage(name) == null
        val why = powerful[name] ?: if (hidden) "has no icon" else return null
        return "Worth checking: not from an app store, and it $why"
    }

    private fun installer(name: String): String? = try {
        packages.getInstallSourceInfo(name).installingPackageName
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }

    private fun appsWithPower(): Map<String, String> {
        val accessibility = context.getSystemService(AccessibilityManager::class.java)
            .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .associate { it.resolveInfo.serviceInfo.packageName to "can read your screen" }
        val admins = context.getSystemService(DevicePolicyManager::class.java)
            .activeAdmins.orEmpty()
            .associate { it.packageName to "is a device administrator" }
        return admins + accessibility
    }

    private val ApplicationInfo.isBuiltIn
        get() = flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0

    companion object {
        private val STORES = setOf(
            "com.android.vending",
            "com.sec.android.app.samsungapps",
            "com.xiaomi.mipicks",
            "com.xiaomi.discover",
            "com.heytap.market",
            "com.oppo.market",
            "com.vivo.appstore",
            "com.huawei.appmarket",
            "com.amazon.venezia",
            "org.fdroid.fdroid",
        )
    }
}

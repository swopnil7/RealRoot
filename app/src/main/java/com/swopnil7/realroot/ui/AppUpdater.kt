package com.swopnil7.realroot.ui

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

data class AvailableUpdate(
    val versionName: String,
    val releaseNotes: String,
    val apkUrl: String,
    val apkSizeBytes: Long,
    val releaseUrl: String,
)

/**
 * GitHub-release update flow, adapted from BirthMark's AppUpdater:
 * check latest (with notes + APK asset) → download to public
 * Download/RealRoot-update.apk → verify package → hand off to the
 * system installer through a FileProvider copy.
 */
class AppUpdater(private val context: Context) {

    suspend fun checkForUpdate(currentVersion: String): AvailableUpdate? =
        withContext(Dispatchers.IO) {
            val connection = (URL(LATEST_URL).openConnection() as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 15_000
                setRequestProperty("User-Agent", "RealRoot/${BuildConfigVersion()}")
                setRequestProperty("Accept", "application/vnd.github+json")
            }
            try {
                val code = connection.responseCode
                val body = (if (code in 200..299) connection.inputStream else connection.errorStream)
                    ?.bufferedReader()?.use { it.readText() }.orEmpty()
                if (code !in 200..299) throw IOException("GitHub returned HTTP $code")
                val json = JSONObject(body)
                val version = json.optString("tag_name").removePrefix("v").trim()
                if (version.isBlank()) return@withContext null
                if (!isNewerVersion(version, currentVersion)) return@withContext null
                val assets = json.optJSONArray("assets") ?: return@withContext null
                var apkUrl = ""
                var apkSize = 0L
                for (i in 0 until assets.length()) {
                    val a = assets.optJSONObject(i) ?: continue
                    val name = a.optString("name")
                    if (name.endsWith(".apk", ignoreCase = true) && a.optString("browser_download_url").isNotBlank()) {
                        apkUrl = a.optString("browser_download_url")
                        apkSize = a.optLong("size", 0L)
                        if (name.contains("RealRoot", ignoreCase = true)) break
                    }
                }
                if (apkUrl.isBlank()) return@withContext null
                AvailableUpdate(
                    versionName = version,
                    releaseNotes = json.optString("body").trim().replace("\r\n", "\n").take(MAX_NOTES),
                    apkUrl = apkUrl,
                    apkSizeBytes = apkSize,
                    releaseUrl = json.optString("html_url", LATEST_PAGE).ifBlank { LATEST_PAGE },
                )
            } finally {
                connection.disconnect()
            }
        }

    suspend fun downloadApk(
        update: AvailableUpdate,
        onProgress: (Float?) -> Unit,
    ): File = withContext(Dispatchers.IO) {
        onProgress(null)
        val publicDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        publicDir.mkdirs()
        val destination = File(publicDir, PUBLIC_APK_NAME)
        if (destination.exists()) destination.delete()
        val connection = (URL(update.apkUrl).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 30_000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "RealRoot/${BuildConfigVersion()}")
        }
        try {
            val code = connection.responseCode
            if (code !in 200..299) throw IOException("Download returned HTTP $code")
            val total = connection.contentLengthLong
            var downloaded = 0L
            connection.inputStream.use { input ->
                destination.outputStream().use { output ->
                    val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        output.write(buffer, 0, read)
                        downloaded += read
                        if (total > 0) {
                            onProgress((downloaded.toDouble() / total.toDouble()).toFloat().coerceIn(0f, 1f))
                        }
                    }
                }
            }
            if (downloaded == 0L) {
                destination.delete()
                throw IOException("The update download was empty")
            }
            val archive = context.packageManager.getPackageArchiveInfo(destination.absolutePath, 0)
            if (archive?.packageName != context.packageName) {
                destination.delete()
                throw IOException("The downloaded file is not a RealRoot update")
            }
            onProgress(1f)
            // Internal copy solely for the FileProvider installer hand-off;
            // the user-visible artifact stays in Download/.
            val internalDir = File(context.filesDir, UPDATES_DIR).apply { mkdirs() }
            val internal = File(internalDir, PUBLIC_APK_NAME)
            destination.inputStream().use { input ->
                internal.outputStream().use { output -> input.copyTo(output) }
            }
            internal
        } catch (error: Throwable) {
            destination.delete()
            throw error
        } finally {
            connection.disconnect()
        }
    }

    fun canInstallPackages(): Boolean =
        context.packageManager.canRequestPackageInstalls()

    fun openUnknownSourcesSettings() {
        val packageUri = Uri.parse("package:${context.packageName}")
        val intent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, packageUri).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val opened = runCatching { context.startActivity(intent) }.isSuccess
        if (!opened) {
            context.startActivity(
                Intent(Settings.ACTION_MANAGE_APPLICATIONS_SETTINGS).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
            )
        }
    }

    fun deleteUpdateFiles(file: File?) {
        runCatching { file?.delete() }
        runCatching { File(context.filesDir, UPDATES_DIR).deleteRecursively() }
        runCatching {
            val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
            File(downloads, PUBLIC_APK_NAME).delete()
        }
    }

    fun installApk(file: File) {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, APK_MIME_TYPE)
            clipData = ClipData.newRawUri(null, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            // Target the system installer directly; a bare ACTION_VIEW
            // resolves to every APK handler and shows an "Open with"
            // chooser on ColorOS instead of installing.
            val installer = context.packageManager.queryIntentActivities(
                Intent(Intent.ACTION_VIEW).setDataAndType(uri, APK_MIME_TYPE)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
                0
            ).firstOrNull { it.activityInfo.packageName == "com.android.packageinstaller" }
                ?: context.packageManager.queryIntentActivities(
                    Intent(Intent.ACTION_VIEW).setDataAndType(uri, APK_MIME_TYPE)
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
                    0
                ).firstOrNull { it.activityInfo.packageName.contains("packageinstaller", ignoreCase = true) }
            if (installer != null) {
                setClassName(
                    installer.activityInfo.packageName,
                    installer.activityInfo.name
                )
            }
        }
        runCatching { context.startActivity(intent) }
            .onFailure {
                // Fallback: untargeted view intent.
                val fallback = Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(uri, APK_MIME_TYPE)
                    clipData = ClipData.newRawUri(null, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(fallback)
            }
    }

    private fun BuildConfigVersion(): String = runCatching {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "1.1"
    }.getOrDefault("1.1")

    private fun isNewerVersion(latest: String, current: String): Boolean {
        fun parts(v: String) = v.trim().removePrefix("v").split('.')
            .map { it.filter { ch -> ch.isDigit() }.toIntOrNull() ?: 0 }
        val l = parts(latest)
        val c = parts(current)
        for (i in 0 until maxOf(l.size, c.size)) {
            val lv = l.getOrElse(i) { 0 }
            val cv = c.getOrElse(i) { 0 }
            if (lv != cv) return lv > cv
        }
        return false
    }

    private companion object {
        const val LATEST_URL = "https://api.github.com/repos/swopnil7/RealRoot/releases/latest"
        const val LATEST_PAGE = "https://github.com/swopnil7/RealRoot/releases/latest"
        const val UPDATES_DIR = "updates"
        const val PUBLIC_APK_NAME = "RealRoot-update.apk"
        const val APK_MIME_TYPE = "application/vnd.android.package-archive"
        const val MAX_NOTES = 1600
    }
}

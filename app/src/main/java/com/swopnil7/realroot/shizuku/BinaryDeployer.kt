package com.swopnil7.realroot.shizuku

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.security.MessageDigest

/**
 * Deploys the exploit binary for the running kernel.
 *
 * A single asset is shipped:
 *   realroot -> multi-profile binary covering
 *              GT6T build 1200, Linux 6.1.141-android14-11-o-gf61012bbfa24
 *              GT6T build 1310, Linux 6.1.157-android14-11-o-g00d81d97d759
 *              GT6T build 1320, Linux 6.1.157-android14-11-o-g81a959b30460
 *              GT6 build 1310 (RMX3851), Linux 6.1.157-android14-11-o-gb97151f644be
 *              GT6 Android 17 build 17.0.1.200 (RMX3851), Linux 6.1.157-android14-11-o-gfa18a61ca1b1 (derived, survey cross-checked)
 *              P3 Pro build 1310 (RMX5032), Linux 6.1.157-android14-11-o-ga6a5f9ef684f
 *              P4 build 1300 (RMX5110, Android 16), Linux 6.1.157-android14-11-o-g27a80b5f4580
 *              P4 1700 (RMX5110, Android 17), Linux 6.1.157-android14-11-o-ga11e33d2fead (boot.img-derived)
 *              P3 build 1310 (RMX5070), Linux 6.1.157-android14-11-o-g8efbdb60faf9
 *              P3 1701 (RMX5070, Android 17), Linux 6.1.157-android14-11-o-g459d796344bf (boot.img-derived)
 *              P3 Ultra build 1310 (Android 16), Linux 6.1.157-android14-11-o-gb2e0d6cd47c6
 *              P3 Ultra 1702 (RMX5030, Android 17), Linux 6.1.172-android14-11-o-gf87ad508a2ff (boot.img-derived)
 *              GT7 (RMX5061, Android 16), Linux 6.1.157-android14-11-o-g78d995d4a8ab
 *              GT7 1702 (RMX5061, Android 17), Linux 6.1.172-android14-11-o-gda8dce8b8555 (boot.img-derived)
 *              OPPO Reno13 5G (CPH2689, Android 17), Linux 6.1.172-android14-11-o-gf87ad508a2ff (boot.img-derived)
 *              OPPO K13 Turbo (CPH2761, Android 17), Linux 6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k (boot.img-derived)
 *              GT 7 Pro (RMX5011, Android 17), Linux 6.6.118-android15-8-gcfe96e1b603c-ab16683816-4k (boot.img-derived)
 *              GT 7T (RMX5085, Android 17), Linux 6.6.118-android15-8-g443a198f58bf-ab16467009-4k (boot.img-derived)
 *
 * The kernel release is read with `uname -r` through the Shizuku user
 * service. The binary itself also auto-selects its profile from `uname -r`,
 * so the app only needs to know which label to display.
 */
object BinaryDeployer {
    private const val TAG = "BinaryDeployer"

    const val ASSET_FPS_NAME = "realroot"
    /** Hidden per-run workdir; wiped after each run (see RootController). */
    const val WORKDIR = "/data/local/tmp/.rr"
    const val DEST_FPS_PATH = "/data/local/tmp/.rr/realroot"

    private const val KERNEL_1200_TAG = "6.1.141-android14-11-o-gf61012bbfa24"
    private const val KERNEL_1310_TAG = "6.1.157-android14-11-o-g00d81d97d759"
    private const val KERNEL_1320_TAG = "6.1.157-android14-11-o-g81a959b30460"
    private const val KERNEL_GT6_1310_TAG = "6.1.157-android14-11-o-gb97151f644be"
    private const val KERNEL_GT6_1701_TAG = "6.1.157-android14-11-o-gfa18a61ca1b1"
    private const val KERNEL_P3PRO_1310_TAG = "6.1.157-android14-11-o-ga6a5f9ef684f"
    private const val KERNEL_P4_1300_TAG = "6.1.157-android14-11-o-g27a80b5f4580"
    private const val KERNEL_P4_1700_TAG = "6.1.157-android14-11-o-ga11e33d2fead"
    private const val KERNEL_P3_1310_TAG = "6.1.157-android14-11-o-g8efbdb60faf9"
    private const val KERNEL_P3ULTRA_TAG = "6.1.157-android14-11-o-gb2e0d6cd47c6"
    private const val KERNEL_GT7_A16_TAG = "6.1.157-android14-11-o-g78d995d4a8ab"
    private const val KERNEL_P3ULTRA_1702_TAG = "6.1.172-android14-11-o-gf87ad508a2ff"
    private const val KERNEL_P3_1701_TAG = "6.1.157-android14-11-o-g459d796344bf"
    private const val KERNEL_GT7_1702_TAG = "6.1.172-android14-11-o-gda8dce8b8555"
    private const val KERNEL_RENO14_TAG = "6.1.157-android14-11-o-gad1c2d96acb2"
    private const val KERNEL_K13T_1701_TAG = "6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k"
    private const val KERNEL_GT7PRO_1701_TAG = "6.6.118-android15-8-gcfe96e1b603c-ab16683816-4k"
    private const val KERNEL_GT7T_1701_TAG = "6.6.118-android15-8-g443a198f58bf-ab16467009-4k"

    data class KernelSelection(
        val kernelRelease: String,
        val assetName: String,
        val destPath: String,
        val profileLabel: String,
    )

    sealed class DeploymentResult {
        object Success : DeploymentResult()
        data class Error(val message: String, val cause: Throwable? = null) : DeploymentResult()
    }

    sealed class PrepareResult {
        data class Success(val selection: KernelSelection, val deployed: Boolean = true) : PrepareResult()
        data class Error(val message: String, val cause: Throwable? = null) : PrepareResult()
    }

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    fun expectedChecksum(context: Context, selection: KernelSelection): String? = runCatching {
        sha256Hex(context.assets.open(selection.assetName).use { it.readBytes() })
    }.getOrNull()

    /** Last selection made by [selectBinaryForDevice], for UI display. */
    @Volatile
    var lastSelection: KernelSelection? = null
        private set

    private suspend fun ensureBackend(context: Context): PrivBackend? = Priv.pick(context)

    /** `ro.product.device` of the running phone, or null if unreadable. */
    private fun deviceModel(): String? = runCatching {
        val p = Runtime.getRuntime().exec(arrayOf("/system/bin/getprop", "ro.product.device"))
        p.inputStream.bufferedReader().use { it.readText().trim() }.ifBlank { null }
    }.getOrNull()

    /** `ro.product.model` (CPHxxxx on OPPO), or null if unreadable. */
    private fun productModel(): String? = runCatching {
        val p = Runtime.getRuntime().exec(arrayOf("/system/bin/getprop", "ro.product.model"))
        p.inputStream.bufferedReader().use { it.readText().trim() }.ifBlank { null }
    }.getOrNull()

    private fun parseCommandOutput(result: String): String {
        val body = if (result.contains("EXIT_CODE:")) {
            result.substringBeforeLast("EXIT_CODE:")
        } else {
            result
        }
        return body.trim()
    }

    /**
     * Reads `uname -r` through Shizuku and picks the matching asset.
     * Returns null when Shizuku is unavailable or the command fails.
     */
    suspend fun selectBinaryForDevice(context: Context): KernelSelection? = withContext(Dispatchers.IO) {
        if (ensureBackend(context) == null) return@withContext null
        val release = try {
            parseCommandOutput(Priv.exec(context, "uname -r"))
        } catch (e: Exception) {
            Log.e(TAG, "uname -r failed", e)
            return@withContext null
        }
        if (release.isBlank() || release.startsWith("ERROR:")) {
            Log.e(TAG, "uname -r returned: $release")
            return@withContext null
        }

        // The .1300 build (KERNEL_1310_TAG) ships on GT6T, GT6 and P3 Pro
        // alike; only the label differs, the addresses are the same.
        val isP3Pro = deviceModel()?.startsWith("RE6079") == true
        val isK13 = productModel()?.startsWith("CPH2729") == true
        val isReno13 = productModel()?.startsWith("CPH2689") == true
        val profileLabel = when {
            release.contains(KERNEL_K13T_1701_TAG) -> "k13t-1701"
            release.contains(KERNEL_GT7PRO_1701_TAG) -> "gt7pro-1701"
            release.contains(KERNEL_GT7T_1701_TAG) -> "gt7t-1701"
            release.contains(KERNEL_GT6_1310_TAG) -> "gt6-1310"
            release.contains(KERNEL_GT6_1701_TAG) && isK13 -> "k13-1701"
            release.contains(KERNEL_GT6_1701_TAG) -> "gt6-1701"
            release.contains(KERNEL_P3PRO_1310_TAG) -> "p3pro-1310"
            release.contains(KERNEL_P4_1300_TAG) -> "p4-1300"
            release.contains(KERNEL_P4_1700_TAG) -> "p4-1700"
            release.contains(KERNEL_P3_1310_TAG) -> "p3-1310"
            release.contains(KERNEL_P3ULTRA_TAG) -> "p3ultra-1310"
            release.contains(KERNEL_GT7_A16_TAG) -> "gt7-a16"
            release.contains(KERNEL_P3ULTRA_1702_TAG) && isReno13 -> "reno13-1701"
            release.contains(KERNEL_P3ULTRA_1702_TAG) -> "p3ultra-1702"
            release.contains(KERNEL_P3_1701_TAG) -> "p3-1701"
            release.contains(KERNEL_GT7_1702_TAG) -> "gt7-1702"
            release.contains(KERNEL_RENO14_TAG) -> "reno14-cos17"
            release.contains(KERNEL_1310_TAG) && isP3Pro -> "p3pro-1300"
            release.contains(KERNEL_1320_TAG) -> "gt6t-1320"
            release.contains(KERNEL_1310_TAG) -> "gt6t-1310"
            release.contains(KERNEL_1200_TAG) -> "gt6t-1200"
            else -> {
                // The binary is multi-profile and prints a clear
                // "unsupported kernel" message instead of silently doing
                // the wrong thing.
                Log.w(TAG, "Unknown kernel '$release'; multi-profile binary will reject it safely")
                "unknown (realroot multi-profile)"
            }
        }
        val selection = KernelSelection(
            kernelRelease = release,
            assetName = ASSET_FPS_NAME,
            destPath = DEST_FPS_PATH,
            profileLabel = profileLabel,
        )
        lastSelection = selection
        Log.i(TAG, "kernel=$release -> ${selection.assetName} (${selection.profileLabel})")
        selection
    }

    /**
     * Selects and deploys the matching binary, chmod 755.
     */
    suspend fun prepareBinary(context: Context): PrepareResult = withContext(Dispatchers.IO) {
        if (ensureBackend(context) == null) {
            return@withContext PrepareResult.Error(
                "No privileged backend available (start the Shizuku server and grant RealRoot permission)."
            )
        }

        val selection = selectBinaryForDevice(context)
            ?: return@withContext PrepareResult.Error(
                "Could not read kernel version via the privileged backend."
            )

        try {
            val bytes = context.assets.open(selection.assetName).use { it.readBytes() }
            val checksum = sha256Hex(bytes)
            Log.d(TAG, "Read asset ${selection.assetName} (${bytes.size} bytes)")

            if (isBinaryDeployed(context, selection.destPath, checksum)) {
                Log.i(TAG, "Binary already deployed and unchanged: ${selection.destPath}")
                return@withContext PrepareResult.Success(selection, deployed = false)
            }

            Priv.exec(context, "mkdir -p /data/local/tmp/.rr; chmod 700 /data/local/tmp/.rr")
            val success = Priv.replaceFile(context, bytes, selection.destPath)
            if (!success || !isBinaryDeployed(context, selection.destPath, checksum)) {
                return@withContext PrepareResult.Error(
                    "Failed to write and verify ${selection.assetName} at ${selection.destPath}."
                )
            }

            context.getSharedPreferences("realroot_binary", Context.MODE_PRIVATE).edit()
                .putString("checksum", checksum)
                .putString("path", selection.destPath)
                .putString("asset", selection.assetName)
                .apply()
            Log.i(TAG, "Deployed ${selection.assetName} -> ${selection.destPath}")
            PrepareResult.Success(selection, deployed = true)
        } catch (e: Exception) {
            Log.e(TAG, "Deployment of ${selection.assetName} failed", e)
            PrepareResult.Error("Exception deploying ${selection.assetName}: ${e.message}", e)
        }
    }

    /** Backwards-compatible helper used by the Prepare flow. */
    suspend fun deployFpsBinary(context: Context): DeploymentResult =
        when (val result = prepareBinary(context)) {
            is PrepareResult.Success -> DeploymentResult.Success
            is PrepareResult.Error -> DeploymentResult.Error(result.message, result.cause)
        }

    suspend fun isBinaryDeployed(context: Context, path: String): Boolean =
        isBinaryDeployed(context, path, null)

    /** Checks existence, executability, and (when supplied) SHA-256. */
    suspend fun isBinaryDeployed(
        context: Context,
        path: String,
        expectedChecksum: String?
    ): Boolean = withContext(Dispatchers.IO) {
        if (ensureBackend(context) == null) return@withContext false
        try {
            if (!Priv.exec(context, "test -x $path").contains("EXIT_CODE:0")) return@withContext false
            if (expectedChecksum.isNullOrBlank()) {
                val prefs = context.getSharedPreferences("realroot_binary", Context.MODE_PRIVATE)
                if (prefs.getString("path", null) != path) return@withContext false
                val stored = prefs.getString("checksum", null)
                if (stored.isNullOrBlank()) return@withContext false
                return@withContext checksumMatches(context, path, stored)
            }
            checksumMatches(context, path, expectedChecksum)
        } catch (e: Exception) {
            Log.e(TAG, "Error checking $path", e)
            false
        }
    }

    private suspend fun checksumMatches(context: Context, path: String, expected: String): Boolean {
        val result = Priv.exec(context, "sha256sum $path 2>/dev/null")
        val actual = result.lineSequence()
            .map { it.substringBefore(' ').trim().lowercase() }
            .firstOrNull { it.matches(Regex("[0-9a-f]{64}")) }
        return actual == expected.lowercase()
    }

    /** Checks whether the binary selected for this kernel is deployed. */
    suspend fun isSelectedBinaryDeployed(context: Context): Boolean {
        val selection = selectBinaryForDevice(context) ?: return false
        return isBinaryDeployed(context, selection.destPath)
    }

    /** Legacy name kept for callers that only care about the 1200 binary. */
    suspend fun isFpsBinaryDeployed(context: Context): Boolean = isBinaryDeployed(context, DEST_FPS_PATH)
}

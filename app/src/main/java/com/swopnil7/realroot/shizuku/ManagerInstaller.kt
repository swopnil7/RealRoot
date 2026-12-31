package com.swopnil7.realroot.shizuku

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Supported root managers in priority order. */
enum class ManagerKind(val packageName: String, val label: String) {
    STOCK("me.weishu.kernelsu", "KernelSU"),
    NEXT("com.rifsxd.ksunext", "KernelSU-Next"),
    NOVA("com.sukisu.nova", "SukiSU-Nova"),
    BAKA("com.resukisu.resukisu", "BakaSU"),
    YUKI("org.rouyashiki.yukisu", "YukiSU")
}

/** Detects installed managers and passes the preferred package to the exploit. */
object ManagerInstaller {
    private suspend fun exec(context: Context, command: String): String {
        val result = Priv.exec(context, command)
        return if (result.contains("EXIT_CODE:")) {
            result.substringBeforeLast("EXIT_CODE:").trim()
        } else {
            result.trim()
        }
    }

    /** Returns installed managers; PackageManager works without a backend, shell is a fallback. */
    suspend fun installedKinds(context: Context): Set<ManagerKind> {
        val local = withContext(Dispatchers.IO) {
            ManagerKind.entries.filter { isInstalled(context, it.packageName) }.toSet()
        }
        if (local.isNotEmpty()) return local
        val usable = runCatching { Priv.pick(context) != null }.getOrDefault(false)
        if (!usable) return emptySet()
        val pattern = ManagerKind.entries.joinToString("|") { it.packageName }
        val out = runCatching { exec(context, "pm list packages | grep -E '$pattern'") }
            .getOrDefault("")
        return ManagerKind.entries.filter { it.packageName in out }.toSet()
    }

    private fun isInstalled(context: Context, packageName: String): Boolean = runCatching {
        context.packageManager.getPackageInfo(packageName, 0)
        true
    }.getOrDefault(false)

    /** Passes the preferred manager package to the exploit. */
    suspend fun writePreferredPackage(context: Context, kind: ManagerKind) {
        Priv.writeFile(
            context,
            kind.packageName.toByteArray(Charsets.UTF_8),
            "/data/local/tmp/.rr/preferred_pkg"
        )
    }
}

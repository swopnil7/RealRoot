package com.swopnil7.realroot.shizuku

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Root manager the user picked for the one-tap flow.
 *
 * Declaration order is the priority order: it drives the dropdown order
 * and auto-selection: the first *installed* kind in this list wins
 * whenever the stored preference isn't installed (KernelSU first,
 * KernelSU-Next second, then the forks).
 */
enum class ManagerKind(val packageName: String, val label: String) {
    STOCK("me.weishu.kernelsu", "KernelSU"),
    NEXT("com.rifsxd.ksunext", "KernelSU-Next"),
    NOVA("com.sukisu.nova", "SukiSU-Nova"),
    BAKA("com.resukisu.resukisu", "BakaSU"),
    YUKI("org.rouyashiki.yukisu", "YukiSU")
}

/**
 * Manager handling is check-only: RealRoot never installs a manager.
 * The user installs KernelSU-Next or KernelSU themselves; RealRoot
 * detects which are present, lets the user choose among the
 * installed ones, and tells the exploit endgame which package to
 * prefer via /data/local/tmp/realroot_preferred_pkg.
 */
object ManagerInstaller {
    const val PACKAGE_NEXT = "com.rifsxd.ksunext"
    const val PACKAGE_BASE = "me.weishu.kernelsu"

    private suspend fun exec(context: Context, command: String): String {
        val result = Priv.exec(context, command)
        return if (result.contains("EXIT_CODE:")) {
            result.substringBeforeLast("EXIT_CODE:").trim()
        } else {
            result.trim()
        }
    }

    /**
     * Which supported managers are currently installed.
     *
     * Uses the app's own PackageManager first: manager detection must work
     * even when no privileged backend is up yet. The shell
     * `pm list packages` query is only a fallback for ROMs that hide
     * packages from <queries> visibility.
     */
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

    suspend fun isAnyManagerInstalled(context: Context): Boolean =
        installedKinds(context).isNotEmpty()

    /** Tells the exploit endgame which manager package to prefer. */
    suspend fun writePreferredPackage(context: Context, kind: ManagerKind) {
        Priv.writeFile(
            context,
            kind.packageName.toByteArray(Charsets.UTF_8),
            "/data/local/tmp/realroot_preferred_pkg"
        )
    }
}

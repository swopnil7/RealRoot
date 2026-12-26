package com.swopnil7.realroot.shizuku

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/**
 * Privileged execution backend. Commands run as the **shell** user
 * (uid 2000) through the Shizuku user service.
 *
 * [exec] returns output in the same shape the existing code expects:
 * command output followed by `EXIT_CODE:<n>`.
 */
interface PrivBackend {
    val label: String
    suspend fun ready(): Boolean
    suspend fun exec(command: String): String
    suspend fun writeFile(data: ByteArray, destPath: String): Boolean
    suspend fun replaceFile(data: ByteArray, destPath: String): Boolean
}

object ShizukuBackend : PrivBackend {
    override val label = "Shizuku"

    override suspend fun ready(): Boolean {
        if (!ShizukuManager.isShizukuAvailable() || !ShizukuManager.hasPermission()) return false
        awaitBound()
        return ShizukuManager.userService != null
    }

    private suspend fun awaitBound() {
        if (ShizukuManager.userService == null) ShizukuManager.bindUserService()
        var retries = 10
        while (ShizukuManager.userService == null && retries > 0) {
            delay(300); retries--
        }
    }

    override suspend fun exec(command: String): String = withContext(Dispatchers.IO) {
        awaitBound()
        val userService = ShizukuManager.userService
            ?: return@withContext "ERROR: Shizuku UserService is not bound.\nEXIT_CODE:-1"
        runCatching { userService.execCommand(command) }
            .getOrElse {
                ShizukuManager.clearStaleUserService()
                "ERROR: ${it.message}\nEXIT_CODE:-1"
            }
    }

    override suspend fun writeFile(data: ByteArray, destPath: String): Boolean =
        withContext(Dispatchers.IO) {
            awaitBound()
            val userService = ShizukuManager.userService ?: return@withContext false
            runCatching { userService.writeBinaryFile(data, destPath) }
                .onFailure { ShizukuManager.clearStaleUserService() }
                .getOrDefault(false)
        }

    override suspend fun replaceFile(data: ByteArray, destPath: String): Boolean =
        withContext(Dispatchers.IO) {
            awaitBound()
            val userService = ShizukuManager.userService ?: return@withContext false
            runCatching { userService.replaceBinaryFile(data, destPath) }
                .onFailure { ShizukuManager.clearStaleUserService() }
                .getOrDefault(false)
        }
}

/** Shizuku-only privileged execution entry point. */
object Priv {
    suspend fun pick(context: Context): PrivBackend? =
        if (ShizukuBackend.ready()) ShizukuBackend else null

    suspend fun exec(context: Context, command: String): String {
        if (ShizukuBackend.ready()) return ShizukuBackend.exec(command)
        return "ERROR: no privileged backend (start the Shizuku server and grant RealRoot permission).\nEXIT_CODE:-1"
    }

    suspend fun writeFile(context: Context, data: ByteArray, destPath: String): Boolean =
        writeInternal(context, data, destPath, replace = false)

    suspend fun replaceFile(context: Context, data: ByteArray, destPath: String): Boolean =
        writeInternal(context, data, destPath, replace = true)

    private suspend fun writeInternal(
        context: Context,
        data: ByteArray,
        destPath: String,
        replace: Boolean
    ): Boolean {
        if (!ShizukuBackend.ready()) return false

        // Binder transactions cap out near ~1MB, so large files (manager
        // APKs) are written in chunks and assembled on-device.
        if (data.size <= CHUNK_BYTES) {
            return if (replace) {
                ShizukuBackend.replaceFile(data, destPath)
            } else {
                ShizukuBackend.writeFile(data, destPath)
            }
        }
        val parts = ArrayList<String>()
        var index = 0
        var off = 0
        while (off < data.size) {
            val n = minOf(CHUNK_BYTES, data.size - off)
            val partPath = "$destPath.part$index"
            if (!ShizukuBackend.writeFile(data.copyOfRange(off, off + n), partPath)) return false
            parts.add(partPath)
            off += n; index++
        }
        val asm = "cat ${parts.joinToString(" ")} > $destPath; rm ${parts.joinToString(" ")}; " +
            "chmod 755 $destPath; test -f $destPath && echo __OK__"
        val out = ShizukuBackend.exec(asm)
        return out.contains("__OK__") && !out.contains("EXIT_CODE:-1")
    }

    private const val CHUNK_BYTES = 512 * 1024

    /** True when the Shizuku backend can actually answer a trivial command. */
    suspend fun anyReady(context: Context): Boolean {
        if (!ShizukuBackend.ready()) return false
        return runCatching { exec(context, "true").contains("EXIT_CODE:0") }.getOrDefault(false)
    }

    /** True when the backend answers and the shell reports uid 2000. */
    suspend fun isShellReady(context: Context): Boolean {
        if (!ShizukuBackend.ready()) return false
        return runCatching {
            exec(context, "id -u").lines().any { it.trim() == "2000" }
        }.getOrDefault(false)
    }

    /**
     * One bounded liveness probe for a whole run. Callers previously
     * invoked isShellReady repeatedly (selection, deploy, su checks),
     * each waiting up to ~3 s for an unbound service to time out.
     */
    suspend fun probeShell(context: Context): Boolean =
        kotlinx.coroutines.withTimeoutOrNull(4_000) { isShellReady(context) } ?: false
}

package com.swopnil7.realroot.shizuku

import android.os.Process as AndroidProcess
import androidx.annotation.Keep
import com.swopnil7.realroot.IUserService
import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.system.exitProcess

@Keep
class UserService : IUserService.Stub() {

    private class ProcessSession(
        val process: Process,
        val outputQueue: ConcurrentLinkedQueue<String> = ConcurrentLinkedQueue(),
        val finished: AtomicBoolean = AtomicBoolean(false),
        val exitCode: AtomicInteger = AtomicInteger(-1)
    )

    private val sessions = ConcurrentHashMap<String, ProcessSession>()

    override fun destroy() {
        sessions.values.forEach { session ->
            runCatching { session.process.destroyForcibly() }
        }
        sessions.clear()
        exitProcess(0)
    }

    override fun getUid(): Int = AndroidProcess.myUid()

    override fun execCommand(command: String): String {
        return try {
            val process = ProcessBuilder("/system/bin/sh", "-c", command)
                .redirectErrorStream(true)
                .start()
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val output = StringBuilder()
            var line: String?
            while (reader.readLine().also { line = it } != null) {
                output.append(line).append("\n")
            }
            val exitCode = process.waitFor()
            output.append("EXIT_CODE:").append(exitCode)
            output.toString()
        } catch (e: Exception) {
            "ERROR: " + e.message
        }
    }

    override fun writeBinaryFile(data: ByteArray, destPath: String): Boolean =
        writeBinaryAtomically(data, destPath, replaceExisting = false)

    override fun replaceBinaryFile(data: ByteArray, destPath: String): Boolean =
        writeBinaryAtomically(data, destPath, replaceExisting = true)

    private fun writeBinaryAtomically(
        data: ByteArray,
        destPath: String,
        replaceExisting: Boolean
    ): Boolean {
        var tmpFile: File? = null
        return try {
            val file = File(destPath)
            file.parentFile?.mkdirs()
            tmpFile = File(file.parentFile, ".${file.name}.tmp.${AndroidProcess.myPid()}")
            tmpFile.delete()
            FileOutputStream(tmpFile).use { output -> output.write(data) }
            tmpFile.setExecutable(true, false)
            val chmod = ProcessBuilder("/system/bin/sh", "-c", "chmod 755 ${tmpFile.absolutePath}").start()
            if (chmod.waitFor() != 0) return false

            val replaced = if (replaceExisting) {
                tmpFile.renameTo(file)
            } else {
                // Old writeBinaryFile callers expected a direct write. Keep the
                // same observable result, but do not truncate a running binary.
                tmpFile.renameTo(file)
            }
            replaced && file.exists() && file.length() == data.size.toLong()
        } catch (e: Exception) {
            e.printStackTrace()
            false
        } finally {
            runCatching { tmpFile?.delete() }
        }
    }

    override fun startProcess(sessionId: String, command: String): Boolean {
        sessions.remove(sessionId)?.let { existing ->
            if (!existing.finished.get()) {
                runCatching { existing.process.destroyForcibly() }
            }
        }
        return try {
            val process = ProcessBuilder("/system/bin/sh", "-c", command)
                .redirectErrorStream(true)
                .start()
            val session = ProcessSession(process)
            sessions[sessionId] = session

            val readerThread = Thread {
                try {
                    BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            session.outputQueue.add(line)
                        }
                    }
                } catch (e: Exception) {
                    if (!session.finished.get()) {
                        session.outputQueue.add("[ERROR] Stream read failed: ${e.message}")
                    }
                } finally {
                    val code = runCatching { process.waitFor() }.getOrElse { -1 }
                    session.exitCode.set(code)
                    session.finished.set(true)
                }
            }
            readerThread.isDaemon = true
            readerThread.name = "realroot-proc-$sessionId"
            readerThread.start()
            true
        } catch (e: Exception) {
            e.printStackTrace()
            false
        }
    }

    override fun readProcessOutput(sessionId: String): String {
        val session = sessions[sessionId] ?: return ""
        val sb = StringBuilder()
        var first = true
        while (true) {
            val line = session.outputQueue.poll() ?: break
            if (!first) sb.append('\n')
            sb.append(line)
            first = false
        }
        return sb.toString()
    }

    override fun isProcessRunning(sessionId: String): Boolean =
        sessions[sessionId]?.let { !it.finished.get() } ?: false

    override fun getProcessExitCode(sessionId: String): Int =
        sessions[sessionId]?.exitCode?.get() ?: -1

    override fun killProcess(sessionId: String) {
        val session = sessions.remove(sessionId) ?: return
        runCatching {
            if (!session.finished.get()) session.process.destroyForcibly()
        }
    }
}

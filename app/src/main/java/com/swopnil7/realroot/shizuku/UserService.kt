package com.swopnil7.realroot.shizuku

import android.os.Process
import com.swopnil7.realroot.IUserService
import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.InputStreamReader
import kotlin.system.exitProcess
import androidx.annotation.Keep

@Keep
class UserService : IUserService.Stub() {
    override fun destroy() {
        exitProcess(0)
    }

    override fun getUid(): Int {
        return Process.myUid()
    }

    override fun execCommand(command: String): String {
        return try {
            val process = ProcessBuilder("/system/bin/sh", "-c", command)
                .redirectErrorStream(true)
                .start()
            
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val output = java.lang.StringBuilder()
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

    override fun writeBinaryFile(data: ByteArray, destPath: String): Boolean {
        return try {
            val file = File(destPath)
            if (file.exists()) {
                file.delete()
            }
            file.parentFile?.mkdirs()
            FileOutputStream(file).use { outputStream ->
                outputStream.write(data)
                outputStream.flush()
            }
            file.setExecutable(true, false)
            val chmodProcess = ProcessBuilder("/system/bin/sh", "-c", "chmod 755 $destPath").start()
            chmodProcess.waitFor()

            val testProcess = ProcessBuilder("/system/bin/sh", "-c", "test -x $destPath").start()
            val testExitCode = testProcess.waitFor()

            file.exists() && (file.length() > 0) && (testExitCode == 0 || file.canExecute())
        } catch (e: Exception) {
            e.printStackTrace()
            false
        }
    }
}
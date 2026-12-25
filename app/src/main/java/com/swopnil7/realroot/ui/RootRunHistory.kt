package com.swopnil7.realroot.ui

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object RootRunHistory {
    fun save(context: Context, title: String, lines: List<String>): File? {
        if (lines.isEmpty()) return null
        return runCatching {
            val dir = File(context.filesDir, "history").apply { mkdirs() }
            val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val file = File(dir, "$stamp.log")
            val header = "# RealRoot: $title\n# saved ${Date()}\n\n"
            file.writeText(header + lines.joinToString("\n") + "\n")
            file
        }.getOrNull()
    }

    data class Entry(val file: File, val timestamp: String, val sizeBytes: Long)

    fun list(context: Context): List<Entry> {
        val dir = File(context.filesDir, "history")
        val files = dir.listFiles { f -> f.isFile && f.name.endsWith(".log") } ?: return emptyList()
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        return files.sortedByDescending { it.name }.map { f ->
            val stamp = f.name.removeSuffix(".log")
            val display = runCatching { fmt.format(fmt.parse(stamp)!!) }.getOrDefault(stamp)
            Entry(f, display, f.length())
        }
    }
}

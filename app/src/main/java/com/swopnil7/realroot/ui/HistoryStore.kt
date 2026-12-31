package com.swopnil7.realroot.ui

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** One saved log file per run, under filesDir/history/. */
object HistoryStore {

    data class Entry(val file: File, val timestamp: String, val sizeBytes: Long)

    private fun dir(context: Context): File =
        File(context.filesDir, "history").apply { mkdirs() }

    fun save(context: Context, title: String, lines: List<String>): File? {
        if (lines.isEmpty()) return null
        return runCatching {
            val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val file = File(dir(context), "$stamp.log")
            val header = "# RealRoot: $title\n# saved ${Date()}\n\n"
            file.writeText(header + lines.joinToString("\n") + "\n")
            file
        }.getOrNull()
    }

    fun list(context: Context): List<Entry> {
        val files = dir(context).listFiles { f -> f.isFile && f.name.endsWith(".log") }
            ?: return emptyList()
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        return files.sortedByDescending { it.name }.map { f ->
            val stamp = f.name.removeSuffix(".log")
            val display = runCatching {
                val parsed = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).parse(stamp)
                if (parsed != null) fmt.format(parsed) else stamp
            }.getOrDefault(stamp)
            Entry(f, display, f.length())
        }
    }

    fun read(entry: Entry): String =
        runCatching { entry.file.readText() }.getOrDefault("")

    fun clear(context: Context): Int {
        val files = dir(context).listFiles { f -> f.isFile && f.name.endsWith(".log") }
            ?: return 0
        var removed = 0
        files.forEach { if (it.delete()) removed++ }
        return removed
    }
}

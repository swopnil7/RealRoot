package com.swopnil7.realroot.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

private sealed interface ReleaseNoteItem {
    data class Heading(val text: String) : ReleaseNoteItem
    data class Bullet(val text: String) : ReleaseNoteItem
    data class Paragraph(val text: String) : ReleaseNoteItem
}

private fun parseReleaseNotes(raw: String): List<ReleaseNoteItem> {
    val items = ArrayList<ReleaseNoteItem>()
    for (rawLine in raw.replace("\r\n", "\n").lines()) {
        val line = rawLine.trim()
        if (line.isEmpty()) continue
        when {
            line.startsWith("### ") || line.startsWith("## ") -> {
                val text = cleanInlineMarkdown(line.trimStart('#').trim())
                if (text.isNotBlank()) items.add(ReleaseNoteItem.Heading(text))
            }
            line.startsWith("- ") || line.startsWith("* ") -> {
                val text = cleanInlineMarkdown(line.drop(2))
                if (text.isNotBlank()) items.add(ReleaseNoteItem.Bullet(text))
            }
            Regex("^\\d+\\.\\s+.*").matches(line) -> {
                val text = cleanInlineMarkdown(line.replaceFirst(Regex("^\\d+\\.\\s+"), ""))
                if (text.isNotBlank()) items.add(ReleaseNoteItem.Bullet(text))
            }
            else -> {
                val text = cleanInlineMarkdown(line)
                if (text.isNotBlank()) items.add(ReleaseNoteItem.Paragraph(text))
            }
        }
    }
    return items
}

private fun cleanInlineMarkdown(text: String): String = text
    .replace(Regex("\\[([^\\]]+)]\\([^)]+\\)"), "$1")
    .replace("**", "")
    .replace("__", "")
    .replace("`", "")
    .trim()

@Composable
fun ReleaseNotesContent(
    text: String,
    modifier: Modifier = Modifier,
    contentColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    headingColor: Color = MaterialTheme.colorScheme.onSurface
) {
    val items = remember(text) { parseReleaseNotes(text) }
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (items.isEmpty()) {
            Text(
                text = "No release notes provided.",
                style = MaterialTheme.typography.bodyMedium,
                color = contentColor
            )
            return@Column
        }
        items.forEach { item ->
            when (item) {
                is ReleaseNoteItem.Heading -> Text(
                    text = item.text,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = headingColor,
                    modifier = Modifier.padding(top = 4.dp)
                )
                is ReleaseNoteItem.Bullet -> Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .padding(top = 8.dp)
                            .size(5.dp)
                            .background(MaterialTheme.colorScheme.primary, CircleShape)
                    )
                    Text(
                        text = item.text,
                        style = MaterialTheme.typography.bodyMedium,
                        color = contentColor,
                        modifier = Modifier.weight(1f)
                    )
                }
                is ReleaseNoteItem.Paragraph -> Text(
                    text = item.text,
                    style = MaterialTheme.typography.bodyMedium,
                    color = contentColor
                )
            }
        }
    }
}

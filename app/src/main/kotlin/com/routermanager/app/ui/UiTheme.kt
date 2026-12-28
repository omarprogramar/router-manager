package com.routermanager.app.ui

import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.EditText
import android.widget.TextView
import com.routermanager.app.R

/**
 * Lightweight runtime Light/Dark theme palette applier (0 KB external theme libs).
 * Applies balanced teal-and-slate colors cleanly across all Android 7–15 devices.
 */
object UiTheme {
    data class Palette(
        val screenBg: Int,
        val cardBg: Int,
        val cardBorder: Int,
        val navBg: Int,
        val headerBg: Int,
        val inputBg: Int,
        val inputBorder: Int,
        val textPrimary: Int,
        val textSecondary: Int,
        val textMuted: Int,
        val accent: Int,
        val accentSoft: Int
    )

    val LIGHT = Palette(
        screenBg = Color.parseColor("#F1F5F9"),
        cardBg = Color.parseColor("#FFFFFF"),
        cardBorder = Color.parseColor("#E2E8F0"),
        navBg = Color.parseColor("#FFFFFF"),
        headerBg = Color.parseColor("#0F766E"),
        inputBg = Color.parseColor("#F8FAFC"),
        inputBorder = Color.parseColor("#CBD5E1"),
        textPrimary = Color.parseColor("#0F172A"),
        textSecondary = Color.parseColor("#475569"),
        textMuted = Color.parseColor("#64748B"),
        accent = Color.parseColor("#0F766E"),
        accentSoft = Color.parseColor("#CCFBF1")
    )

    val DARK = Palette(
        screenBg = Color.parseColor("#0B1120"),
        cardBg = Color.parseColor("#111827"),
        cardBorder = Color.parseColor("#1F2937"),
        navBg = Color.parseColor("#0F172A"),
        headerBg = Color.parseColor("#0D5C56"),
        inputBg = Color.parseColor("#1E293B"),
        inputBorder = Color.parseColor("#334155"),
        textPrimary = Color.parseColor("#F1F5F9"),
        textSecondary = Color.parseColor("#CBD5E1"),
        textMuted = Color.parseColor("#94A3B8"),
        accent = Color.parseColor("#2DD4BF"),
        accentSoft = Color.parseColor("#134E4A")
    )

    fun palette(dark: Boolean): Palette = if (dark) DARK else LIGHT

    fun roundedCard(p: Palette, radiusPx: Float): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = radiusPx
        setColor(p.cardBg)
        setStroke(2, p.cardBorder)
    }

    fun roundedInput(p: Palette, radiusPx: Float): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = radiusPx
        setColor(p.inputBg)
        setStroke(2, p.inputBorder)
    }

    fun applyRecursively(root: View, dark: Boolean) {
        val p = palette(dark)
        val density = root.resources.displayMetrics.density
        val tag = root.tag as? String
        when (tag) {
            "screen_bg" -> root.setBackgroundColor(p.screenBg)
            "card" -> root.background = roundedCard(p, 14f * density)
            "nav_bg" -> root.setBackgroundColor(p.navBg)
            "header_bg" -> root.setBackgroundColor(p.headerBg)
            "input" -> root.background = roundedInput(p, 10f * density)
        }
        when (root) {
            is EditText -> {
                root.setTextColor(p.textPrimary)
                root.setHintTextColor(p.textMuted)
                if (tag == "input") root.background = roundedInput(p, 10f * density)
            }
            is CheckBox -> root.setTextColor(p.textSecondary)
            is TextView -> {
                when (tag) {
                    "t_primary" -> root.setTextColor(p.textPrimary)
                    "t_secondary" -> root.setTextColor(p.textSecondary)
                    "t_muted" -> root.setTextColor(p.textMuted)
                    "t_accent" -> root.setTextColor(p.accent)
                }
            }
        }
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                applyRecursively(root.getChildAt(i), dark)
            }
        }
    }

    @Suppress("UNUSED_PARAMETER")
    fun ignoreRef(): Int = R.color.primary
}

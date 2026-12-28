package com.routermanager.app.ui

import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.LayerDrawable
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.Switch
import android.widget.TextView

/**
 * Lightweight runtime Light/Dark theme palette applier (0 KB external theme libs).
 * Ensures every screen, card, input, button, switch, checkbox, banner, pill, loading bar,
 * and AlertDialog stays crisp, consistent, and readable on both Light and Dark modes.
 */
object UiTheme {
    enum class Tone { OK, WARN, DANGER, INFO, NEUTRAL }

    data class Palette(
        val screenBg: Int,
        val cardBg: Int,
        val cardBorder: Int,
        val navBg: Int,
        val navBorder: Int,
        val headerBg: Int,
        val headerPillBg: Int,
        val inputBg: Int,
        val inputBorder: Int,
        val loadingBg: Int,
        val textPrimary: Int,
        val textSecondary: Int,
        val textMuted: Int,
        val accent: Int,
        val accentSolid: Int,
        val accentSoft: Int,
        val btnSecondaryBg: Int,
        val btnSecondaryBorder: Int,
        val btnSecondaryText: Int,
        val okBg: Int,
        val okBorder: Int,
        val okText: Int,
        val warnBg: Int,
        val warnBorder: Int,
        val warnText: Int,
        val dangerBg: Int,
        val dangerBorder: Int,
        val dangerText: Int,
        val infoBg: Int,
        val infoBorder: Int,
        val infoText: Int
    )

    val LIGHT = Palette(
        screenBg = Color.parseColor("#F5F7FA"),
        cardBg = Color.parseColor("#FFFFFF"),
        cardBorder = Color.parseColor("#E3E8EF"),
        navBg = Color.parseColor("#FFFFFF"),
        navBorder = Color.parseColor("#E2E8F0"),
        headerBg = Color.parseColor("#0D736B"),
        headerPillBg = Color.parseColor("#0F5E57"),
        inputBg = Color.parseColor("#F8FAFC"),
        inputBorder = Color.parseColor("#D1D9E4"),
        loadingBg = Color.parseColor("#EBFFFFFF"),
        textPrimary = Color.parseColor("#111827"),
        textSecondary = Color.parseColor("#475569"),
        textMuted = Color.parseColor("#64748B"),
        accent = Color.parseColor("#0D9488"),
        accentSolid = Color.parseColor("#0D736B"),
        accentSoft = Color.parseColor("#CCFBF1"),
        btnSecondaryBg = Color.parseColor("#F8FAFC"),
        btnSecondaryBorder = Color.parseColor("#D6DEE8"),
        btnSecondaryText = Color.parseColor("#0D736B"),
        okBg = Color.parseColor("#ECFDF5"),
        okBorder = Color.parseColor("#A7F3D0"),
        okText = Color.parseColor("#065F46"),
        warnBg = Color.parseColor("#FFFBEB"),
        warnBorder = Color.parseColor("#FDE68A"),
        warnText = Color.parseColor("#92400E"),
        dangerBg = Color.parseColor("#FEF2F2"),
        dangerBorder = Color.parseColor("#FECACA"),
        dangerText = Color.parseColor("#991B1B"),
        infoBg = Color.parseColor("#F0F9FF"),
        infoBorder = Color.parseColor("#BAE6FD"),
        infoText = Color.parseColor("#075985")
    )

    val DARK = Palette(
        screenBg = Color.parseColor("#0C121D"),
        cardBg = Color.parseColor("#151F30"),
        cardBorder = Color.parseColor("#253247"),
        navBg = Color.parseColor("#101826"),
        navBorder = Color.parseColor("#243044"),
        headerBg = Color.parseColor("#0D4A45"),
        headerPillBg = Color.parseColor("#145952"),
        inputBg = Color.parseColor("#1B263B"),
        inputBorder = Color.parseColor("#314158"),
        loadingBg = Color.parseColor("#F00F172A"),
        textPrimary = Color.parseColor("#F1F5F9"),
        textSecondary = Color.parseColor("#CBD5E1"),
        textMuted = Color.parseColor("#94A3B8"),
        accent = Color.parseColor("#2DD4BF"),
        accentSolid = Color.parseColor("#0D9488"),
        accentSoft = Color.parseColor("#134E4A"),
        btnSecondaryBg = Color.parseColor("#1B2638"),
        btnSecondaryBorder = Color.parseColor("#314158"),
        btnSecondaryText = Color.parseColor("#5EEAD4"),
        okBg = Color.parseColor("#0D2F27"),
        okBorder = Color.parseColor("#155E4E"),
        okText = Color.parseColor("#6EE7B7"),
        warnBg = Color.parseColor("#30230D"),
        warnBorder = Color.parseColor("#6B4B13"),
        warnText = Color.parseColor("#FCD34D"),
        dangerBg = Color.parseColor("#33181E"),
        dangerBorder = Color.parseColor("#732530"),
        dangerText = Color.parseColor("#FCA5A5"),
        infoBg = Color.parseColor("#10253A"),
        infoBorder = Color.parseColor("#1F476B"),
        infoText = Color.parseColor("#7DD3FC")
    )

    fun palette(dark: Boolean): Palette = if (dark) DARK else LIGHT

    fun dialogTheme(dark: Boolean): Int =
        if (dark) android.R.style.Theme_Material_Dialog_Alert
        else android.R.style.Theme_Material_Light_Dialog_Alert

    fun roundedBox(fill: Int, border: Int, radiusPx: Float, strokePx: Int = 2): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radiusPx
            setColor(fill)
            if (strokePx > 0) setStroke(strokePx, border)
        }

    fun roundedCard(p: Palette, radiusPx: Float): GradientDrawable =
        roundedBox(p.cardBg, p.cardBorder, radiusPx, 2)

    fun roundedInput(p: Palette, radiusPx: Float): GradientDrawable =
        roundedBox(p.inputBg, p.inputBorder, radiusPx, 2)

    private fun navBarDrawable(p: Palette): LayerDrawable {
        val borderLayer = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            setColor(p.navBorder)
        }
        val fillLayer = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            setColor(p.navBg)
        }
        return LayerDrawable(arrayOf(borderLayer, fillLayer)).apply {
            setLayerInset(1, 0, 2, 0, 0)
        }
    }

    fun applyNavItemStyle(tv: TextView, active: Boolean, dark: Boolean) {
        val p = palette(dark)
        val density = tv.resources.displayMetrics.density
        if (active) {
            tv.background = roundedBox(p.accentSoft, p.accentSoft, 14f * density, 0)
            tv.setTextColor(p.accent)
        } else {
            tv.background = null
            tv.setTextColor(p.textMuted)
        }
    }

    fun applyBannerContainerStyle(
        container: View,
        textView: TextView,
        detailsBtn: TextView,
        closeBtn: TextView,
        tone: Tone,
        dark: Boolean
    ) {
        val p = palette(dark)
        val density = container.resources.displayMetrics.density
        val (bg, border, txt) = toneColors(p, tone)
        container.backgroundTintList = null
        container.background = roundedBox(bg, border, 14f * density, 2)
        textView.setTextColor(txt)
        detailsBtn.setTextColor(txt)
        detailsBtn.background = roundedBox(Color.TRANSPARENT, border, 8f * density, 1)
        closeBtn.setTextColor(txt)
    }

    fun applyToneBackground(view: View, tone: Tone, dark: Boolean, radiusDp: Float = 12f, withBorder: Boolean = true) {
        val p = palette(dark)
        val density = view.resources.displayMetrics.density
        val (bg, border, txt) = toneColors(p, tone)
        view.backgroundTintList = null
        view.background = roundedBox(bg, border, radiusDp * density, if (withBorder) 2 else 0)
        if (view is TextView) view.setTextColor(txt)
    }

    fun applyPillStyle(tv: TextView, tone: Tone, dark: Boolean) {
        applyToneBackground(tv, tone, dark, radiusDp = 20f, withBorder = dark)
    }

    fun applyBannerStyle(tv: TextView, tone: Tone, dark: Boolean) {
        applyToneBackground(tv, tone, dark, radiusDp = 12f, withBorder = true)
    }

    private fun toneColors(p: Palette, tone: Tone): Triple<Int, Int, Int> = when (tone) {
        Tone.OK -> Triple(p.okBg, p.okBorder, p.okText)
        Tone.WARN -> Triple(p.warnBg, p.warnBorder, p.warnText)
        Tone.DANGER -> Triple(p.dangerBg, p.dangerBorder, p.dangerText)
        Tone.INFO -> Triple(p.infoBg, p.infoBorder, p.infoText)
        Tone.NEUTRAL -> Triple(p.btnSecondaryBg, p.btnSecondaryBorder, p.textSecondary)
    }

    fun applyButtonStyle(btn: Button, tag: String?, dark: Boolean) {
        val p = palette(dark)
        val density = btn.resources.displayMetrics.density
        btn.backgroundTintList = null
        when (tag) {
            "btn_primary" -> {
                btn.background = roundedBox(p.accentSolid, p.accentSolid, 10f * density, 0)
                btn.setTextColor(Color.WHITE)
            }
            "btn_danger" -> {
                btn.background = roundedBox(p.dangerBg, p.dangerBorder, 10f * density, 2)
                btn.setTextColor(p.dangerText)
            }
            "btn_ok" -> {
                btn.background = roundedBox(p.okBg, p.okBorder, 10f * density, 2)
                btn.setTextColor(p.okText)
            }
            else -> {
                btn.background = roundedBox(p.btnSecondaryBg, p.btnSecondaryBorder, 10f * density, 2)
                btn.setTextColor(p.btnSecondaryText)
            }
        }
    }

    fun applySwitchStyle(sw: Switch, dark: Boolean) {
        val p = palette(dark)
        val states = arrayOf(
            intArrayOf(android.R.attr.state_checked),
            intArrayOf(-android.R.attr.state_checked)
        )
        sw.thumbTintList = ColorStateList(states, intArrayOf(p.accent, if (dark) Color.parseColor("#CBD5E1") else Color.parseColor("#F8FAFC")))
        sw.trackTintList = ColorStateList(states, intArrayOf(p.accentSoft, if (dark) Color.parseColor("#334155") else Color.parseColor("#CBD5E1")))
    }

    fun applyCheckBoxStyle(cb: CheckBox, dark: Boolean) {
        val p = palette(dark)
        val states = arrayOf(
            intArrayOf(android.R.attr.state_checked),
            intArrayOf(-android.R.attr.state_checked)
        )
        cb.buttonTintList = ColorStateList(states, intArrayOf(p.accent, p.textMuted))
        cb.setTextColor(p.textPrimary)
    }

    fun applyRecursively(root: View, dark: Boolean) {
        val p = palette(dark)
        val density = root.resources.displayMetrics.density
        val tag = root.tag as? String

        when (tag) {
            "screen_bg" -> root.setBackgroundColor(p.screenBg)
            "card" -> {
                root.backgroundTintList = null
                root.background = roundedCard(p, 14f * density)
            }
            "nav_bg" -> root.background = navBarDrawable(p)
            "header_bg" -> root.setBackgroundColor(p.headerBg)
            "header_pill" -> {
                root.backgroundTintList = null
                root.background = roundedBox(p.headerPillBg, p.headerPillBg, 20f * density, 0)
            }
            "input" -> {
                root.backgroundTintList = null
                root.background = roundedInput(p, 10f * density)
            }
            "loading_bg" -> root.setBackgroundColor(p.loadingBg)
            "banner_ok" -> applyToneBackground(root, Tone.OK, dark, 12f, true)
            "banner_warn" -> applyToneBackground(root, Tone.WARN, dark, 12f, true)
            "banner_danger" -> applyToneBackground(root, Tone.DANGER, dark, 12f, true)
            "banner_info" -> applyToneBackground(root, Tone.INFO, dark, 12f, true)
            "pill_ok" -> applyToneBackground(root, Tone.OK, dark, 20f, dark)
            "pill_warn" -> applyToneBackground(root, Tone.WARN, dark, 20f, dark)
            "pill_danger" -> applyToneBackground(root, Tone.DANGER, dark, 20f, dark)
            "pill_info" -> applyToneBackground(root, Tone.INFO, dark, 20f, dark)
            "pill_neutral" -> applyToneBackground(root, Tone.NEUTRAL, dark, 20f, true)
        }

        when (root) {
            is Button -> applyButtonStyle(root, tag, dark)
            is CheckBox -> applyCheckBoxStyle(root, dark)
            is Switch -> applySwitchStyle(root, dark)
            is EditText -> {
                root.setTextColor(p.textPrimary)
                root.setHintTextColor(p.textMuted)
                root.backgroundTintList = null
                root.background = roundedInput(p, 10f * density)
            }
            is ProgressBar -> root.indeterminateTintList = ColorStateList.valueOf(p.accent)
            is TextView -> {
                when (tag) {
                    "t_primary" -> root.setTextColor(p.textPrimary)
                    "t_secondary" -> root.setTextColor(p.textSecondary)
                    "t_muted" -> root.setTextColor(p.textMuted)
                    "t_accent" -> root.setTextColor(p.accent)
                    "t_ok" -> root.setTextColor(p.okText)
                    "t_warn" -> root.setTextColor(p.warnText)
                    "t_danger" -> root.setTextColor(p.dangerText)
                    "t_info" -> root.setTextColor(p.infoText)
                }
            }
        }

        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                applyRecursively(root.getChildAt(i), dark)
            }
        }
    }
}

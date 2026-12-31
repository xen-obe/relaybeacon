package org.relaybeacon.android

import android.app.Activity
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.FileProvider
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import java.io.File
import java.io.FileNotFoundException
import java.util.concurrent.Executors

// Reports cached before the current archive checks must be regenerated.
private const val REPORT_PREFIX = "relay-beacon-experiment-v9-"

private fun currentReportName(name: String) = name.startsWith(REPORT_PREFIX) && name.endsWith(".md")

private fun checkedReportText(context: Context, text: String): String {
    synchronized(Python::class.java) {
        if (!Python.isStarted()) Python.start(AndroidPlatform(context.applicationContext))
    }
    val store = Python.getInstance().getModule("apk_store")
    store.callAttr("init", context.noBackupFilesDir.absolutePath)
    return store.callAttr("public_output", text).toString()
}

class ReportProvider : FileProvider() {
    override fun getType(uri: android.net.Uri): String = "text/markdown"

    override fun openFile(uri: android.net.Uri, mode: String): ParcelFileDescriptor {
        if (mode != "r" || !currentReportName(uri.lastPathSegment.orEmpty())) {
            throw FileNotFoundException("Report unavailable")
        }
        try {
            val app = checkNotNull(context)
            val directory = File(app.cacheDir, "reports")
            val file = File(directory, uri.lastPathSegment.orEmpty())
            check(file.canonicalFile.parentFile == directory.canonicalFile &&
                file.canonicalFile.name == file.name)
            checkedReportText(app, file.readText())
        } catch (_: Exception) {
            throw FileNotFoundException("Report unavailable")
        }
        return super.openFile(uri, mode) ?: throw FileNotFoundException("Report unavailable")
    }
}

/** Preview, SAF and the chooser all use the same immutable, private snapshot. */
class ReportActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val directory by lazy { File(cacheDir, "reports") }
    private var snapshot: File? = null
    private var shared = false
    private lateinit var status: TextView
    private lateinit var preview: ListView
    private lateinit var save: Button
    private lateinit var share: Button

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val gap = (16 * resources.displayMetrics.density).toInt()
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(gap, gap, gap, gap)
            setBackgroundColor(Color.rgb(244, 248, 250))
        }
        val bar = LinearLayout(this)
        bar.addView(Button(this).apply {
            text = "返回"
            setOnClickListener { finish() }
        })
        save = Button(this).apply {
            text = "保存 .md"
            isAllCaps = false
            isEnabled = false
            setOnClickListener { saveDocument() }
        }
        share = Button(this).apply {
            text = "分享报告"
            isEnabled = false
            setOnClickListener { shareDocument() }
        }
        for (button in listOf(save, share)) bar.addView(button, LinearLayout.LayoutParams(0, -2, 1f))
        layout.addView(bar)
        status = TextView(this).apply {
            text = "正在读取本机记录…"
            setPadding(0, gap / 2, 0, gap)
            setTextColor(Color.rgb(22, 73, 86))
        }
        layout.addView(status)
        preview = ListView(this).apply {
            divider = null
            setBackgroundColor(Color.WHITE)
            setPadding(gap, gap, gap, gap)
            clipToPadding = false
        }
        layout.addView(preview, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(layout)

        // A picker can outlive the Activity. Never substitute a new report on return.
        shared = state?.getBoolean("shared") == true
        val restored = state?.getString("snapshot")?.let { File(directory, File(it).name) }
        snapshot = restored
        worker.execute {
            try {
                require(restored == null || currentSnapshot(restored))
                directory.mkdirs()
                val cutoff = System.currentTimeMillis() - 86_400_000L
                directory.listFiles()?.forEach { if (it != restored && it.lastModified() < cutoff) it.delete() }
                val file = restored ?: createReport()
                check(currentSnapshot(file))
                val lines = file.readLines()
                check(lines.isNotEmpty())
                checkedReportText(applicationContext, lines.joinToString("\n"))
                runOnUiThread {
                    if (isDestroyed || isFinishing) {
                        if (restored == null) file.delete()
                        return@runOnUiThread
                    }
                    snapshot = file
                    preview.adapter = ReportLines(lines)
                    status.text = "本机预览 · 含站点名、主机、模型和检测记录，不含密钥。保存或分享前请确认内容和接收方。"
                    save.isEnabled = true
                    share.isEnabled = true
                }
            } catch (_: Exception) {
                runOnUiThread { status.text = "无法读取报告。请返回确认站点与本机存储后重新导出。" }
            }
        }
    }

    private fun currentSnapshot(file: File): Boolean = try {
        file.isFile && currentReportName(file.name) && file.canonicalFile.name == file.name &&
            file.canonicalFile.parentFile == directory.canonicalFile
    } catch (_: Exception) {
        false
    }

    private fun createReport(): File {
        synchronized(Python::class.java) {
            if (!Python.isStarted()) Python.start(AndroidPlatform(applicationContext))
        }
        val python = Python.getInstance()
        python.getModule("apk_store").callAttr("init", noBackupFilesDir.absolutePath)
        val module = python.getModule("apk_report")
        val report = if (intent.hasExtra("site_id")) {
            val id = intent.getLongExtra("site_id", -1L)
            require(id > 0)
            module.callAttr("export_report", id)
        } else module.callAttr("export_report")
        val file = File.createTempFile(REPORT_PREFIX, ".md", directory)
        try {
            file.writeText(report.toString(), Charsets.UTF_8)
            return file
        } catch (error: Exception) {
            file.delete()
            throw error
        }
    }

    private fun saveDocument() {
        if (snapshot?.let { currentSnapshot(it) } != true) {
            notice("报告不可用，请重新生成。")
            return
        }
        try {
            val picker = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "text/markdown"
                putExtra(Intent.EXTRA_LOCAL_ONLY, true)
                putExtra(Intent.EXTRA_TITLE, "relay-beacon-report.md")
            }
            startActivityForResult(picker, SAVE_REPORT)
        } catch (_: Exception) {
            notice("无法打开文件选择器，请检查系统文档应用。")
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != SAVE_REPORT) return
        if (resultCode != RESULT_OK) {
            notice("已取消保存。")
            return
        }
        val uri = data?.data
        val file = snapshot
        if (file == null || !currentSnapshot(file) || uri == null || uri.scheme != "content") {
            notice("无法保存，请重新选择文件。")
            return
        }
        worker.execute {
            val message = try {
                check(currentSnapshot(file))
                val text = checkedReportText(applicationContext, file.readText())
                checkNotNull(contentResolver.openOutputStream(uri, "wt")).use {
                    it.write(text.toByteArray(Charsets.UTF_8))
                }
                "已保存 Markdown 报告。"
            } catch (_: Exception) {
                "保存失败，请确认存储空间和目标位置后重试。"
            }
            runOnUiThread { notice(message) }
        }
    }

    private fun shareDocument() {
        val file = snapshot ?: return
        try {
            check(currentSnapshot(file))
            checkedReportText(applicationContext, file.readText())
            val uri = FileProvider.getUriForFile(this, "$packageName.reports", file)
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/markdown"
                putExtra(Intent.EXTRA_STREAM, uri)
                clipData = ClipData.newUri(contentResolver, "Relay Beacon", uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(send, "分享 Markdown 报告"))
            shared = true
        } catch (_: Exception) {
            notice("无法分享，请重新生成报告或保存为文件。")
        }
    }

    private fun notice(message: String) = Toast.makeText(applicationContext, message, Toast.LENGTH_LONG).show()

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString("snapshot", snapshot?.name)
        outState.putBoolean("shared", shared)
    }

    override fun onDestroy() {
        if (isFinishing && !shared) snapshot?.let { file -> worker.execute { file.delete() } }
        worker.shutdown()
        super.onDestroy()
    }

    // Recycle rows for large catalogs. Render literal text only, never HTML or links.
    private class ReportLines(private val lines: List<String>) : BaseAdapter() {
        override fun getCount() = lines.size
        override fun getItem(position: Int) = lines[position]
        override fun getItemId(position: Int) = position.toLong()
        override fun isEnabled(position: Int) = false
        override fun areAllItemsEnabled() = false
        override fun getView(position: Int, view: View?, parent: ViewGroup): View {
            val line = getItem(position)
            val heading = line.startsWith('#')
            return (view as? TextView ?: TextView(parent.context)).apply {
                text = line
                textSize = if (heading) 17f else 14f
                setTextColor(if (heading) Color.rgb(13, 99, 99) else Color.rgb(21, 45, 67))
            }
        }
    }

    private companion object {
        const val SAVE_REPORT = 3104
    }
}

package org.relaybeacon.android

import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Only packaged code runs in this view. The credential dialog and file pickers are native. */
class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var page: WebView
    private var busy = false
    private var visible = false
    private var foregroundStopped = AtomicBoolean(true)
    private var dialog: AlertDialog? = null

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.statusBarColor = Color.WHITE
        window.navigationBarColor = Color.WHITE
        window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or
            View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
        page = WebView(this).apply {
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            settings.apply {
                javaScriptEnabled = true
                allowFileAccess = false
                allowContentAccess = false
                blockNetworkLoads = true
                domStorageEnabled = false
                setGeolocationEnabled(false)
            }
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) = true
                override fun onPageFinished(view: WebView, url: String) {
                    view.evaluateJavascript("window.beaconVisible && beaconVisible($visible)", null)
                }
            }
            addJavascriptInterface(Bridge(), "Beacon")
        }
        setContentView(page)
        fun asset(name: String) = assets.open("dashboard.$name").bufferedReader().use { it.readText() }
        val html = asset("html").replace("/*STYLE*/", asset("css")).replace("/*SCRIPT*/", asset("js"))
        page.loadDataWithBaseURL("https://relay-beacon.invalid/", html, "text/html", "UTF-8", null)
    }

    private inner class Bridge {
        @JavascriptInterface
        fun post(raw: String) {
            runOnUiThread {
                if (isFinishing || isDestroyed || busy) return@runOnUiThread
                busy = true
                try {
                    require(raw.length <= 16_384)
                    val request = JSONObject(raw)
                    val action = request.getString("action")
                    when (action) {
                        "save" -> confirmSite(request)
                        "delete" -> confirm(request, "删除站点？", "同时删除本站 Key、检测、实验和历史评分记录。此操作无法撤销。")
                        "clear" -> confirm(request, "清除本站 Key？", "保留站点和历史，停止自动复检。")
                        "check", "all" -> confirm(request, "授权目录检测", if (action == "all")
                            "确认有权检测全部可主动访问的站点。每个站点仅使用自己的 Key 请求 HTTPS 模型目录。"
                            else "确认有权检测本站。只请求 HTTPS 模型目录，不发送推理请求。")
                        "experiment" -> {
                            confirm(request, "授权单次证伪实验", request.getString("model") +
                                "\n确认已获本站推理授权。将发送一次真实请求，可能消耗额度。" +
                                "只检验 Token 加和声明，不能证明模型身份。")
                        }
                        "report" -> {
                            ReportExport.show(this@MainActivity, if (request.has("id")) request.getLong("id") else null)
                            finishRequest()
                        }
                        "import" -> pickConfig(false)
                        "export" -> pickConfig(true)
                        "poll" -> if (visible) execute(request) else finishRequest()
                        "read", "review" -> execute(request)
                        else -> fail()
                    }
                } catch (_: Exception) {
                    fail()
                }
            }
        }
    }

    private fun confirmation(title: String, message: String) = AlertDialog.Builder(this)
        .setTitle(title).setMessage(message)
        .setNegativeButton("取消") { _, _ -> finishRequest() }
        .setOnCancelListener { finishRequest() }

    private fun confirm(request: JSONObject, title: String, message: String) {
        dialog = confirmation(title, message)
            .setPositiveButton("确认") { _, _ -> execute(request) }.show()
    }

    private fun confirmSite(request: JSONObject) {
        val password = EditText(this).apply {
            hint = if (request.has("id")) "留空保留本次进程 Key；重启后请重新填" else "公开接口可留空"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or EditorInfo.IME_ACTION_DONE
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            isSaveEnabled = false
            setSingleLine(true)
        }
        val message = buildString {
            append(request.getString("base_url"))
            append("\nKey 仅在当前进程中使用，文件只保存环境变量名；进程退出后需重新填写。")
            if (request.optBoolean("changed")) append("\n更换地址将重置历史。如有 Key 请重新填写，或先清除原 Key。")
            if (request.optBoolean("check_now") || request.optInt("auto_minutes") > 0 ||
                request.optString("poll_tier") != "manual") append("\n保存即确认已获授权按所选频率查询模型目录。")
        }
        dialog = confirmation("本站 API Key", message).setView(password)
            .setPositiveButton("保存") { _, _ -> execute(request, password.text.toString().trim()) }
            .setOnDismissListener { password.text.clear() }.create().also {
                it.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                it.show()
            }
    }

    private fun pickConfig(export: Boolean) {
        val intent = Intent(if (export) Intent.ACTION_CREATE_DOCUMENT else Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE).setType(if (export) "application/json" else "*/*")
            .putExtra(Intent.EXTRA_LOCAL_ONLY, true)
        if (export) intent.putExtra(Intent.EXTRA_TITLE, "config.json")
        startActivityForResult(intent, if (export) EXPORT else IMPORT)
    }

    @Deprecated("Activity file picker")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (!busy || requestCode !in listOf(EXPORT, IMPORT)) return
        val uri = data?.data
        if (resultCode != RESULT_OK || uri == null) return finishRequest()
        if (uri.scheme != "content") return fail()
        execute(JSONObject().put("action", if (requestCode == EXPORT) "export" else "import"), uri = uri)
    }

    private fun execute(request: JSONObject, key: String = "", uri: Uri? = null) {
        val stopped = foregroundStopped
        worker.execute task@{
            try {
                synchronized(Python::class.java) {
                    if (!Python.isStarted()) Python.start(AndroidPlatform(applicationContext))
                }
                val python = Python.getInstance()
                python.getModule("apk_store").callAttr("init", noBackupFilesDir.absolutePath)
                val ui = python.getModule("apk_ui")
                val action = request.getString("action")
                if (action == "export") {
                    val bytes = ui.callAttr("export_config").toString().toByteArray()
                    checkNotNull(contentResolver.openOutputStream(checkNotNull(uri), "wt")).use { it.write(bytes) }
                    runOnUiThread { finishRequest("{\"ok\":true,\"message\":\"配置已保存\"}") }
                    return@task
                }
                if (action == "import") {
                    val bytes = checkNotNull(contentResolver.openInputStream(checkNotNull(uri))).use {
                        it.buffered().readBytesLimited()
                    }
                    request.put("config", String(bytes, Charsets.UTF_8))
                }
                val response = ui.callAttr("dispatch", request.toString(), key, stopped).toString()
                if (action in listOf("save", "clear", "delete", "import", "experiment", "read")) {
                    try {
                        ProbeScheduler.sync(applicationContext)
                    } catch (_: Exception) {
                        // A scheduled job can fail after a successful database commit.
                        // Never report a failed save or invite the user to submit it twice.
                        runOnUiThread {
                            android.widget.Toast.makeText(this, "后台调度未同步，请检查系统任务限制。",
                                android.widget.Toast.LENGTH_LONG).show()
                        }
                    }
                }
                runOnUiThread { finishRequest(response) }
            } catch (_: Exception) {
                // Provider exceptions and Chaquopy tracebacks may contain private request data.
                runOnUiThread { fail() }
            }
        }
    }

    private fun java.io.InputStream.readBytesLimited(): ByteArray {
        val buffer = ByteArray(100_001)
        var size = 0
        while (size < buffer.size) {
            val n = read(buffer, size, buffer.size - size)
            if (n < 0) return buffer.copyOf(size)
            size += n
        }
        error("config size")
    }

    private fun fail() = finishRequest("{\"ok\":false,\"error\":\"本机操作失败，请检查存储、文件或站点设置。\"}")

    private fun finishRequest(response: String = "{\"cancelled\":true}") {
        busy = false
        if (isDestroyed || isFinishing) return
        val quoted = JSONObject.quote(response).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
        page.evaluateJavascript("beaconResult($quoted)", null)
    }

    override fun onResume() {
        super.onResume()
        visible = true
        foregroundStopped = AtomicBoolean(false)
        page.onResume()
        page.evaluateJavascript("window.beaconVisible && beaconVisible(true)", null)
    }

    override fun onPause() {
        visible = false
        foregroundStopped.set(true)
        page.evaluateJavascript("window.beaconVisible && beaconVisible(false)", null)
        page.onPause()
        super.onPause()
    }

    @Deprecated("Handle dashboard history")
    override fun onBackPressed() {
        page.evaluateJavascript("window.beaconBack && beaconBack()") { if (it != "true") finish() }
    }

    override fun onDestroy() {
        dialog?.dismiss()
        worker.shutdownNow()
        page.removeJavascriptInterface("Beacon")
        page.destroy()
        super.onDestroy()
    }

    private companion object {
        const val EXPORT = 310
        const val IMPORT = 311
    }
}

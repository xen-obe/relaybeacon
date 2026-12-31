package org.relaybeacon.android

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.os.Handler
import android.os.Looper
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** One network-constrained heartbeat. Jobs contain no URLs, site IDs or credentials. */
object ProbeScheduler {
    private const val JOB_ID = 0x5242
    private const val PERIOD_MS = 15L * 60 * 1000

    // Called on the dashboard worker after opening the local store.
    fun sync(context: Context) {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
        val enabled = Python.getInstance().getModule("apk_probe")
            .callAttr("background_enabled").toBoolean()
        val pending = scheduler.getPendingJob(JOB_ID)
        if (!enabled) {
            if (pending != null) scheduler.cancel(JOB_ID)
        } else if (pending == null) {
            val job = JobInfo.Builder(JOB_ID, ComponentName(context, ProbeJobService::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPeriodic(PERIOD_MS)
                .setPersisted(true)
                .build()
            check(scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS)
        }
    }
}

class ProbeJobService : JobService() {
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private var active: AtomicBoolean? = null

    override fun onStartJob(params: JobParameters): Boolean {
        val stopped = AtomicBoolean(false)
        active = stopped
        worker.execute {
            try {
                synchronized(Python::class.java) {
                    if (!Python.isStarted()) Python.start(AndroidPlatform(applicationContext))
                }
                val python = Python.getInstance()
                python.getModule("apk_store").callAttr("init", noBackupFilesDir.absolutePath)
                if (!stopped.get()) {
                    python.getModule("apk_probe").callAttr("run_background", stopped)
                }
            } catch (_: Exception) {
                // Do not log exception data or invent an outage on a local failure.
                // The periodic job will consult SQLite again on its next run.
            } finally {
                main.post {
                    if (active === stopped) {
                        active = null
                        jobFinished(params, false)
                    }
                }
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        active?.set(true)
        active = null
        return false
    }

    override fun onDestroy() {
        active?.set(true)
        active = null
        worker.shutdownNow()
        super.onDestroy()
    }
}

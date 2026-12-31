package org.relaybeacon.android

import android.app.Activity
import android.content.Intent

/** Open the local Markdown preview. Omit siteId for the overview, or pass the SQLite site ID.
 * ReportActivity owns the document picker and share sheet. No credentials or snapshots in intents.
 */
object ReportExport {
    fun show(activity: Activity, siteId: Long? = null) {
        activity.startActivity(Intent(activity, ReportActivity::class.java).apply {
            siteId?.let { putExtra("site_id", it) }
        })
    }
}

package com.satark.mobile

import androidx.activity.ComponentActivity
import android.app.AlertDialog
import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import android.widget.LinearLayout
import androidx.core.view.WindowCompat
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkInfo
import androidx.work.workDataOf
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : ComponentActivity() {
    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var statusText by mutableStateOf("READY · OFFLINE ENGINE STARTS ON FIRST USE")
    private var resultsText by mutableStateOf("No scans yet. Share a file to SATARK or choose files above. Results and evidence are stored locally.")
    private var datasetSourceText by mutableStateOf("EMBER2024-2024-12-14")
    private var datasetStatusText by mutableStateOf("HISTORICAL SNAPSHOT · INSTALLED AND VERIFIED ON FIRST ENGINE USE")
    private var cancelButtonVisible by mutableStateOf(false)
    private var cancelButtonEnabled by mutableStateOf(true)
    private val scanInProgress = AtomicBoolean(false)
    private val cancelScanRequested = AtomicBoolean(false)
    private var pendingExportJson: String? = null
    private var starterSnapshotError: String? = null
    private val maxBytes = 64L * 1024L * 1024L
    private val prefs by lazy { getSharedPreferences("satark_file_guard", MODE_PRIVATE) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ScanTempFiles.cleanup(cacheDir)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        window.statusBarColor = android.graphics.Color.TRANSPARENT
        window.navigationBarColor = android.graphics.Color.TRANSPARENT
        // Defer Chaquopy startup and snapshot verification until an engine-backed action.
        val localSnapshot = File(filesDir, "file_guard_intelligence.sqlite3")
        restoreLastScanStatus()
        datasetStatusText = if (localSnapshot.isFile) {
            "LOCAL HISTORICAL SNAPSHOT PRESENT · ENGINE STARTS ON FIRST USE"
        } else {
            "HISTORICAL SNAPSHOT INSTALLED AND VERIFIED ON FIRST ENGINE USE"
        }
        setContent {
            SatarkFileGuardScreen(
                statusText = statusText,
                datasetStatusText = datasetStatusText,
                resultsText = resultsText,
                datasetSourceText = datasetSourceText,
                onDatasetSourceChange = { datasetSourceText = it.take(160) },
                cancelVisible = cancelButtonVisible,
                cancelEnabled = cancelButtonEnabled,
                onChooseFiles = { chooseFile() },
                onCancelScan = { requestScanCancellation() },
                onChooseFolder = { chooseFolder() },
                onScanFolder = { enqueueFolderScan() },
                onFrequentScan = { enableFrequentScan() },
                onDailyScan = { enableDailyScan() },
                onStopScans = { stopBackgroundScans() },
                onImportSnapshot = { chooseDataset() },
                onDatasetCoverage = { showDatasetStats() },
                onClearDataset = { confirmClearDataset() },
                onRestoreSnapshot = { restoreBundledSnapshot() },
                onHistorySearch = { chooseHistoryFilters() },
                onExportLatest = { exportLatestEvidenceReport() },
                onVerifyChain = { verifyAuditChain() },
                onClearHistory = { clearHistory() },
                onRemoveFolderAccess = { removeFolderAccess() },
            )
        }
        handleIncomingIntent(intent)
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
        }
    }

    /** Restore the last completed/cancelled scan summary after process recreation. */
    private fun restoreLastScanStatus() {
        val foregroundScanAt = prefs.getLong("last_scan_ms", 0L)
        val folderScanAt = prefs.getLong("last_folder_scan_ms", 0L)
        val lastScanAt = maxOf(foregroundScanAt, folderScanAt)
        val folderCancelledAt = prefs.getLong("last_folder_scan_cancelled_ms", 0L)
        statusText = when {
            folderCancelledAt > lastScanAt -> {
                val scanned = prefs.getInt("last_folder_scan_cancelled_scanned", 0)
                val examined = prefs.getInt("last_folder_scan_cancelled_examined", 0)
                val skipped = prefs.getInt("last_folder_scan_cancelled_skipped", 0)
                "LAST FOLDER SCAN CANCELLED · " + scanned + " COMPLETED · " + examined +
                    " EXAMINED · " + skipped + " SKIPPED · PARTIAL RESULTS NOT PUBLISHED · RUN AGAIN TO COMPLETE"
            }
            lastScanAt > 0L -> {
                val folderWasLatest = folderScanAt >= foregroundScanAt
                val count = if (folderWasLatest) prefs.getInt("last_folder_scan_files", 0) else prefs.getInt("last_scan_files", 0)
                val skipped = if (folderWasLatest) prefs.getInt("last_folder_scan_skipped", 0) else prefs.getInt("last_scan_failed", 0)
                val notStarted = if (folderWasLatest) 0 else prefs.getInt("last_scan_not_started", 0) + prefs.getInt("last_scan_cancelled", 0)
                val alerts = if (folderWasLatest) prefs.getInt("last_folder_scan_alerts", 0) else 0
                val limitNote = if (folderWasLatest && prefs.getBoolean("last_folder_scan_limit_reached", false)) " · LIMIT REACHED — RUN AGAIN TO CONTINUE" else ""
                "LAST LOCAL SCAN · " + java.text.DateFormat.getDateTimeInstance().format(java.util.Date(lastScanAt)) +
                    " · " + count + " SCANNED · " + skipped + " SKIPPED · " + notStarted + " NOT STARTED · " + alerts + " ALERTS" + limitNote
            }
            !prefs.getString(KEY_TREE_URI, null).isNullOrBlank() -> "FOLDER ACCESS GRANTED · READY TO SCAN"
            else -> "READY · OFFLINE ENGINE STARTS ON FIRST USE"
        }
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun ensurePython() {
        if (!Python.isStarted()) Python.start(AndroidPlatform(applicationContext))
    }

    /**
     * Initialize the expensive offline runtime only on a worker thread when a
     * user invokes an engine-backed action. Snapshot copying is checksum-verified
     * before the Python bridge opens it; a missing snapshot does not disable the
     * deterministic byte/structure checks.
     */
    private fun bridge() = run {
        try {
            installBundledSnapshotIfMissing()
        } catch (error: Exception) {
            starterSnapshotError = error.javaClass.simpleName
            mainHandler.post {
                datasetStatusText = "STARTER SNAPSHOT UNAVAILABLE · " + starterSnapshotError
            }
        }
        ensurePython()
        val snapshotPresent = File(filesDir, "file_guard_intelligence.sqlite3").isFile
        mainHandler.post {
            if (starterSnapshotError == null) {
                datasetStatusText = if (snapshotPresent) {
                    "LOCAL HISTORICAL SNAPSHOT PRESENT · COVERAGE AVAILABLE ON REQUEST"
                } else {
                    "NO HISTORICAL SNAPSHOT · BYTE AND STRUCTURE CHECKS REMAIN AVAILABLE"
                }
            }
        }
        Python.getInstance().getModule("android_bridge")
    }

    private fun chooseFile() {
        val picker = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        }
        startActivityForResult(picker, REQUEST_FILES)
    }

    private fun chooseDataset() {
        val source = datasetSourceText.trim()
        if (source.isBlank()) {
            statusText = "ENTER A DATASET SOURCE ID BEFORE IMPORTING"
            return
        }
        val picker = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        }
        startActivityForResult(picker, REQUEST_DATASET)
    }

    private fun importDatasets(uris: List<Uri>) {
        val source = datasetSourceText.trim()
        val manifests = uris.filter { displayName(it).lowercase().endsWith("_manifest.json") }
        val sourceManifests = uris.filter {
            displayName(it).lowercase().startsWith("ember2024_download_") &&
                displayName(it).lowercase().endsWith(".json")
        }
        val csvUris = uris.filter { displayName(it).lowercase().endsWith(".csv") }
        if (csvUris.isEmpty()) {
            statusText = "SELECT ONE OR MORE CSV PARTS"
            return
        }
        if (csvUris.size > 256) {
            statusText = "IMPORT IN BATCHES OF UP TO 256 CSV PARTS"
            resultsText = "Too many CSV parts were selected. Split the snapshot into batches of at most 256 parts; keep the same source ID and manifest for each batch."
            return
        }
        if (source.startsWith("EMBER2024", ignoreCase = true) &&
            (manifests.size != 1 || sourceManifests.size != 1)
        ) {
            statusText = "EMBER2024 IMPORT REQUIRES BOTH PROVENANCE MANIFESTS"
            resultsText = "Select the converter *_manifest.json, its matching ember2024_download_*.json source manifest, and the CSV part files. SATARK verifies the source-manifest digest and every CSV checksum before importing."
            return
        }
        if (manifests.size > 1 || sourceManifests.size > 1) {
            statusText = "SELECT ONLY ONE DATASET MANIFEST"
            return
        }
        statusText = "VERIFYING OFFLINE DATASET MANIFEST…"
        executor.execute {
            var manifestParts: Map<String, String> = emptyMap()
            var manifestError: String? = null
            if (manifests.size == 1) {
                try {
                    val manifestBytes = readBounded(manifests.first())
                    val manifest = JSONObject(String(manifestBytes, Charsets.UTF_8))
                    if (source.startsWith("EMBER2024", ignoreCase = true)) {
                        val pinnedRevision = "8cc201a3d2a1cb2957123eb5ad996d5a3178bbcc"
                        if (manifest.optString("dataset") != "EMBER2024" ||
                            manifest.optString("upstream_revision") != pinnedRevision ||
                            manifest.optString("collection_window") != "2023-09-24 through 2024-12-14" ||
                            manifest.optString("dataset_repository_license") != "Apache-2.0"
                        ) {
                            throw IllegalArgumentException("Manifest is not the pinned EMBER2024 historical snapshot")
                        }
                        val sourceManifest = manifest.optJSONObject("source_manifest")
                            ?: throw IllegalArgumentException("Verified source archive manifest is missing")
                        val sourceManifestName = sourceManifest.optString("file")
                        val sourceManifestUri = sourceManifests.singleOrNull()?.takeIf {
                            displayName(it) == sourceManifestName
                        } ?: throw IllegalArgumentException("Selected source manifest does not match converter provenance")
                        val sourceManifestBytes = readBounded(sourceManifestUri)
                        if (sha256Hex(sourceManifestBytes) != sourceManifest.optString("sha256").lowercase()) {
                            throw IllegalArgumentException("Source download manifest checksum mismatch")
                        }
                        val sourceDocument = JSONObject(String(sourceManifestBytes, Charsets.UTF_8))
                        if (sourceDocument.optString("dataset") != "EMBER2024" ||
                            sourceDocument.optString("dataset_revision") != pinnedRevision ||
                            sourceDocument.optString("split") != manifest.optString("input_split") ||
                            sourceDocument.optString("file_type").lowercase() != manifest.optString("input_file_type").lowercase()
                        ) {
                            throw IllegalArgumentException("Source download manifest does not match the converted snapshot")
                        }
                        val sourceArchives = sourceDocument.optJSONArray("archives")
                            ?: throw IllegalArgumentException("Source download manifest has no archive list")
                        val convertedArchives = sourceManifest.optJSONArray("archives")
                            ?: throw IllegalArgumentException("Converter provenance has no archive list")
                        if (sourceArchives.length() == 0 || sourceArchives.length() != convertedArchives.length()) {
                            throw IllegalArgumentException("Source archive lists do not match")
                        }
                        for (archiveIndex in 0 until sourceArchives.length()) {
                            val downloaded = sourceArchives.getJSONObject(archiveIndex)
                            val converted = convertedArchives.getJSONObject(archiveIndex)
                            if (downloaded.optString("file") != converted.optString("file") ||
                                downloaded.optString("sha256").lowercase() != converted.optString("sha256").lowercase() ||
                                downloaded.optLong("bytes", -1L) != converted.optLong("bytes", -2L)
                            ) {
                                throw IllegalArgumentException("Source archive provenance mismatch")
                            }
                        }
                        if (sourceManifest.optString("dataset_revision") != pinnedRevision ||
                            !sourceManifest.optString("sha256").matches(Regex("^[a-fA-F0-9]{64}$"))
                        ) {
                            throw IllegalArgumentException("Source archive provenance is invalid")
                        }
                        val archives = sourceManifest.optJSONArray("archives")
                            ?: throw IllegalArgumentException("Source archive list is missing")
                        if (archives.length() == 0) {
                            throw IllegalArgumentException("Source archive list is empty")
                        }
                        for (archiveIndex in 0 until archives.length()) {
                            val archive = archives.getJSONObject(archiveIndex)
                            if (archive.optString("file").isBlank() ||
                                !archive.optString("sha256").matches(Regex("^[a-fA-F0-9]{64}$")) ||
                                archive.optLong("bytes", 0L) <= 0L
                            ) {
                                throw IllegalArgumentException("Source archive record is invalid")
                            }
                        }
                        if ((manifest.optJSONObject("rows")?.optInt("exported_rows", 0) ?: 0) <= 0) {
                            throw IllegalArgumentException("Historical snapshot contains no labelled hashes")
                        }
                    }
                    val parts = manifest.optJSONArray("parts")
                        ?: throw IllegalArgumentException("Manifest has no parts list")
                    if (parts.length() == 0) {
                        throw IllegalArgumentException("Manifest contains no CSV parts")
                    }
                    val parsed = mutableMapOf<String, String>()
                    for (index in 0 until parts.length()) {
                        val part = parts.getJSONObject(index)
                        val filename = part.optString("file")
                        val digest = part.optString("sha256").lowercase()
                        if (filename.isBlank() || !digest.matches(Regex("^[a-f0-9]{64}$"))) {
                            throw IllegalArgumentException("Manifest contains an invalid part entry")
                        }
                        if (parsed.put(filename, digest) != null) {
                            throw IllegalArgumentException("Manifest contains duplicate filenames")
                        }
                    }
                    manifestParts = parsed
                } catch (error: Exception) {
                    manifestError = error.javaClass.simpleName
                }
            }

            var inserted = 0
            var skipped = 0
            var rejected = 0
            var failures = 0
            var checksumVerified = 0
            val summaries = mutableListOf<String>()
            if (manifestError != null) {
                failures = csvUris.size
                summaries.add("Manifest rejected · " + manifestError)
            } else {
                csvUris.forEachIndexed { index, uri ->
                    val name = displayName(uri)
                    try {
                        val expected = if (manifests.isNotEmpty()) {
                            manifestParts[name] ?: throw IllegalArgumentException("CSV part is not listed in the selected manifest")
                        } else {
                            ""
                        }
                        val bytes = readBounded(uri)
                        val sourceId = (source + ":" + name).take(160)
                        val response = bridge()
                            .callAttr("import_csv_snapshot", bytes, sourceId, filesDir.absolutePath, expected).toString()
                        val payload = JSONObject(response)
                        val counts = payload.getJSONObject("import")
                        inserted += counts.optInt("inserted")
                        skipped += counts.optInt("skipped")
                        rejected += counts.optInt("rejected")
                        if (payload.optBoolean("checksum_verified")) checksumVerified += 1
                        summaries.add(name + " · imported " + counts.optInt("inserted") +
                            if (payload.optBoolean("checksum_verified")) " · checksum verified" else " · checksum not supplied")
                    } catch (error: Exception) {
                        failures += 1
                        summaries.add(name + " · rejected (" + error.javaClass.simpleName + ")")
                    }
                    mainHandler.post {
                        statusText = "IMPORTING PART " + (index + 1) + " / " + csvUris.size
                    }
                }
            }
            val stats = try {
                JSONObject(bridge()
                    .callAttr("scan_stats", filesDir.absolutePath).toString())
            } catch (_: Exception) {
                JSONObject()
            }
            mainHandler.post {
                resultsText = "Historical CSV import complete\nInserted: " + inserted +
                    " · Duplicates: " + skipped + " · Invalid rows: " + rejected +
                    " · Failed files: " + failures + "\nChecksum-verified parts: " + checksumVerified +
                    "\n\nCurrent local dataset: " + stats.optInt("total") + " hashes (" +
                    stats.optInt("malicious") + " malicious · " + stats.optInt("benign") +
                    " benign)\n\n" + summaries.joinToString("\n")
                datasetStatusText = "HISTORICAL DATASET · " + stats.optInt("total") +
                    " HASHES · " + stats.optInt("malicious") + " MALICIOUS · " +
                    stats.optInt("benign") + " BENIGN"
                statusText = "OFFLINE DATASET IMPORT FINISHED"
            }
        }
    }

    // Small native text helpers remain for the platform AlertDialog used by history filters.
    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun text(value: String, size: Float, color: Int, bold: Boolean): TextView =
        TextView(this).apply {
            text = value
            textSize = size
            setTextColor(color)
            if (bold) setTypeface(typeface, android.graphics.Typeface.BOLD)
            setLineSpacing(dp(2).toFloat(), 1.04f)
            setPadding(0, dp(5), 0, dp(8))
        }
    private fun chooseHistoryFilters() {
        val choices = listOf(
            "All verdicts", "Known threat", "Signature match", "Suspicious",
            "Needs review", "No known threat detected"
        )
        val search = EditText(this).apply {
            hint = "Filename, SHA-256, or file type"
            isSingleLine = true
            filters = arrayOf(android.text.InputFilter.LengthFilter(256))
            setTextColor(0xFFF3F5FF.toInt())
            setHintTextColor(0xFF8D9AB2.toInt())
        }
        val verdict = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_item, choices).also {
                it.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
            }
            contentDescription = "Filter scan history by verdict"
        }
        val fields = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
            addView(text("Search the newest 100 matching local records by filename, SHA-256, or detected type.",
                13f, 0xFFB8C2D8.toInt(), false))
            addView(search)
            addView(text("Verdict filter", 13f, 0xFFB8C2D8.toInt(), true))
            addView(verdict)
        }
        AlertDialog.Builder(this)
            .setTitle("Search scan history")
            .setView(fields)
            .setNegativeButton("Cancel", null)
            .setNeutralButton("Clear filters") { _, _ -> showHistory() }
            .setPositiveButton("Search") { _, _ ->
                val selected = verdict.selectedItem?.toString().orEmpty()
                showHistory(search.text.toString(), selected.takeUnless { it == choices.first() }.orEmpty())
            }
            .show()
    }

    private fun showHistory(search: String = "", verdict: String = "") {
        executor.execute {
            try {
                val json = bridge()
                    .callAttr("scan_history", filesDir.absolutePath, search, verdict).toString()
                val array = org.json.JSONArray(json)
                val lines = (0 until array.length()).map { index ->
                    val item = array.getJSONObject(index)
                    val report = item.optJSONObject("report")
                    val audit = report?.optJSONObject("audit_chain")
                    val assessment = report?.optJSONObject("assessment")
                    val evidence = report?.optJSONObject("evidence")
                    val trace = evidence?.optJSONArray("agent_trace")?.toString(2).orEmpty()
                    val snapshot = report?.optJSONObject("snapshot")
                    val source = evidence?.optJSONObject("intelligence_match")?.optString("source").orEmpty()
                    item.optString("scanned_at") + " · " + item.optString("verdict") +
                        " · " + item.optString("filename") + "\nSHA-256: " + item.optString("sha256") +
                        "\nEvidence report: " + report?.optString("report_sha256").orEmpty() +
                        "\nAudit chain: #" + audit?.optInt("sequence") + " · " + audit?.optString("entry_sha256").orEmpty() +
                        "\nAssessment: " + assessment?.optString("interpretation").orEmpty() +
                        "\nSnapshot: " + snapshot?.optInt("total") + " hashes · " +
                        snapshot?.optInt("malicious") + " malicious · " + snapshot?.optInt("benign") + " benign" +
                        "\nMatched source: " + source +
                        "\nAgent trace:\n" + trace
                }
                mainHandler.post {
                    val filter = listOf(search.takeIf { it.isNotBlank() }, verdict.takeIf { it.isNotBlank() })
                        .filterNotNull().joinToString(" · ")
                    resultsText = when {
                        lines.isNotEmpty() -> lines.joinToString("\n\n──────────────\n\n") +
                            "\n\nShowing the newest " + lines.size + " matching record(s), up to 100."
                        filter.isNotBlank() -> "No local scan history matches: " + filter
                        else -> "No local scan history yet."
                    }
                    statusText = "LOCAL HISTORY · " + lines.size + " MATCHING RECORD(S)" +
                        if (filter.isBlank()) " · EVIDENCE REPORTS SAVED" else " · FILTER: " + filter
                }
            } catch (error: Exception) {
                mainHandler.post { statusText = "HISTORY UNAVAILABLE · " + error.javaClass.simpleName }
            }
        }
    }

    private fun exportLatestEvidenceReport() {
        executor.execute {
            try {
                val history = org.json.JSONArray(
                    bridge()
                        .callAttr("scan_history", filesDir.absolutePath).toString()
                )
                if (history.length() == 0) {
                    mainHandler.post { statusText = "NO EVIDENCE REPORT TO EXPORT YET" }
                    return@execute
                }
                val latest = history.getJSONObject(0)
                val report = latest.optJSONObject("report")
                    ?: throw IllegalStateException("Latest scan has no evidence report")
                if (report.optString("report_sha256").isBlank()) {
                    throw IllegalStateException("Latest scan has no verified evidence report")
                }
                val payload = report.toString(2)
                val digest = report.optString("sha256").take(12).ifBlank { "latest" }
                mainHandler.post {
                    pendingExportJson = payload
                    val picker = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "application/json"
                        putExtra(Intent.EXTRA_TITLE, "satark-evidence-$digest.json")
                    }
                    startActivityForResult(picker, REQUEST_EXPORT)
                }
            } catch (error: Exception) {
                mainHandler.post { statusText = "REPORT EXPORT UNAVAILABLE · " + error.javaClass.simpleName }
            }
        }
    }

    private fun verifyAuditChain() {
        executor.execute {
            try {
                val payload = JSONObject(
                    bridge()
                        .callAttr("verify_scan_audit", filesDir.absolutePath).toString()
                )
                val valid = payload.optBoolean("valid")
                val complete = payload.optBoolean("complete", true)
                val entries = payload.optInt("entries")
                val reports = payload.optInt("verified_reports")
                val unlinked = payload.optInt("unlinked_history_records")
                val head = payload.optString("head_sha256")
                val reason = payload.optString("reason")
                mainHandler.post {
                    resultsText = if (valid) {
                        "LOCAL AUDIT CHAIN VERIFIED\nEntries: " + entries +
                            " · Evidence reports verified: " + reports +
                            " · Legacy records not linked: " + unlinked +
                            "\nCurrent chain head: " + head +
                            "\n\nThis detects edits or reordering within the retained local chain. It is not a digital signature or remote proof of authenticity."
                    } else {
                        "LOCAL AUDIT CHAIN VERIFICATION FAILED\nFailed sequence: " +
                            payload.optInt("failed_sequence") + "\nReason: " + reason +
                            "\n\nPreserve this database and investigate before clearing history."
                    }
                    statusText = when {
                        !valid -> "WARNING · LOCAL EVIDENCE CHAIN INTEGRITY FAILURE"
                        !complete -> "AUDIT CHAIN VALID · " + unlinked + " LEGACY RECORD(S) UNLINKED"
                        else -> "LOCAL EVIDENCE CHAIN INTACT · " + entries + " RECORD(S)"
                    }
                }
            } catch (error: Exception) {
                mainHandler.post { statusText = "AUDIT VERIFICATION UNAVAILABLE · " + error.javaClass.simpleName }
            }
        }
    }

    private fun copyBundledSnapshotTo(destination: File): String? {
        if (destination.exists()) return null
        val metadataText = try {
            assets.open("ember2024-starter.json").bufferedReader(Charsets.UTF_8).use { it.readText() }
        } catch (_: java.io.FileNotFoundException) {
            return null
        }
        val metadata = JSONObject(metadataText)
        val pinnedRevision = "8cc201a3d2a1cb2957123eb5ad996d5a3178bbcc"
        val expectedSha256 = metadata.optString("database_sha256").lowercase()
        val expectedBytes = metadata.optLong("database_bytes", -1L)
        if (metadata.optString("dataset") != "EMBER2024" ||
            metadata.optString("dataset_revision") != pinnedRevision ||
            metadata.optBoolean("contains_file_binaries", true) ||
            !metadata.optBoolean("contains_only_sha256_labels_and_metadata", false) ||
            !expectedSha256.matches(Regex("^[a-f0-9]{64}$")) ||
            expectedBytes <= 0L
        ) {
            throw IllegalStateException("Bundled historical snapshot metadata is invalid")
        }
        destination.parentFile?.mkdirs()
        val temporary = File(destination.parentFile, destination.name + ".installing")
        temporary.delete()
        try {
            val digest = MessageDigest.getInstance("SHA-256")
            var copiedBytes = 0L
            assets.open("ember2024-starter.sqlite3").use { input ->
                temporary.outputStream().use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        digest.update(buffer, 0, count)
                        output.write(buffer, 0, count)
                        copiedBytes += count
                    }
                }
            }
            val actualSha256 = digest.digest().joinToString("") {
                "%02x".format(it.toInt() and 0xff)
            }
            if (copiedBytes != expectedBytes || actualSha256 != expectedSha256) {
                throw IllegalStateException("Bundled historical snapshot checksum mismatch")
            }
            if (!temporary.renameTo(destination)) {
                throw IllegalStateException("Could not install bundled historical snapshot")
            }
            return metadata.optString("source_id")
        } catch (error: Exception) {
            temporary.delete()
            throw error
        }
    }

    private fun installBundledSnapshotIfMissing(): Boolean {
        val destination = File(filesDir, "file_guard_intelligence.sqlite3")
        if (destination.exists()) return false
        val sourceId = copyBundledSnapshotTo(destination) ?: return false
        prefs.edit().putString("bundled_snapshot_id", sourceId).apply()
        return true
    }

    private fun restoreBundledSnapshot() {
        AlertDialog.Builder(this)
            .setTitle("Restore historical starter snapshot?")
            .setMessage("This replaces the local threat-intelligence database with the APK training snapshot bundled in this build. Additional imported datasets will be removed. Scan history is preserved.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Restore") { _, _ ->
                stopBackgroundScans()
                executor.execute {
                    try {
                        val workInfos = WorkManager.getInstance(this)
                            .getWorkInfosByTag(FOLDER_SCAN_TAG).get(15, TimeUnit.SECONDS)
                        if (workInfos.any { it.state == WorkInfo.State.RUNNING }) {
                            throw IllegalStateException("Wait for the current folder scan to stop, then restore again")
                        }
                        val database = File(filesDir, "file_guard_intelligence.sqlite3")
                        val staged = File(filesDir, "file_guard_intelligence.sqlite3.restore")
                        val backup = File(filesDir, "file_guard_intelligence.sqlite3.backup")
                        staged.delete()
                        backup.delete()
                        val sourceId = copyBundledSnapshotTo(staged)
                            ?: throw IllegalStateException("This build does not contain a valid bundled starter snapshot")
                        if (database.exists() && !database.renameTo(backup)) {
                            staged.delete()
                            throw IllegalStateException("Could not safely stage the current intelligence database")
                        }
                        if (!staged.renameTo(database)) {
                            if (backup.exists()) backup.renameTo(database)
                            throw IllegalStateException("Could not activate the restored starter database")
                        }
                        backup.delete()
                        prefs.edit().putString("bundled_snapshot_id", sourceId).apply()
                        starterSnapshotError = null
                        val stats = JSONObject(
                            bridge()
                                .callAttr("scan_stats", filesDir.absolutePath).toString()
                        )
                        mainHandler.post {
                            datasetStatusText = "BUNDLED EMBER2024 RESTORED · " +
                                stats.optInt("total") + " HASHES · " +
                                stats.optInt("malicious") + " MALICIOUS · " +
                                stats.optInt("benign") + " BENIGN"
                            statusText = "HISTORICAL OFFLINE STARTER SNAPSHOT RESTORED"
                        }
                    } catch (error: Exception) {
                        mainHandler.post {
                            statusText = "SNAPSHOT RESTORE FAILED · " + error.javaClass.simpleName
                        }
                    }
                }
            }
            .show()
    }

    private fun refreshDatasetStats() {
        executor.execute {
            try {
                val stats = JSONObject(bridge()
                    .callAttr("scan_stats", filesDir.absolutePath).toString())
                mainHandler.post {
                    val bundledSource = prefs.getString("bundled_snapshot_id", null)
                    val total = stats.optInt("total")
                    val prefix = when {
                        !bundledSource.isNullOrBlank() -> "BUNDLED EMBER2024 STARTER · " + bundledSource
                        total == 0 -> "NO HISTORICAL SNAPSHOT INSTALLED"
                        else -> "LOCAL HISTORICAL INTELLIGENCE"
                    }
                    val coverage = stats.optJSONObject("by_file_type")?.keys()?.asSequence()
                        ?.joinToString(", ") { type -> type + ":" + stats.optJSONObject("by_file_type")?.optInt(type) }
                        ?.ifBlank { "none" } ?: "none"
                    datasetStatusText = prefix + " · " + total +
                        " HASHES · " + stats.optInt("malicious") + " MALICIOUS · " +
                        stats.optInt("benign") + " BENIGN · TYPES " + coverage
                    if (starterSnapshotError != null) {
                        statusText = "STARTER SNAPSHOT INSTALL FAILED · " + starterSnapshotError
                    }
                }
            } catch (_: Exception) {
                mainHandler.post { datasetStatusText = "HISTORICAL DATASET STATUS UNAVAILABLE" }
            }
        }
    }

    private fun showDatasetStats() {
        executor.execute {
            try {
                val stats = JSONObject(bridge()
                    .callAttr("scan_stats", filesDir.absolutePath).toString())
                val total = stats.optInt("total")
                val coverage = stats.optJSONObject("by_file_type")?.keys()?.asSequence()
                    ?.joinToString("\n") { type -> type + ": " + stats.optJSONObject("by_file_type")?.optInt(type) }
                    ?.ifBlank { "No file-type coverage" } ?: "No file-type coverage"
                val message = "Local historical indicators: " + total +
                    "\nMalicious labels: " + stats.optInt("malicious") +
                    "\nBenign labels: " + stats.optInt("benign") +
                    "\nDistinct imported sources: " + stats.optInt("source_count") +
                    "\n\nFile-type coverage:\n" + coverage +
                    "\n\nThe database is frozen between explicit imports. A no-match result is not proof that a file is safe."
                mainHandler.post {
                    resultsText = message
                    statusText = if (total == 0) {
                        "NO HISTORICAL HASH SNAPSHOT IMPORTED"
                    } else {
                        "LOCAL HISTORICAL INTELLIGENCE READY"
                    }
                }
            } catch (error: Exception) {
                mainHandler.post { statusText = "DATASET STATUS UNAVAILABLE · " + error.javaClass.simpleName }
            }
        }
    }

    private fun confirmClearDataset() {
        AlertDialog.Builder(this)
            .setTitle("Clear local threat dataset?")
            .setMessage("This removes bundled and imported local SHA-256 indicators. It does not delete scan history or any original files.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Clear dataset") { _, _ -> clearDataset() }
            .show()
    }

    private fun clearDataset() {
        executor.execute {
            try {
                bridge()
                    .callAttr("clear_intelligence", filesDir.absolutePath)
                prefs.edit().remove("bundled_snapshot_id").apply()
                mainHandler.post {
                    datasetStatusText = "NO HISTORICAL SNAPSHOT INSTALLED · 0 HASHES · IMPORT A SNAPSHOT TO ENABLE HASH MATCHING"
                    statusText = "LOCAL THREAT DATASET CLEARED"
                    resultsText = "Imported hash indicators were removed. The scanner now has no historical hash coverage until a new snapshot is imported."
                }
            } catch (error: Exception) {
                mainHandler.post { statusText = "COULD NOT CLEAR DATASET · " + error.javaClass.simpleName }
            }
        }
    }

    private fun removeFolderAccess() {
        val raw = prefs.getString(KEY_TREE_URI, null)
        if (raw.isNullOrBlank()) {
            statusText = "NO SAVED FOLDER PERMISSION"
            return
        }
        val uri = Uri.parse(raw)
        val flags = prefs.getInt(KEY_TREE_FLAGS, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        try {
            contentResolver.releasePersistableUriPermission(uri, flags)
        } catch (_: SecurityException) {
            // Continue to clear local tracking even if Android already revoked the grant.
        }
        WorkManager.getInstance(this).cancelUniqueWork(FolderScanWorker.UNIQUE_PERIODIC_NAME)
        WorkManager.getInstance(this).cancelUniqueWork(FolderScanWorker.UNIQUE_FREQUENT_NAME)
        WorkManager.getInstance(this).cancelAllWorkByTag(FOLDER_SCAN_TAG)
        WorkManager.getInstance(this).cancelUniqueWork(IMMEDIATE_FOLDER_SCAN_NAME)
        prefs.edit().remove(KEY_TREE_URI).remove(KEY_TREE_FLAGS).apply()
        statusText = "FOLDER PERMISSION RELEASED · SCHEDULED SCANS CANCELLED"
    }

    private fun clearHistory() {
        executor.execute {
            try {
                bridge()
                    .callAttr("clear_scan_history", filesDir.absolutePath)
                mainHandler.post {
                    resultsText = "Local scan history cleared. The historical threat-intelligence database was not changed."
                    statusText = "LOCAL HISTORY CLEARED"
                }
            } catch (error: Exception) {
                mainHandler.post { statusText = "COULD NOT CLEAR HISTORY · " + error.javaClass.simpleName }
            }
        }
    }

    private fun chooseFolder() {
        startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), REQUEST_FOLDER)
    }

    private fun handleIncomingIntent(source: Intent?) {
        if (source == null) return
        val clipUris = mutableListOf<Uri>()
        source.clipData?.let { clip ->
            for (index in 0 until clip.itemCount) clipUris.add(clip.getItemAt(index).uri)
        }
        val uris = when (source.action) {
            Intent.ACTION_SEND -> listOfNotNull(source.getParcelableExtra<Uri>(Intent.EXTRA_STREAM), source.data) + clipUris
            Intent.ACTION_SEND_MULTIPLE -> (source.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)?.toList().orEmpty() + clipUris)
            else -> emptyList()
        }.distinct()
        if (uris.isNotEmpty()) scanUris(uris)
    }

    @Deprecated("Activity result API kept minimal for platform compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_EXPORT && resultCode != RESULT_OK) {
            pendingExportJson = null
            return
        }
        if (resultCode != RESULT_OK || data == null) return
        when (requestCode) {
            REQUEST_FILES -> {
                val selected = mutableListOf<Uri>()
                data.clipData?.let { clip ->
                    for (i in 0 until clip.itemCount) selected.add(clip.getItemAt(i).uri)
                }
                if (selected.isEmpty()) data.data?.let(selected::add)
                if (selected.isNotEmpty()) scanUris(selected.distinct())
            }
            REQUEST_DATASET -> {
                val selected = mutableListOf<Uri>()
                data.clipData?.let { clip ->
                    for (index in 0 until clip.itemCount) selected.add(clip.getItemAt(index).uri)
                }
                if (selected.isEmpty()) data.data?.let(selected::add)
                if (selected.isNotEmpty()) importDatasets(selected.distinct())
            }
            REQUEST_EXPORT -> {
                val destination = data.data ?: return
                val payload = pendingExportJson ?: return
                executor.execute {
                    try {
                        contentResolver.openOutputStream(destination, "w")?.use { output ->
                            output.write(payload.toByteArray(Charsets.UTF_8))
                        } ?: throw IllegalStateException("Android could not open the selected export destination")
                        pendingExportJson = null
                        mainHandler.post { statusText = "METADATA-ONLY EVIDENCE REPORT EXPORTED" }
                    } catch (error: Exception) {
                        mainHandler.post { statusText = "REPORT EXPORT FAILED · " + error.javaClass.simpleName }
                    }
                }
            }
            REQUEST_FOLDER -> {
                val tree = data.data ?: return
                val grantFlags = data.flags and (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
                try {
                    contentResolver.takePersistableUriPermission(tree, grantFlags)
                    prefs.edit().putString(KEY_TREE_URI, tree.toString()).putInt(KEY_TREE_FLAGS, grantFlags).apply()
                    statusText = "FOLDER ACCESS GRANTED · USER-SELECTED LOCATION ONLY"
                    enqueueFolderScan()
                } catch (_: SecurityException) {
                    statusText = "Folder access could not be persisted. Please choose the folder again."
                }
            }
        }
    }

    private fun scanUris(uris: List<Uri>) {
        if (!scanInProgress.compareAndSet(false, true)) {
            statusText = "A FILE SCAN IS ALREADY RUNNING · WAIT OR CANCEL THE CURRENT BATCH"
            return
        }
        cancelScanRequested.set(false)
        val uniqueUris = uris.distinct()
        val acceptedUris = uniqueUris.take(MAX_SHARED_FILES)
        val notStarted = (uniqueUris.size - acceptedUris.size).coerceAtLeast(0)
        statusText = "SCANNING " + acceptedUris.size + " OF " + uniqueUris.size + " FILE(S) LOCALLY…"
        cancelButtonEnabled = true
        cancelButtonVisible = true
        executor.execute {
            val output = mutableListOf<String>()
            var scannedCount = 0
            var failedCount = 0
            var cancelledCount = 0
            acceptedUris.forEachIndexed { index, uri ->
                if (cancelScanRequested.get()) {
                    cancelledCount += 1
                    return@forEachIndexed
                }
                try {
                    val name = displayName(uri)
                    mainHandler.post {
                        if (!cancelScanRequested.get()) {
                            statusText = "SCANNING FILE " + (index + 1) + " / " + acceptedUris.size + " · " + name
                        }
                    }
                    val temp = copyUriToTemp(uri)
                    val json = try {
                        bridge()
                            .callAttr("scan_shared_file_path", temp.absolutePath, name, filesDir.absolutePath).toString()
                    } finally {
                        temp.delete()
                    }
                    val item = JSONObject(json)
                    val verdict = item.optString("verdict")
                    val snapshot = item.optJSONObject("snapshot") ?: JSONObject()
                    val intelMatch = item.optJSONObject("intelligence_match") ?: JSONObject()
                    val intelSource = intelMatch.optString("source").ifBlank { "No exact hash match" }
                    val safetyNote = if (verdict == "No known threat detected") {
                        "\nNo enabled check matched. This is not proof the file is safe."
                    } else {
                        ""
                    }
                    output.add(
                        verdict + " · " + item.optString("filename") + "\n" +
                        "Type: " + item.optString("detected_type") + " · Risk: " + item.optString("risk_level") +
                        " · Score: " + item.optInt("score") + "\n" +
                        "Size: " + item.optLong("size_bytes") + " bytes\n" +
                        "SHA-256: " + item.optString("sha256") + "\n" +
                        "Evidence report SHA-256: " + item.optString("report_sha256") + "\n" +
                        "Scanned at: " + item.optString("scanned_at") + "\n" +
                        "Historical snapshot: " + snapshot.optInt("total") + " hashes · " +
                        snapshot.optInt("malicious") + " malicious · " + snapshot.optInt("benign") + " benign\n" +
                        "Matched intelligence source: " + intelSource + "\n" +
                        "Evidence signals:\n" + item.optJSONArray("signals")?.toString(2).orEmpty() +
                        "\nAgent trace:\n" + item.optJSONArray("agent_trace")?.toString(2).orEmpty() + safetyNote
                    )
                    scannedCount += 1
                } catch (error: Exception) {
                    failedCount += 1
                    output.add("SCAN INCOMPLETE · " + error.javaClass.simpleName + ". The file was not modified.")
                }
            }
            if (notStarted > 0) {
                output.add(
                    "NOT SCANNED · " + notStarted + " additional shared file(s) exceeded the per-share limit of " +
                    MAX_SHARED_FILES + ". Share the remaining files in another batch."
                )
            }
            if (cancelledCount > 0) {
                output.add("NOT SCANNED · " + cancelledCount + " file(s) were cancelled before scanning started.")
            }
            prefs.edit()
                .putLong("last_scan_ms", System.currentTimeMillis())
                .putInt("last_scan_files", scannedCount)
                .putInt("last_scan_failed", failedCount)
                .putInt("last_scan_not_started", notStarted)
                .putInt("last_scan_cancelled", cancelledCount)
                .apply()
            mainHandler.post {
                resultsText = output.joinToString("\n\n──────────────\n\n")
                statusText = (if (cancelledCount > 0) "SCAN CANCELLED AFTER CURRENT FILE · " else "SCAN FINISHED · ") +
                    scannedCount + " SCANNED · " + failedCount + " FAILED · " +
                    (notStarted + cancelledCount) + " NOT STARTED · LOCAL ONLY"
                scanInProgress.set(false)
                cancelButtonVisible = false
            }
        }
    }

    private fun requestScanCancellation() {
        if (!scanInProgress.get()) return
        cancelScanRequested.set(true)
        cancelButtonEnabled = false
        statusText = "CANCELLATION REQUESTED · FINISHING THE CURRENT FILE SAFELY…"
    }

    private fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") {
            "%02x".format(it.toInt() and 0xff)
        }

    private fun displayName(uri: Uri): String {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index >= 0) return cursor.getString(index) ?: "shared-file"
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "shared-file"
    }

    private fun readBounded(uri: Uri): ByteArray {
        val output = ByteArrayOutputStream()
        contentResolver.openInputStream(uri)?.use { input ->
            val buffer = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                total += count
                if (total > maxBytes) throw IllegalArgumentException("File exceeds 64 MB scan limit")
                output.write(buffer, 0, count)
            }
        } ?: throw IllegalStateException("Android could not open this shared file")
        return output.toByteArray()
    }

    private fun copyUriToTemp(uri: Uri): java.io.File {
        val temp = java.io.File.createTempFile("satark-scan-", ".bin", cacheDir)
        try {
            contentResolver.openInputStream(uri)?.use { input ->
                temp.outputStream().use { output ->
                    val buffer = ByteArray(64 * 1024)
                    var total = 0L
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        total += count
                        if (total > maxBytes) throw IllegalArgumentException("File exceeds 64 MB scan limit")
                        output.write(buffer, 0, count)
                    }
                }
            } ?: throw IllegalStateException("Android could not open this shared file")
            return temp
        } catch (error: Exception) {
            temp.delete()
            throw error
        }
    }

    private fun enableFrequentScan() {
        scheduleFolderScan(15, TimeUnit.MINUTES, FolderScanWorker.UNIQUE_FREQUENT_NAME,
            "FREQUENT SCAN SCHEDULED · ANDROID MAY DEFER EXECUTION")
    }

    private fun enableDailyScan() {
        scheduleFolderScan(24, TimeUnit.HOURS, FolderScanWorker.UNIQUE_PERIODIC_NAME,
            "DAILY SCAN SCHEDULED · ANDROID MAY DEFER EXECUTION")
    }

    private fun scheduleFolderScan(interval: Long, unit: TimeUnit, uniqueName: String, statusMessage: String) {
        val uri = prefs.getString(KEY_TREE_URI, null)
        if (uri.isNullOrBlank()) {
            statusText = "CHOOSE A FOLDER FIRST · NO STORAGE IS SCANNED WITHOUT PERMISSION"
            return
        }
        val otherName = if (uniqueName == FolderScanWorker.UNIQUE_FREQUENT_NAME) {
            FolderScanWorker.UNIQUE_PERIODIC_NAME
        } else {
            FolderScanWorker.UNIQUE_FREQUENT_NAME
        }
        WorkManager.getInstance(this).cancelUniqueWork(otherName)
        val constraints = Constraints.Builder()
            .setRequiresBatteryNotLow(true)
            .setRequiresStorageNotLow(true)
            .build()
        val request = PeriodicWorkRequestBuilder<FolderScanWorker>(interval, unit)
            .setConstraints(constraints)
            .addTag(FOLDER_SCAN_TAG)
            .build()
        WorkManager.getInstance(this).enqueueUniquePeriodicWork(
            uniqueName,
            ExistingPeriodicWorkPolicy.UPDATE,
            request
        )
        statusText = statusMessage
    }

    private fun stopBackgroundScans() {
        WorkManager.getInstance(this).cancelUniqueWork(FolderScanWorker.UNIQUE_PERIODIC_NAME)
        WorkManager.getInstance(this).cancelUniqueWork(FolderScanWorker.UNIQUE_FREQUENT_NAME)
        WorkManager.getInstance(this).cancelUniqueWork(IMMEDIATE_FOLDER_SCAN_NAME)
        WorkManager.getInstance(this).cancelAllWorkByTag(FOLDER_SCAN_TAG)
        statusText = if (prefs.getString(KEY_TREE_URI, null).isNullOrBlank()) {
            "BACKGROUND SCANS STOPPED · NO SAVED FOLDER PERMISSION"
        } else {
            "BACKGROUND SCANS STOPPED · FOLDER ACCESS RETAINED"
        }
    }

    private fun enqueueFolderScan() {
        val uri = prefs.getString(KEY_TREE_URI, null)
        if (uri.isNullOrBlank()) {
            statusText = "NO FOLDER GRANTED · CHOOSE A FOLDER FIRST"
            return
        }
        val request = OneTimeWorkRequestBuilder<FolderScanWorker>()
            .setInputData(workDataOf(FolderScanWorker.KEY_TREE_URI to uri))
            .addTag(FOLDER_SCAN_TAG)
            .build()
        WorkManager.getInstance(this).enqueueUniqueWork(
            IMMEDIATE_FOLDER_SCAN_NAME,
            androidx.work.ExistingWorkPolicy.REPLACE,
            request
        )
        statusText = "FOLDER SCAN QUEUED · ANDROID BACKGROUND SCHEDULER"
    }

    override fun onDestroy() {
        cancelScanRequested.set(true)
        executor.shutdown()
        super.onDestroy()
    }

    companion object {
        private const val REQUEST_FILES = 401
        private const val REQUEST_FOLDER = 402
        private const val REQUEST_DATASET = 403
        private const val REQUEST_NOTIFICATIONS = 404
        private const val REQUEST_EXPORT = 405
        private const val KEY_TREE_URI = "granted_tree_uri"
        private const val KEY_TREE_FLAGS = "granted_tree_flags"
        private const val FOLDER_SCAN_TAG = "satark-folder-scan"
        private const val IMMEDIATE_FOLDER_SCAN_NAME = "satark-file-guard-immediate-folder-scan"
        private const val MAX_SHARED_FILES = 20
    }
}

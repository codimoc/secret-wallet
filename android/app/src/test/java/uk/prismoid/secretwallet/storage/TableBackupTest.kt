package uk.prismoid.secretwallet.storage

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import uk.prismoid.secretwallet.model.AwsCredentials
import java.io.BufferedInputStream
import java.io.Closeable
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.attribute.FileTime
import java.time.Instant
import java.time.LocalDateTime
import java.util.concurrent.atomic.AtomicBoolean

class TableBackupTest {

    @get:Rule
    val tmpDir = TemporaryFolder()

    @Test
    fun sqliteBackupListFilterRestoreAndCleanup() {
        val dbFile = File(tmpDir.root, "secretwallet.sqlite")
        val backupDir = File(tmpDir.root, "backups")
        dbFile.writeText("db-v1")

        val fixedTime = LocalDateTime.of(2026, 12, 22, 14, 30, 0, 123_456_000)
        val b1Path = LocalSqliteTable.backupDatabaseFile(dbFile, backupDir, "nightly_eu", fixedTime)
        val b1File = File(b1Path)
        assertTrue(b1File.isFile)
        assertTrue(b1File.name.startsWith("nightly_eu_20261222_143000_123456"))
        Files.setLastModifiedTime(b1File.toPath(), FileTime.from(Instant.ofEpochSecond(1_700_000_100)))

        // Collision on same timestamp gets a _1 suffix
        dbFile.writeText("db-v2")
        val b1CollisionPath = LocalSqliteTable.backupDatabaseFile(dbFile, backupDir, "nightly_eu", fixedTime)
        val b1CollisionFile = File(b1CollisionPath)
        assertTrue(b1CollisionFile.name.endsWith("_1.sqlite"))
        Files.setLastModifiedTime(b1CollisionFile.toPath(), FileTime.from(Instant.ofEpochSecond(1_700_000_200)))

        // Plain legacy backup and unrelated non-sqlite file
        val plainBackup = File(backupDir, "my_nightly.sqlite").apply { writeText("db-legacy") }
        Files.setLastModifiedTime(plainBackup.toPath(), FileTime.from(Instant.ofEpochSecond(1_700_000_300)))
        File(backupDir, "notes.txt").writeText("ignored")

        val all = LocalSqliteTable.listBackupFiles(dbFile, backupDir)
        assertEquals(listOf(plainBackup.absolutePath, b1CollisionPath, b1Path), all.map { it.id })
        assertEquals(
            listOf("my_nightly", b1CollisionFile.name.removeSuffix(".sqlite"), b1File.name.removeSuffix(".sqlite")),
            all.map { it.name }
        )

        // Prefix filter matches only starting token
        val nightOnly = LocalSqliteTable.listBackupFiles(dbFile, backupDir, "night")
        assertEquals(listOf(b1CollisionPath, b1Path), nightOnly.map { it.id })
        assertTrue(LocalSqliteTable.listBackupFiles(dbFile, backupDir, "does_not_exist").isEmpty())

        // Restore removes stale WAL/SHM/journal sidecars and works even when dbFile was deleted
        val walFile = File("${dbFile.absolutePath}-wal").apply { writeText("stale-wal") }
        assertTrue(dbFile.delete())
        val restored = LocalSqliteTable.restoreDatabaseFile(b1File, dbFile)
        assertEquals(b1Path, restored)
        assertEquals("db-v1", dbFile.readText())
        assertFalse(walFile.exists())

        // Cleanup removes only matching backups (keeps my_nightly.sqlite)
        LocalSqliteTable.cleanupBackupFiles(dbFile, backupDir, "nightly_eu")
        assertFalse(b1File.exists())
        assertFalse(b1CollisionFile.exists())
        assertTrue(plainBackup.exists())
        assertTrue(dbFile.exists())
    }

    @Test
    fun sqliteListBackupsReturnsEmptyWhenBackupDirMissing() {
        val dbFile = File(tmpDir.root, "secretwallet.sqlite")
        val missingDir = File(tmpDir.root, "does_not_exist")
        assertTrue(LocalSqliteTable.listBackupFiles(dbFile, missingDir).isEmpty())
    }

    @Test
    fun awsDynamoListBackupsPaginatesFiltersAndSortsNewestFirst() {
        val actionsCalled = mutableListOf<Pair<String, JSONObject>>()
        MockDynamoServer { action, body ->
            actionsCalled += action to body
            when (action) {
                "ListBackups" -> {
                    val startArn = body.optString("ExclusiveStartBackupArn", "")
                    if (startArn.isEmpty()) {
                        200 to JSONObject()
                            .put(
                                "BackupSummaries",
                                JSONArray()
                                    .put(
                                        JSONObject()
                                            .put("BackupName", "nightly_old")
                                            .put("BackupArn", "arn:aws:dynamodb:eu-west-1:123:table/t/backup/old")
                                            .put("BackupStatus", "AVAILABLE")
                                            .put("BackupCreationDateTime", 1700000100.0)
                                    )
                                    .put(
                                        JSONObject()
                                            .put("BackupName", "nightly_creating")
                                            .put("BackupArn", "arn:aws:dynamodb:eu-west-1:123:table/t/backup/creating")
                                            .put("BackupStatus", "CREATING")
                                            .put("BackupCreationDateTime", 1700000900.0)
                                    )
                            )
                            .put("LastEvaluatedBackupArn", "arn:page-1-end")
                    } else {
                        200 to JSONObject()
                            .put(
                                "BackupSummaries",
                                JSONArray()
                                    .put(
                                        JSONObject()
                                            .put("BackupName", "nightly_new")
                                            .put("BackupArn", "arn:aws:dynamodb:eu-west-1:123:table/t/backup/new")
                                            .put("BackupStatus", "AVAILABLE")
                                            .put("BackupCreationDateTime", 1700000500.5)
                                    )
                                    .put(
                                        JSONObject()
                                            .put("BackupName", "other_backup")
                                            .put("BackupArn", "arn:aws:dynamodb:eu-west-1:123:table/t/backup/other")
                                            .put("BackupStatus", "AVAILABLE")
                                            .put("BackupCreationDateTime", 1700000800.0)
                                    )
                            )
                    }
                }
                else -> 400 to JSONObject().put("message", "Unexpected action $action")
            }
        }.use { server ->
            val table = AwsDynamoTable(
                tableName = "access_secrets",
                credentials = AwsCredentials("AKIAEXAMPLE", "SECRETEXAMPLE", "eu-west-1"),
                endpointOverride = server.endpointUrl,
                pollIntervalMs = 10L
            )

            val all = table.listBackups()
            assertEquals(
                listOf("other_backup", "nightly_new", "nightly_old"),
                all.map { it.name }
            )
            assertEquals(1700000500500L, all[1].createdEpochMillis)

            val filtered = table.listBackups("nightly")
            assertEquals(listOf("nightly_new", "nightly_old"), filtered.map { it.name })

            assertTrue(table.listBackups("no_match").isEmpty())
            assertTrue(
                actionsCalled.any {
                    it.first == "ListBackups" && it.second.optString("ExclusiveStartBackupArn") == "arn:page-1-end"
                }
            )
        }
    }

    @Test
    fun awsDynamoRestoreDeletesExistingTableAndRestoresLatestMatchingBackup() {
        var tableState = "ACTIVE" // ACTIVE -> DELETING -> MISSING -> CREATING -> ACTIVE
        val actions = mutableListOf<String>()
        var restoredArn: String? = null

        MockDynamoServer { action, body ->
            actions += action
            when (action) {
                "ListBackups" -> 200 to JSONObject().put(
                    "BackupSummaries",
                    JSONArray()
                        .put(
                            JSONObject()
                                .put("BackupName", "backup")
                                .put("BackupArn", "arn:aws:dynamodb:eu-west-1:123:table/t/backup/1")
                                .put("BackupStatus", "AVAILABLE")
                                .put("BackupCreationDateTime", 1700000100.0)
                        )
                        .put(
                            JSONObject()
                                .put("BackupName", "backup")
                                .put("BackupArn", "arn:aws:dynamodb:eu-west-1:123:table/t/backup/2")
                                .put("BackupStatus", "AVAILABLE")
                                .put("BackupCreationDateTime", 1700000200.0)
                        )
                )
                "ListTables" -> {
                    val names = JSONArray()
                    if (tableState != "MISSING") names.put("access_secrets")
                    200 to JSONObject().put("TableNames", names)
                }
                "DeleteTable" -> {
                    tableState = "DELETING"
                    200 to JSONObject()
                }
                "DescribeTable" -> {
                    when (tableState) {
                        "DELETING" -> {
                            tableState = "MISSING"
                            200 to JSONObject().put("Table", JSONObject().put("TableStatus", "DELETING"))
                        }
                        "MISSING" -> 400 to JSONObject()
                            .put("__type", "com.amazonaws.dynamodb.v20120810#ResourceNotFoundException")
                            .put("message", "Table not found")
                        "CREATING" -> {
                            tableState = "ACTIVE"
                            200 to JSONObject().put("Table", JSONObject().put("TableStatus", "CREATING"))
                        }
                        else -> 200 to JSONObject().put("Table", JSONObject().put("TableStatus", "ACTIVE"))
                    }
                }
                "RestoreTableFromBackup" -> {
                    assertEquals("access_secrets", body.getString("TargetTableName"))
                    restoredArn = body.getString("BackupArn")
                    tableState = "CREATING"
                    200 to JSONObject()
                }
                else -> 400 to JSONObject().put("message", "Unexpected action $action")
            }
        }.use { server ->
            val table = AwsDynamoTable(
                tableName = "access_secrets",
                credentials = AwsCredentials("AKIAEXAMPLE", "SECRETEXAMPLE", "eu-west-1"),
                endpointOverride = server.endpointUrl,
                pollIntervalMs = 10L
            )

            assertNull(table.restoreTable("nonexistent"))

            val result = table.restoreTable("backup")
            assertNotNull(result)
            assertEquals("arn:aws:dynamodb:eu-west-1:123:table/t/backup/2", result)
            assertEquals("arn:aws:dynamodb:eu-west-1:123:table/t/backup/2", restoredArn)
            assertTrue(actions.contains("DeleteTable"))
            assertTrue(actions.contains("RestoreTableFromBackup"))
            assertEquals("ACTIVE", tableState)
        }
    }

    private class MockDynamoServer(
        private val handler: (action: String, body: JSONObject) -> Pair<Int, JSONObject>
    ) : Closeable {
        private val serverSocket = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        private val running = AtomicBoolean(true)

        val endpointUrl: String = "http://127.0.0.1:${serverSocket.localPort}/"

        private val worker = Thread {
            while (running.get()) {
                val socket = try {
                    serverSocket.accept()
                } catch (_: Exception) {
                    break
                }
                socket.use { client ->
                    val input = BufferedInputStream(client.getInputStream())
                    val headerLines = mutableListOf<String>()
                    while (true) {
                        val line = readHttpLine(input) ?: break
                        if (line.isEmpty()) break
                        headerLines += line
                    }
                    val headers = headerLines.drop(1).associate { line ->
                        val idx = line.indexOf(':')
                        if (idx > 0) {
                            line.substring(0, idx).trim().lowercase() to line.substring(idx + 1).trim()
                        } else {
                            "" to ""
                        }
                    }
                    val contentLength = headers["content-length"]?.toIntOrNull() ?: 0
                    val bodyBytes = ByteArray(contentLength)
                    var read = 0
                    while (read < contentLength) {
                        val n = input.read(bodyBytes, read, contentLength - read)
                        if (n <= 0) break
                        read += n
                    }
                    val target = headers["x-amz-target"] ?: ""
                    val action = target.substringAfterLast('.')
                    val bodyText = String(bodyBytes, 0, read, StandardCharsets.UTF_8)
                    val bodyJson = if (bodyText.isBlank()) JSONObject() else JSONObject(bodyText)

                    val (status, respJson) = handler(action, bodyJson)
                    val respBytes = respJson.toString().toByteArray(StandardCharsets.UTF_8)
                    val statusText = if (status == 200) "OK" else "Bad Request"
                    val responseHeader = buildString {
                        append("HTTP/1.1 $status $statusText\r\n")
                        append("Content-Type: application/x-amz-json-1.0\r\n")
                        append("Content-Length: ${respBytes.size}\r\n")
                        append("Connection: close\r\n\r\n")
                    }.toByteArray(StandardCharsets.US_ASCII)

                    val out = client.getOutputStream()
                    out.write(responseHeader)
                    out.write(respBytes)
                    out.flush()
                }
            }
        }.apply {
            isDaemon = true
            start()
        }

        private fun readHttpLine(input: BufferedInputStream): String? {
            val sb = StringBuilder()
            while (true) {
                val b = input.read()
                if (b == -1) return if (sb.isEmpty()) null else sb.toString()
                if (b == '\n'.code) {
                    if (sb.isNotEmpty() && sb[sb.length - 1] == '\r') {
                        sb.setLength(sb.length - 1)
                    }
                    return sb.toString()
                }
                sb.append(b.toChar())
            }
        }

        override fun close() {
            running.set(false)
            runCatching { serverSocket.close() }
            worker.join(1_000L)
        }
    }
}

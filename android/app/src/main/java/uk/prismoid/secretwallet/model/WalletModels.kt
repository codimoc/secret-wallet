package uk.prismoid.secretwallet.model

/**
 * Matches secretwallet.constants.Secret and storage representation in the Python CLI.
 */
data class Secret(
    val domain: String,
    val access: String,
    val userId: String = "",
    val password: String = "",
    val info: Map<String, String> = emptyMap(),
    val timestamp: String = ""
)

/**
 * Lightweight summary returned by list/query operations (domain & access are stored unencrypted).
 */
data class SecretKey(
    val domain: String,
    val access: String
) : Comparable<SecretKey> {
    override fun compareTo(other: SecretKey): Int {
        return (domain + access).compareTo(other.domain + other.access)
    }
}

/**
 * Matches secretwallet.constants.Backup returned by Table.list_backups().
 */
data class TableBackup(
    val name: String,
    val id: String,
    val createdEpochMillis: Long? = null
)

enum class StorageType(val wireValue: String, val displayName: String) {
    LOCAL_SQLITE("local_sqlite", "Local SQLite"),
    AWS_DYNAMO("aws_dynamo", "AWS DynamoDB");

    companion object {
        fun fromWireValue(value: String?): StorageType {
            return entries.firstOrNull { it.wireValue.equals(value, ignoreCase = true) }
                ?: LOCAL_SQLITE
        }
    }
}

data class AwsCredentials(
    val accessKeyId: String = "",
    val secretAccessKey: String = "",
    val region: String = "eu-west-1"
) {
    val isComplete: Boolean
        get() = accessKeyId.isNotBlank() && secretAccessKey.isNotBlank() && region.isNotBlank()
}

data class WalletConfig(
    val saltKey: String = "",
    val storageType: StorageType = StorageType.LOCAL_SQLITE,
    val tableName: String = WalletConstants.DEFAULT_TABLE_NAME,
    val awsProfile: String = WalletConstants.DEFAULT_AWS_PROFILE,
    val awsCredentials: AwsCredentials = AwsCredentials(),
    val sessionTimeoutSeconds: Int = WalletConstants.DEFAULT_SESSION_TIMEOUT,
    val protectScreen: Boolean = true,
    val lockOnBackground: Boolean = true
) {
    val isConfigured: Boolean
        get() = saltKey.isNotBlank()
}

object WalletConstants {
    const val PRE_SALT = "Nel mezzo del cammin di nostra vita"
    const val DEFAULT_TABLE_NAME = "access_secrets"
    const val DEFAULT_AWS_PROFILE = "secret-wallet"
    const val DEFAULT_SESSION_TIMEOUT = 60
    const val RECONF_SEPARATOR = "#-#"
    const val SQLITE_DB_NAME = "secretwallet.sqlite"
    const val PWD_MIN_LENGTH = 8
    const val PWD_MIN_UPPER = 1
    const val PWD_MIN_NUMBERS = 1
    const val PWD_MIN_SPECIAL = 1

    val COMMON_AWS_REGIONS = listOf(
        "us-east-1",
        "us-east-2",
        "us-west-1",
        "us-west-2",
        "eu-west-1",
        "eu-west-2",
        "eu-west-3",
        "eu-central-1",
        "eu-north-1",
        "ap-southeast-1",
        "ap-southeast-2",
        "ap-northeast-1",
        "ca-central-1"
    )
}

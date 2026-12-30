# Secret Wallet — Android App

Native Android (Kotlin + Jetpack Compose + Material 3) companion and mobile port of the `secret-wallet` Python CLI application.

## Key Features & CLI Parity

- **100% Cryptographic Compatibility with Python CLI**:
  - Same `PBKDF2-HMAC-SHA256` (100,000 iterations, ISO-8859-1 byte encoding, `PRE_SALT = "Nel mezzo del cammin di nostra vita"`) + **Fernet v0x80** (`AES-128-CBC` + PKCS7 + `HMAC-SHA256`).
  - Secrets created on Linux/Windows via `secret_wallet` can be read/edited on Android, and vice versa.
- **Dual Storage Backends**:
  - **Local SQLite** (`secretwallet.sqlite`, identical table schema and JSON-encoded encrypted `info` map).
  - **AWS DynamoDB** (direct HTTPS DynamoDB JSON 1.0 API signed with pure-Kotlin AWS SigV4 — no heavy SDK dependencies, with full `Query`/`Scan` pagination and automatic table creation).
- **Full Command Parity**:
  - First-time Setup (`secret_wallet_conf`) — choose Local SQLite or AWS DynamoDB, set device configuration password, or import an existing desktop `secretwallet.json`.
  - List, Domain Filter Chips & Instant Search (`list`, `query`, `qget`).
  - View & Decrypt Secrets (`get`) with masked passwords, sensitive clipboard copy (`EXTRA_IS_SENSITIVE` on Android 13+), and per-field copy.
  - Add / Edit Secrets (`set`) with dynamic extra info key-value fields and built-in strong password generator.
  - Rename (`rename`) and Delete secret / single info key / entire domain (`delete`).
  - Backup, Restore & Export (`save`, `load`, `dump`) via Android Storage Access Framework — encrypted JSON, decrypted JSON, plaintext report, and `secretwallet.json` config export.
  - Settings & Key Reconfiguration (`conf`, `conf -dp`, `reconf -m`, `reconf -d`) with automatic table backup, live re-encryption progress, and local-only device password updates for multi-device setups.
- **Mobile Security**:
  - Memorable password is **never stored on disk** — held only in RAM inside `SessionManager` with configurable sliding timeout (default 60s) and optional auto-lock on app background.
  - Device salt key and AWS credentials are stored in Android Keystore-backed `EncryptedSharedPreferences`.
  - Screenshot & Recents preview protection (`FLAG_SECURE`) enabled by default, and Android Auto Backup disabled (`android:allowBackup="false"`).

## Building & Running

### Requirements
- **Android Studio** Ladybug (2024.2) or newer
- **JDK 17 or JDK 21**
- **Android SDK 35** (minimum device API 26 / Android 8.0+)

### Open in Android Studio (Recommended)
1. Open the `android/` directory in Android Studio (`File -> Open -> secret-wallet/android`).
2. Let Gradle sync automatically (uses Gradle 8.11.1, AGP 8.7.3, Kotlin 2.0.21).
3. Select an Android phone (via USB debugging) or Emulator and click **Run**.

### Build & Test from Command Line
If you have Gradle and the Android SDK installed (with `ANDROID_HOME` set):

```bash
cd android
gradle wrapper   # generates ./gradlew if not yet initialized
./gradlew testDebugUnitTest
./gradlew assembleDebug
```

The debug APK will be written to `android/app/build/outputs/apk/debug/app-debug.apk` and can be installed directly via:

```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Sharing a Vault Between Desktop CLI and Android

1. **Via AWS DynamoDB**: Configure the Android app with the same AWS IAM credentials, region, table name (`access_secrets`), and either enter the exact same **device configuration password** or import your desktop `~/.secretwallet/secretwallet.json`. Then unlock with your existing **memorable password**.
2. **Via Encrypted JSON Backup**: Run `secret_wallet save -f backup.json` on desktop, copy `backup.json` to your phone, and use **Backup & Restore -> Load Encrypted JSON** (after configuring the same device configuration password or importing `secretwallet.json`).

# PassVault: A Local CLI Password Manager in Java

**Course:** ICS0022 Secure Programming
**Author:** Matilda Thurso (266057IV)

---

## 1. Introduction

Password reuse across online services is a common security risk, yet storing all credentials in a single password manager creates a concentrated target. If the vault file is leaked, modified, or left unencrypted in memory, an attacker can compromise every stored account at once.

PassVault is a local command-line password manager written in Java 21. It stores credentials in an embedded SQLite database (`vault.db`) and follows a zero-knowledge design: neither the master password nor the derived vault encryption key is ever written to disk.

### Security Objectives and Threat Model

The implementation addresses four security requirements:

1. **Confidentiality at Rest and in Memory:** Stored passwords cannot be read without the master password, and sensitive values in RAM are overwritten immediately after use.
2. **Integrity and Authenticity:** Any modification to stored ciphertexts or log entries is detected.
3. **Multi-User Isolation:** Multiple users can share the same local database, with every query restricted to the authenticated user's own records.
4. **Input and Access Hardening:** The application defends against brute-force login attempts, SQL injection, log injection, malformed input, and shoulder-surfing.

The threat model assumes an attacker can read or modify `vault.db` and `passvault.log`, automate login attempts through the CLI, or supply malformed input strings. Compromise of the host operating system kernel or root-level keyloggers lies outside the scope of a user-space Java application.

---

## 2. Implementation

### 2.1 System Architecture

PassVault is built with Java 21 and Maven under the package `ee.taltech.passvault`. Starting from `Main`, the codebase separates UI handling, authentication, cryptography, and persistence into dedicated subpackages:

```text
+-------------------------------------------------------------------+
| Entry Point: ee.taltech.passvault.Main                            |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| UI Layer (ee.taltech.passvault.ui)                                |
|  - CommandLineInterface: interactive menu, command dispatch,      |
|    JVM shutdown hook                                              |
|  - ConsoleReader: masked password input (char[])                  |
|  - ClipboardService: copies decrypted secrets, 30s auto-wipe      |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| Authentication & Session Layer (ee.taltech.passvault.auth)        |
|  - AuthenticationService: registration, login, lockout checks     |
|  - UserSession: holds userId, username, and in-memory K_enc       |
|  - User: user account model (id, username, salt, authHash)        |
+-------------------------------------------------------------------+
                 |                                  |
                 v                                  v
+---------------------------------+ +-------------------------------+
| Crypto & Security               | | Storage Layer                 |
| (.crypto & .security)           | | (.storage)                    |
|  - KeyDerivationService         | |  - VaultService               |
|  - VaultCipher (AES-256-GCM)    | |  - DatabaseManager (SQLite)   |
|  - MemoryWiper                  | |  - UserDao (users & lockout)  |
|  - SecureRandomUtils            | |  - VaultItemDao (credentials) |
|  - InputValidator               | |  - VaultItem                  |
|  - LogSanitizer &               | +-------------------------------+
|    TamperEvidentFileAppender    |                                  
+---------------------------------+
```

After a successful login, `AuthenticationService` returns a `UserSession` containing the derived encryption key (`K_enc`) in RAM. Commands such as `list`, `add`, `get`, and `delete` pass this session through `VaultService` to `VaultCipher` and `VaultItemDao` so that all operations remain bound to the logged-in user.

### 2.2 Cryptographic Design and Key Hierarchy

Cryptographic operations rely on Bouncy Castle (`bcprov-jdk18on` `1.87`) and the Java Cryptography Architecture (JCA):

- **Key Derivation (Argon2id):** During registration, `SecureRandomUtils` generates a 16-byte random salt via `java.security.SecureRandom`. PassVault derives keys with **Argon2id** (64 MiB memory, 3 iterations, parallelism 1) to slow down offline GPU and ASIC guessing attacks.
- **Domain Separation:** PassVault derives two separate 256-bit keys from the master password so that the login verifier cannot be used to decrypt vault data. The authentication hash is derived with the original salt and stored in hex format in the `users` table. To derive the vault encryption key (`K_enc`), `AuthenticationService` flips one bit of a cloned salt (`encSalt[0] ^= 0x01`) and runs Argon2id a second time. An attacker who extracts `auth_hash` from `vault.db` cannot derive `K_enc` from it.
- **Constant-Time Verification:** During login, the computed authentication hash is compared with the stored hash using `MessageDigest.isEqual(...)` to avoid timing leaks.
- **Authenticated Encryption (AES-256-GCM):** For each `add <service>` command, `VaultCipher` generates a fresh 12-byte random nonce via `SecureRandomUtils` and encrypts the password with **AES-256-GCM** (128-bit authentication tag). If any byte of the ciphertext or nonce is altered in SQLite, decryption aborts with a `SecurityException` (`Tag mismatch`).

### 2.3 Memory Hygiene and Clipboard Security

Because Java `String` objects are immutable and stay on the heap until garbage collection, PassVault stores master passwords, entry passwords, and derived keys in `char[]` and `byte[]` arrays:

- **Masked Console Input:** `ConsoleReader` reads passwords via `System.console().readPassword()`, falling back to `Scanner` only when no console is attached (such as inside IDE runners).
- **Zero-Wiping:** `MemoryWiper` overwrites sensitive `char[]` and `byte[]` arrays with `\0` or `0x00` inside `finally` blocks immediately after hashing, encryption, or decryption. Running `lock` or exiting calls `UserSession.invalidate()` to clear `K_enc`. A JVM shutdown hook (`Runtime.getRuntime().addShutdownHook`) in `CommandLineInterface` also wipes active session keys if the process terminates via `Ctrl+C`.
- **Clipboard Handling:** Decrypted passwords are never printed to `stdout`. `ClipboardService` copies the password to the system clipboard and starts a daemon thread that clears it after 30 seconds. Before accessing AWT APIs, it checks `GraphicsEnvironment.isHeadless()` so headless servers and Docker containers skip clipboard access without failing.

### 2.4 Database Layer, Access Control, and Brute-Force Protection

PassVault persists data in SQLite (`vault.db`) via `DatabaseManager`:

- **SQL Injection Prevention:** All queries handling user input in `UserDao` and `VaultItemDao` use parameterized `PreparedStatement` queries with `?` placeholders. Plain `Statement` execution is restricted to `PRAGMA` settings and `CREATE TABLE IF NOT EXISTS` statements.
- **Per-User Access Control:** Rows in `vault_items` reference `users(id)` via a foreign key (`ON DELETE CASCADE`). Every read, list, and delete query filters by `WHERE user_id = ?`, preventing one user from viewing or deleting another user's entries even for identical service names.
- **Runtime Self-Healing:** `DatabaseManager.getConnection()` enables foreign keys and WAL mode and verifies that all tables exist. If `vault.db` is deleted while the program is running, the schema is recreated automatically on the next query.
- **Persistent Brute-Force Lockout:** `UserDao` tracks consecutive failed logins and a `locked_until` Unix timestamp in the `lockout` table. After 5 failed attempts, login is blocked for 60 seconds. Because this check runs in SQLite before Argon2id starts, restarting the CLI does not reset the lockout, and locked requests cannot trigger expensive key derivations.

### 2.5 Input Validation, Error Handling, and Tamper-Evident Logging

- **Input Validation:** `InputValidator` checks string lengths and character whitelists for usernames, service names, and account names, as well as minimum and maximum length limits for master passwords.
- **Error Handling:** Exceptions such as `SQLException` and GCM tag mismatches are caught, written to the log file with technical details, and shown to the CLI user as short generic messages without stack traces or internal file paths.
- **Audit Logging and Hash Chaining:** Logging uses SLF4J and Logback (`passvault.log` with size-based rotation). `LogSanitizer` strips `\r`, `\n`, and control characters from user input to prevent log injection. SLF4J's Mapped Diagnostic Context (`MDC`) tags each log line with the active username (`[user=alice]` or `[user=anonymous]`). A custom `TamperEvidentFileAppender` appends a SHA-256 hash (`[sig=...]`) to every line, chaining it to the previous entry's hash. On startup, `Main` verifies the chain and prints a warning if any line was modified or deleted.

### 2.6 Testing, Static Analysis, and Containerized Execution

PassVault includes a JUnit Jupiter (`6.1.3`) test suite covering Argon2id derivation consistency, domain separation between `auth_hash` and `K_enc`, AES-256-GCM encryption and decryption, rejection of tampered ciphertexts, input validation boundaries, zero-wiping in `MemoryWiper`, per-user isolation in `VaultItemDao`, schema self-healing in `DatabaseManager`, and persistent 5-attempt lockout across restarts.

Static analysis and dependency checks were performed with IntelliJ IDEA Code Inspection and Qodana:

- **Static Code and Taint Analysis:** Inspections verified resource closing, return-value checks (including file permission calls), and taint flow from CLI inputs through `InputValidator` and `LogSanitizer` to SQL and file-logging sinks, leaving zero unresolved security warnings.
- **Dependency Updates:** Third-party dependencies in `pom.xml` were checked for known CVEs and updated to patched versions: `bcprov-jdk18on` (`1.87`), `sqlite-jdbc` (`3.54.1.0`), `slf4j-api` (`2.0.20`), and `logback-classic` (`1.6.7`).
- **Login Timing Mitigation:** Reviewing `AuthenticationService` showed that unknown usernames returned immediately while existing accounts ran Argon2id (~150 ms). A dummy Argon2id derivation was added for unknown usernames so failed logins take uniform time and return identical messages.

For reproducible execution without manual JDK or Maven installation, the repository provides a multi-stage `Dockerfile` that builds the JAR with Maven and runs it on `eclipse-temurin:21-jre` as a non-root `passvault` user with a persistent `/app/data` volume.

---

## 3. Security Analysis

The table below summarizes the main threats, implemented controls, and remaining limitations:

| Threat / Attack Vector | Implemented Mitigation | Residual Risk / Limitation |
| :--- | :--- | :--- |
| **Offline database theft** (`vault.db` copied) | Master password is never stored; Argon2id (64 MiB, 3 iterations) slows down offline guessing; domain separation isolates `auth_hash` from `K_enc`; entries use AES-256-GCM with unique 12-byte nonces. | Protection still depends on master password strength; weak passwords remain vulnerable to dictionary attacks. |
| **Database tampering** (modifying ciphertext or nonces) | AES-256-GCM verifies a 128-bit authentication tag before returning plaintext and aborts on any modification. | Metadata columns (`service`, `account_username`) are stored in plaintext so entries can be listed without decrypting every row. |
| **Online brute-force guessing** | Persistent lockout counter in SQLite blocks login for 60 seconds after 5 failed attempts, surviving restarts and blocking Argon2id execution while locked. | A local user with direct write access to `vault.db` can manually reset the `lockout` table via an external SQLite client. |
| **Memory dump / cold-boot inspection** | Secrets are stored in `char[]`/`byte[]` instead of `String` and overwritten with zeroes in `finally` blocks, on `lock`, and via a JVM shutdown hook. | The JVM garbage collector may copy arrays during heap compaction before zeroing occurs, and OS swap space is not locked (`mlock`). |
| **SQL injection & malformed input** | Whitelist validation (`InputValidator`) combined with parameterized `PreparedStatement` queries across all DAOs. | None for SQL execution; strict whitelists may reject unusual characters in service names. |
| **Log injection & log tampering** | `LogSanitizer` strips line breaks; `MDC` records the active user; `TamperEvidentFileAppender` chains lines with SHA-256 hashes and verifies integrity on startup. | Since the app runs under a standard OS account, the same local user can edit `passvault.log`—the hash chain detects tampering rather than preventing it. |
| **Shoulder-surfing** | Passwords are never echoed on input or printed on `get`; copied to clipboard and cleared after 30 seconds. | Other desktop applications running in the same user session can read the clipboard during the 30-second window. |

---

## 4. Conclusion

Building PassVault showed that cryptographic algorithms like Argon2id and AES-256-GCM only protect data effectively when combined with careful surrounding implementation: keeping secrets in mutable arrays instead of `String` objects, persisting brute-force lockouts in SQLite, scoping every query by `user_id`, and detecting log edits via hash chains.

All core requirements—authenticated encryption, memory wiping, input validation, multi-user isolation, tamper-evident logging, automated testing, static analysis, and Docker packaging—are implemented and verified. Possible future extensions include a built-in password generator, encrypted vault backup export/import, and binding service names and user IDs as Additional Authenticated Data (AAD) in AES-GCM.
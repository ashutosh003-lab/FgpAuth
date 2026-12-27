# FgpAuth

A Java web app for learning how passkeys work. Create an account with a password, register a passkey, then sign in with your device’s screen lock. The browser handles device verification. The server stores a public key and never receives your fingerprint.

**Local demo only.** Use disposable accounts and a local MySQL instance. The launcher binds Tomcat to the loopback interface.

## Run on macOS

Install JDK 17+, Apache Tomcat 11, and MySQL Server with the mysql command-line client. Start MySQL on port 3306 and free port 8080. The first build needs internet access to Maven Central.

From the project root, set `TOMCAT_HOME` to your extracted Tomcat directory and run the scripts below.

```bash
export TOMCAT_HOME="$HOME/Downloads/apache-tomcat-11.0.24"
bash rebuild.sh
bash start-mac.sh
```

On first launch, enter your local MySQL administrator password in Terminal. The script creates the `fgpauth` database and `fgpauth_app` user. It saves a generated password in `~/.fgpauth/db-password` outside the repository. Keep this file private. Press Control+C to stop Tomcat.

## Try a passkey

1. Open [FgpAuth on localhost](http://localhost:8080/FgpAuth/). Use this exact address.
2. Create a test account with a unique password of at least 12 characters.
3. Sign in with the password, confirm it and register a passkey.
4. Sign out. Enter only the email address, select **Sign in with passkey** and follow your device prompt.

## How it works

- Login.jsp, Signup.jsp and Welcome.jsp share WEB-INF/page.jspf. The browser code is in web/auth.js. The password fallback uses salted PBKDF2-HMAC-SHA256 with 600,000 iterations.
- Auth.java handles signup, password sign-in, registration and assertion start/finish, and logout. Registration requires a password confirmation. Each WebAuthn challenge expires after two minutes and is consumed once. The application requires device user verification, which may use Touch ID or a device PIN. Biometric data stays with the authenticator.
- Store.java maps one random user handle per account to one or more passkeys. The database stores binary credential IDs, COSE public keys, signature counters and timestamps. Some synced passkeys always report zero. Check last_used after login.
- To edit, change src or web, stop this server, run `bash rebuild.sh` then `bash start-mac.sh`. The build downloads dependencies from Maven Central and checks their SHA-256 hashes. The Tomcat installation supplies servlet-api.jar at compile time.
- If startup fails, check MySQL, the mysql command path, the Java version and port 8080. If fgpauth_app already exists, stop and check its grants and local password file before changing anything. Never share passwords or full login payloads.

## Verification and limits

The integration test uses a simulated ES256 authenticator to check protected pages, duplicate signup, failed and successful password checks, passkey registration, authentication, logout, missing user verification, stale nonzero counters and replay.

Optional test on a disposable local database with Python 3 and requests, cbor2, cryptography installed: run `python3 tests/check.py` with the server running. It creates a test account and simulated credential on each run. It does not operate your fingerprint sensor.

This is a loopback-only teaching project. Before public use, add HTTPS with a dedicated domain and secure cookies, rate limiting, account recovery, passkey revocation and monitoring. Review and update dependencies, including the prerelease HTTP components listed in dependencies.txt. The email-based passkey start endpoint reveals whether an account has a passkey.

## License

The project source is available under the [MIT License](LICENSE). Third-party dependencies retain their own licenses.

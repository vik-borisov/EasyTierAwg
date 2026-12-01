# Web console account recovery and trusted origins

New databases contain the existing `admin` and `user` account records and group memberships with password login disabled. On upgrade, the database migration disables each factory account only when its username and stored password hash still match the original shipped values. A password previously changed by the operator is preserved. Disabling or resetting a password invalidates that account's existing browser sessions.

## Set or recover an account password

Run the new binary locally with access to the console database. Stop the console service and back up its SQLite database before upgrading. Use the same `--db` path and filesystem identity used by the service.

```sh
python3 -c 'import getpass, sys; sys.stdout.write(getpass.getpass("New console password: "))' \
  | easytier-web --db /path/to/et.db --reset-password-stdin admin
```

The Python prompt hides input and sends the password over stdin. The reset command accepts redirected stdin, updates the existing account and exits before starting network listeners. Passwords stay out of process arguments and application logs. It accepts one UTF-8 password up to 1024 bytes and removes a final LF or CRLF. It rejects empty input and multiple lines. A nonexistent username fails without creating an account.

The command derives the same lowercase MD5 credential sent by the existing browser client, then stores it with the existing password-auth Argon2 hashing implementation. Enter the original password in the browser login form.

Start the upgraded service after setting passwords for the factory accounts you use. Each unchanged factory password is disabled automatically when the upgraded binary first opens the database, including when invoked for password recovery. Changed account passwords and group memberships survive the migration. Rolling back this migration keeps factory passwords disabled. An older binary can authenticate an operator-set password because its stored format is compatible.

## Configure a separate frontend

The API grants credentialed cross-origin access only to explicitly configured frontend origins. A frontend served from the API origin works with the default configuration.

For a frontend hosted separately, provide its exact scheme, hostname and optional port when starting the API.

```sh
easytier-web --db /path/to/et.db \
  --cors-allowed-origin https://console.example.com
```

Repeat `--cors-allowed-origin` for additional trusted origins, or set `ET_CORS_ALLOWED_ORIGINS` to a comma-separated list. For embedded split-port deployments, include the browser-facing frontend origin with its port. Origins containing paths, query strings, fragments, credentials or wildcards are rejected. Set the allowlist before restarting a split frontend/API deployment with this version.

## Registration CAPTCHA

A session holds a random CAPTCHA identifier. The answer is stored in SQLite with a five-minute expiry. Each registration attempt atomically deletes the challenge before comparing the answer, including incorrect attempts. Concurrent requests and server processes sharing the database can consume a challenge once. Expired challenges are removed when another image is issued, and expired answers fail verification. Refreshing an image also removes the session's previous challenge. The browser fetches a replacement after a failed registration attempt, and image responses disable caching.

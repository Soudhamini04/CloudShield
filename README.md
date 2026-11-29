# CloudShield
Educational Flask cloud security lab. No real personal data or passwords. Register a disposable user; admin is provisioned only from environment variables. JWT HS256 cookies expire after 15 minutes, logout revokes tokens, roles are checked in SQLite. bcrypt hashes passwords; JSON/custom-header checks mitigate CSRF without cross-origin access; CSP and other headers protect responses. Login limits are per username and global, not distributed DDoS protection. Audit logs are admin-only, not tamper-proof. HTTPS is provided by Render; local HTTP is for development only. SQLite on free Render is ephemeral; accounts, audit logs and revocations can disappear on restart/redeploy. Do not use in production. Admin password changes require resetting the existing database or implementing a password rotation procedure.

## Windows PowerShell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:ADMIN_PASSWORD = Read-Host 'Enter a unique test admin password (12–72 bytes)'
.\.venv\Scripts\python.exe app.py
Open http://127.0.0.1:5000. Admin username is admin. Use a separate test user to verify denied audit access. Stop with Ctrl+C.

## Render
Push source to a new GitHub repository (do not commit secrets or database). Create a Python web service; build: pip install -r requirements.txt ; start: gunicorn --workers 1 --threads 4 --bind 0.0.0.0:$PORT app:app . Set JWT_SECRET to a long random secret, ADMIN_PASSWORD to a unique test password, ADMIN_USERNAME to admin. Alternatively use render.yaml as a Blueprint. Verify HTTPS and /health. Never publish admin credentials.

## Tests
Run python -m unittest -v test_app after installing dependencies. Manual browser checks: register, login, request admin audit as user (403), logout, login as admin, inspect audit, test five invalid attempts for a disposable username then 429, inspect response headers and cookie flags in browser developer tools.

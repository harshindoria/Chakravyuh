"""Closer text templates (no LLM prompt is needed for rules: they come from the Detective's analysis)."""

CODE_FIX_SQLI = '''# Vulnerable: string-built SQL
# cur.execute(f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'")

# Fixed: parameterised query + hashed password check
row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()
if row is None or not verify_password(password, row["password_hash"]):
    return deny()'''

CODE_FIX_GENERIC = '''# Validate and normalise all user input server-side; serve files only from an allow-list:
ALLOWED = {"1": "Public_Catalogue.pdf"}
name = ALLOWED.get(doc_id)
if name is None:
    abort(404)
# Remove /admin, /.env, /.git, backups from the public web root and require MFA for admin paths.'''

MODSEC_RULE = "SecRule {var} \"@rx {pattern}\" \"id:{n},phase:2,deny,status:403,msg:'{msg}'\""
NGINX_DENY = "deny {ip};"

MODSEC_VARS = {
    "query": "ARGS",
    "body": "REQUEST_BODY",
    "path": "REQUEST_FILENAME",
    "user_agent": "REQUEST_HEADERS:User-Agent",
}

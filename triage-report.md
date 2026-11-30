<!-- appsec-triage-agent -->
## AppSec triage

7 finding(s): 4 true positive, 3 likely false positive, 0 need review.

Triage is advisory. A human should confirm every dismissal.

| Verdict | Severity | Where | Rule | CWE | Conf. |
|---|---|---|---|---|---|
| 🔴 true positive | LOW | `examples/vulnerable_app.py:8` | B105 | CWE-259, CWE-798 | 0.95 |
| 🔴 true positive | HIGH | `examples/vulnerable_app.py:14` | B602 | CWE-78 | 0.99 |
| 🔴 true positive | HIGH | `examples/vulnerable_app.py:19` | B324 | CWE-327 | 0.95 |
| 🔴 true positive | HIGH | `examples/vulnerable_app.py:27` | B201 | CWE-489 | 0.95 |
| 🟢 likely false positive | LOW | `examples/vulnerable_app.py:3` | B404 | - | 0.95 |
| 🟢 likely false positive | LOW | `examples/vulnerable_app.py:23` | B607 | - | 0.95 |
| 🟢 likely false positive | LOW | `examples/vulnerable_app.py:23` | B602 | - | 0.95 |

<details><summary>B105 hardcoded_password_string (examples/vulnerable_app.py:8)</summary>

**Reasoning:** The code defines a constant string that is a hardcoded password, which is a security risk regardless of whether the value is real or not.

**Suggested fix:** Store the password in an environment variable or secure configuration file and load it at runtime instead of hardcoding it in source code.

**OWASP:** A07:2021

</details>

<details><summary>B602 subprocess_popen_with_shell_equals_true (examples/vulnerable_app.py:14)</summary>

**Reasoning:** The code builds a shell command string with untrusted query parameter 'host' and executes it with shell=True, enabling OS command injection.

**Suggested fix:** Replace the shell call with a list of arguments and avoid shell=True, e.g., subprocess.check_output(['ping','-c','1',host]) or validate/sanitize the host input.

**OWASP:** A03:2021

</details>

<details><summary>B324 hashlib (examples/vulnerable_app.py:19)</summary>

**Reasoning:** The function hashes user-supplied input with MD5, a cryptographically weak algorithm, which is a real vulnerability if the hash is used for security purposes.

**Suggested fix:** Replace the MD5 hash with a stronger algorithm such as SHA-256 or a dedicated password hashing function (e.g., bcrypt, Argon2) and ensure it is used only for appropriate non-security purposes if necessary.

**OWASP:** A02:2021

</details>

<details><summary>B201 flask_debug_true (examples/vulnerable_app.py:27)</summary>

**Reasoning:** The code explicitly runs a Flask application with debug=True, enabling the Werkzeug debugger and exposing an interactive console that can execute arbitrary code if accessed by an attacker.

**Suggested fix:** Change the call to app.run(debug=False) or remove the debug flag entirely, ensuring the application is started with debug mode disabled in production.

**OWASP:** A05:2021

</details>

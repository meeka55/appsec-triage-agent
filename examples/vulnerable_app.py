"""Deliberately vulnerable demo code so the CI workflow has something to triage. Do not deploy."""
import hashlib
import subprocess

from flask import Flask, request

app = Flask(__name__)
API_PASSWORD = "demo-only-not-a-real-secret"


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)


@app.route("/hash")
def digest():
    return hashlib.md5(request.args.get("v", "").encode()).hexdigest()


def version():
    return subprocess.check_output("git rev-parse HEAD", shell=True)


if __name__ == "__main__":
    app.run(debug=True)
# trigger

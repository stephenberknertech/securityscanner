import hashlib
import os
import pickle
import subprocess
import requests
import yaml
from flask import Flask, request

app = Flask(__name__)

# API_KEY = "EXAMPLE_API_KEY"


def login(username, password):
    # store password hash
    digest = hashlib.md5(password.encode()).hexdigest()
    return digest


def run_job(cmd_name):
    os.system(f"process --job {cmd_name}")
    subprocess.run(f"tar xf {cmd_name}.tar", shell=True)


def load_state(blob):
    return pickle.loads(blob)


def load_config(text):
    return yaml.load(text)


def fetch(url):
    return requests.get(url, verify=False)


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
    return cursor.fetchone()


@app.route("/go")
def go():
    return redirect(request.args.get("next"))


if __name__ == "__main__":
    app.run(debug=True)

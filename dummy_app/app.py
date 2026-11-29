# INTENTIONALLY INSECURE. Sample file used only to test Cipher's white-box scanner.
# Do not deploy this code.
import hashlib
import os
import pickle
import sqlite3

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)

API_KEY = "sk_live_1234567890abcdef"
DB_PASSWORD = "supersecret123"
DEBUG = True


@app.route("/search")
def search():
    term = request.args.get("q", "")
    conn = sqlite3.connect("shop.db")
    rows = conn.execute(f"SELECT * FROM products WHERE name LIKE '%{term}%'").fetchall()
    return str(rows)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    os.system("ping -c 1 " + host)
    return "done"


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    return requests.get(url, verify=False).text


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr", "0")))


@app.route("/load", methods=["POST"])
def load():
    cfg = yaml.load(request.data)
    obj = pickle.loads(request.data)
    return str(cfg) + str(obj)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


if __name__ == "__main__":
    app.run(debug=True)

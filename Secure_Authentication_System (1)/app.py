import os, sqlite3, datetime
from functools import wraps
from flask import Flask, request, redirect, url_for, render_template, flash, session, jsonify
import bcrypt
import jwt

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "development-only-change-me")
JWT_SECRET = os.environ.get("JWT_SECRET", "development-jwt-secret-change-me")
DB = "users.db"

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash BLOB NOT NULL,
            created_at TEXT NOT NULL
        )""")

def create_token(user_id, username):
    payload = {
        "sub": str(user_id),
        "username": username,
        "iat": datetime.datetime.now(datetime.timezone.utc),
        "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

def token_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        token = header.removeprefix("Bearer ").strip()
        if not token:
            return jsonify({"error": "Bearer token required"}), 401
        try:
            request.jwt_user = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401
        return fn(*args, **kwargs)
    return wrapper

@app.route("/", methods=["GET"])
def home():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(username) < 3 or "@" not in email or len(password) < 8:
            flash("Enter a username (at least 3 characters), valid email, and password (at least 8 characters).")
            return redirect(url_for("register"))
        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        try:
            with db() as con:
                con.execute("INSERT INTO users(username,email,password_hash,created_at) VALUES(?,?,?,?)",
                            (username, email, hashed, datetime.datetime.now().isoformat(timespec="seconds")))
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username or email already exists.")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identity = request.form.get("identity", "").strip().lower()
        password = request.form.get("password", "")
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE lower(username)=? OR email=?",
                               (identity, identity)).fetchone()
        if user and bcrypt.checkpw(password.encode(), user["password_hash"]):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash("Login successful.")
            return redirect(url_for("dashboard"))
        flash("Invalid username/email or password.")
    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    if not session.get("user_id"):
        return redirect(url_for("login"))
    return render_template("dashboard.html", username=session["username"])

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.")
    return redirect(url_for("login"))

@app.route("/api/token", methods=["POST"])
def api_token():
    data = request.get_json(silent=True) or {}
    identity = str(data.get("identity", "")).strip().lower()
    password = str(data.get("password", ""))
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE lower(username)=? OR email=?",
                           (identity, identity)).fetchone()
    if not user or not bcrypt.checkpw(password.encode(), user["password_hash"]):
        return jsonify({"error": "Invalid credentials"}), 401
    return jsonify({"access_token": create_token(user["id"], user["username"]), "token_type": "Bearer"})

@app.route("/api/profile")
@token_required
def api_profile():
    return jsonify({"user_id": request.jwt_user["sub"], "username": request.jwt_user["username"]})

if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)

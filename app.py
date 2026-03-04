from flask import Flask, render_template, request, redirect, session, send_from_directory
import sqlite3
import os
import random
import string
from cryptography.fernet import Fernet
from flask_bcrypt import Bcrypt
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = "safepass_secret"

bcrypt = Bcrypt(app)

# ---------- Upload Folder ----------
UPLOAD_FOLDER = "uploads"

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER


# ---------- Encryption Key ----------
if not os.path.exists("secret.key"):
    key = Fernet.generate_key()
    with open("secret.key", "wb") as f:
        f.write(key)

with open("secret.key", "rb") as f:
    key = f.read()

cipher = Fernet(key)


# ---------- Database ----------
def init_db():

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    email TEXT,
    password TEXT
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS vault(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    account TEXT,
    username TEXT,
    password TEXT,
    url TEXT,
    notes TEXT
    )
    """)

    c.execute("""
    CREATE TABLE IF NOT EXISTS media(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    filename TEXT
    )
    """)

    conn.commit()
    conn.close()


init_db()


# ---------- Password Generator ----------
def generate_password(length=12):

    chars = string.ascii_letters + string.digits + "!@#$%^&*()"

    password = ''.join(random.choice(chars) for i in range(length))

    return password


# ---------- Home ----------
@app.route("/")
def index():
    return render_template("index.html")


# ---------- Register ----------
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form["name"]
        email = request.form["email"]

        password = bcrypt.generate_password_hash(
            request.form["password"]
        ).decode()

        conn = sqlite3.connect("database.db")
        c = conn.cursor()

        c.execute(
            "INSERT INTO users(name,email,password) VALUES(?,?,?)",
            (name, email, password)
        )

        conn.commit()
        conn.close()

        return redirect("/login")

    return render_template("register.html")


# ---------- Login ----------
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form["email"]
        password = request.form["password"]

        conn = sqlite3.connect("database.db")
        c = conn.cursor()

        c.execute(
            "SELECT * FROM users WHERE email=?",
            (email,)
        )

        user = c.fetchone()

        conn.close()

        if user and bcrypt.check_password_hash(user[3], password):

            session["user"] = user[0]
            session["name"] = user[1]

            return redirect("/dashboard")

    return render_template("login.html")


# ---------- Dashboard ----------
@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect("/login")

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute(
        "SELECT * FROM vault WHERE user_id=?",
        (session["user"],)
    )

    data = c.fetchall()

    conn.close()

    passwords = []

    for row in data:

        decrypted = cipher.decrypt(row[4].encode()).decode()

        passwords.append(
            (row[0], row[2], row[3], decrypted, row[5], row[6])
        )

    return render_template(
        "dashboard.html",
        data=passwords,
        name=session["name"]
    )


# ---------- Add Password ----------
@app.route("/add", methods=["GET", "POST"])
def add():

    if request.method == "POST":

        account = request.form["account"]
        username = request.form["username"]

        encrypted = cipher.encrypt(
            request.form["password"].encode()
        ).decode()

        url = request.form["url"]
        notes = request.form["notes"]

        conn = sqlite3.connect("database.db")
        c = conn.cursor()

        c.execute(
            """
            INSERT INTO vault(user_id,account,username,password,url,notes)
            VALUES(?,?,?,?,?,?)
            """,
            (session["user"], account, username, encrypted, url, notes)
        )

        conn.commit()
        conn.close()

        return redirect("/dashboard")

    return render_template("add_password.html")


# ---------- Delete Password ----------
@app.route("/delete/<int:id>")
def delete(id):

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute(
        "DELETE FROM vault WHERE id=?",
        (id,)
    )

    conn.commit()
    conn.close()

    return redirect("/dashboard")


# ---------- Password Generator ----------
@app.route("/generate")
def generate():

    password = generate_password()

    return render_template(
        "generate.html",
        password=password
    )


# ---------- Upload Media ----------
@app.route("/upload", methods=["GET", "POST"])
def upload():

    if request.method == "POST":

        file = request.files["file"]

        if file:

            filename = secure_filename(file.filename)

            path = os.path.join(
                app.config["UPLOAD_FOLDER"],
                filename
            )

            file.save(path)

            conn = sqlite3.connect("database.db")
            c = conn.cursor()

            c.execute(
                "INSERT INTO media(user_id,filename) VALUES(?,?)",
                (session["user"], filename)
            )

            conn.commit()
            conn.close()

            return redirect("/media")

    return render_template("upload.html")


# ---------- Media Vault ----------
@app.route("/media")
def media():

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute(
        "SELECT * FROM media WHERE user_id=?",
        (session["user"],)
    )

    files = c.fetchall()

    conn.close()

    return render_template(
        "media.html",
        files=files
    )


# ---------- Serve Uploaded Files ----------
@app.route("/uploads/<filename>")
def uploaded_file(filename):

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        filename
    )


# ---------- Logout ----------
@app.route("/logout")
def logout():

    session.clear()

    return redirect("/")


# ---------- Run App ----------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)
    
from flask import Flask, render_template, request, jsonify, session, redirect, url_for
import sqlite3
import os

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "supersecret")
DB_FILE = "riskanalyzer.db"
QUESTION_LIMIT = 15


def get_db_connection():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/start", methods=["GET", "POST"])
def start():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        question_type = request.form.get("question_type")  # 'cvss' or 'cwe'
        if username and question_type in ("cvss", "cwe"):
            session["username"] = username
            session["question_type"] = question_type
            session["score"] = 0
            session["hints_used"] = 0
            session["questions_asked"] = 0
            return redirect(url_for("index"))
    return render_template("start.html")


@app.route("/new_game", methods=["POST"])
def new_game():
    question_type = request.form.get("question_type")
    if "username" in session and question_type in ("cvss", "cwe"):
        session["question_type"] = question_type
        session["score"] = 0
        session["hints_used"] = 0
        session["questions_asked"] = 0
    return redirect(url_for("index"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("start"))


@app.route("/")
def index():
    if "username" not in session:
        return redirect(url_for("start"))
    return render_template(
        "index.html",
        score=session.get("score", 0),
        username=session["username"],
        question_type=session.get("question_type", "cvss"),
        question_limit=QUESTION_LIMIT,
        questions_asked=session.get("questions_asked", 0),
    )


@app.route("/random_cve")
def random_cve():
    questions_asked = session.get("questions_asked", 0)
    if questions_asked >= QUESTION_LIMIT:
        return jsonify({"finished": True, "limit": QUESTION_LIMIT})

    conn = get_db_connection()
    cve = conn.execute("SELECT id, description, cvss, cwe, vector FROM cves ORDER BY RANDOM() LIMIT 1").fetchone()
    conn.close()

    session["questions_asked"] = questions_asked + 1

    return jsonify(dict(cve))


@app.route("/check_guess", methods=["POST"])
def check_guess():
    data = request.json
    cve_id = data.get("cve_id")
    guess = data.get("guess")
    field = data.get("field")  # 'cvss' or 'cwe'

    conn = get_db_connection()
    cve = conn.execute("SELECT * FROM cves WHERE id=?", (cve_id,)).fetchone()
    conn.close()
    if not cve:
        return jsonify({"error": "CVE not found"}), 404

    answer = cve[field] if cve[field] else "N/A"
    correct = str(answer).lower() == str(guess).lower()

    if correct:
        session["score"] = session.get("score", 0) + 3  # +3 for correct

    return jsonify({
        "correct": correct,
        "answer": answer,
        "score": session.get("score", 0),
        "questions_asked": session.get("questions_asked", 0),
        "limit": QUESTION_LIMIT
    })


@app.route("/use_hint", methods=["POST"])
def use_hint():
    # Hint costs -1 point and increments hints_used
    current = session.get("score", 0)
    current = max(current - 1, 0)
    session["score"] = current
    session["hints_used"] = session.get("hints_used", 0) + 1
    return jsonify({
        "score": session["score"],
        "hints_used": session["hints_used"],
        "questions_asked": session.get("questions_asked", 0),
        "limit": QUESTION_LIMIT
    })


@app.route("/leaderboard")
def leaderboard():
    conn = get_db_connection()
    global_lb = conn.execute(
        "SELECT username, score, mode, hints_used, created_at FROM scores "
        "ORDER BY score DESC, created_at ASC LIMIT 10"
    ).fetchall()
    cvss_lb = conn.execute(
        "SELECT username, score, mode, hints_used, created_at FROM scores WHERE mode='cvss' "
        "ORDER BY score DESC, created_at ASC LIMIT 10"
    ).fetchall()
    cwe_lb = conn.execute(
        "SELECT username, score, mode, hints_used, created_at FROM scores WHERE mode='cwe' "
        "ORDER BY score DESC, created_at ASC LIMIT 10"
    ).fetchall()
    conn.close()
    return render_template("leaderboard.html", global_lb=global_lb, cvss_lb=cvss_lb, cwe_lb=cwe_lb)


@app.route("/save_score", methods=["POST"])
def save_score():
    username = session.get("username", "Anonymous")
    score = session.get("score", 0)
    mode = session.get("question_type", "cvss")
    hints_used = session.get("hints_used", 0)

    conn = get_db_connection()
    conn.execute(
        "INSERT INTO scores (username, score, mode, hints_used) VALUES (?, ?, ?, ?)",
        (username, score, mode, hints_used),
    )
    conn.commit()
    conn.close()

    # reset for a new game (keep mode as-is until changed)
    session["score"] = 0
    session["hints_used"] = 0
    session["questions_asked"] = 0
    return redirect(url_for("leaderboard"))


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug_mode)

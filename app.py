import os, json, secrets, sqlite3, urllib.request
from datetime import date
from flask import Flask, g, request, session, redirect, render_template, flash, abort, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
DB = os.getenv("DB_PATH", "app.db")
ROLES = {"employee": "Nhân viên", "manager": "Trưởng phòng", "hr": "Nhân sự", "director": "Giám đốc"}
ANNUAL = 12

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g: g.pop("db").close()

def init_db():
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, name TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, user_id INT, kind TEXT, start TEXT, end TEXT,
      amount REAL, reason TEXT, chain TEXT, step INT DEFAULT 0, status TEXT DEFAULT 'Chờ duyệt', log TEXT DEFAULT '');
    """)
    if not con.execute("SELECT 1 FROM users").fetchone():
        for u, n, r in [("nv", "Nguyễn An", "employee"), ("tp", "Trần Bình", "manager"),
                        ("hr", "Lê Chi", "hr"), ("gd", "Phạm Dũng", "director")]:
            con.execute("INSERT INTO users(username,password,name,role) VALUES(?,?,?,?)",
                        (u, generate_password_hash("123456"), n, r))
    con.commit(); con.close()

def chain_for(role, kind, amount):
    """Các cấp duyệt: Trưởng phòng, Nhân sự, thêm Giám đốc nếu nghỉ > 3 ngày."""
    chain = ["manager", "hr"]
    if kind == "leave" and amount > 3: chain.append("director")
    if role in chain: chain = chain[chain.index(role) + 1:]
    return chain or ["director"]

def me():
    return db().execute("SELECT * FROM users WHERE id=?", (session.get("uid"),)).fetchone()

def balance(uid):
    used = db().execute("SELECT COALESCE(SUM(amount),0) FROM requests WHERE user_id=? AND kind='leave' "
                        "AND status!='Từ chối' AND substr(start,1,4)=?", (uid, str(date.today().year))).fetchone()[0]
    return ANNUAL - used

@app.before_request
def csrf():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST":
        token = request.form.get("csrf") or request.headers.get("X-CSRF")
        if token != session["csrf"]: abort(400)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE username=?", (request.form["username"],)).fetchone()
        if u and check_password_hash(u["password"], request.form["password"]):
            session["uid"] = u["id"]
            return redirect("/")
        flash("Sai tên đăng nhập hoặc mật khẩu.")
    return render_template("login.html", user=None)

@app.post("/logout")
def logout():
    session.clear()
    return redirect("/login")

@app.route("/")
def home():
    u = me()
    if not u: return redirect("/login")
    q = "SELECT r.*, u.name FROM requests r JOIN users u ON u.id=r.user_id "
    mine = db().execute(q + "WHERE user_id=? ORDER BY r.id DESC", (u["id"],)).fetchall()
    pending = [r for r in db().execute(q + "WHERE status='Chờ duyệt' AND user_id!=?", (u["id"],))
               if r["chain"].split(",")[r["step"]] == u["role"]]
    return render_template("home.html", user=u, mine=mine, pending=pending, balance=balance(u["id"]))

@app.post("/requests")
def create():
    u = me()
    if not u: abort(401)
    f = request.form
    try:
        kind = f["kind"]
        start = date.fromisoformat(f["start"])
        reason = f["reason"].strip()
        if kind == "leave":
            end = date.fromisoformat(f["end"])
            amount = (end - start).days + 1
        elif kind == "ot":
            end, amount = start, float(f["hours"])
        else:
            raise ValueError
        if not reason or amount <= 0 or (kind == "ot" and amount > 12): raise ValueError
    except (KeyError, ValueError):
        flash("Thông tin chưa hợp lệ. Kiểm tra ngày, số giờ (tối đa 12) và lý do.")
        return redirect("/")
    overlap = kind == "leave" and db().execute(
        "SELECT 1 FROM requests WHERE user_id=? AND kind='leave' AND status!='Từ chối' AND start<=? AND end>=?",
        (u["id"], str(end), str(start))).fetchone()
    if overlap: flash("Bạn đã có đơn nghỉ trùng ngày.")
    elif kind == "leave" and amount > balance(u["id"]): flash("Số ngày phép còn lại không đủ.")
    else:
        db().execute("INSERT INTO requests(user_id,kind,start,end,amount,reason,chain) VALUES(?,?,?,?,?,?,?)",
                     (u["id"], kind, str(start), str(end), amount, reason,
                      ",".join(chain_for(u["role"], kind, amount))))
        db().commit(); flash("Đã gửi đơn.")
    return redirect("/")

@app.post("/requests/<int:rid>/<action>")
def decide(rid, action):
    u = me()
    r = db().execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
    if not u or not r or action not in ("approve", "reject"): abort(404)
    chain = r["chain"].split(",")
    if r["status"] != "Chờ duyệt" or r["user_id"] == u["id"] or chain[r["step"]] != u["role"]: abort(403)
    step, status = r["step"], "Từ chối"
    if action == "approve":
        step += 1
        status = "Đã duyệt" if step == len(chain) else "Chờ duyệt"
        step = min(step, len(chain) - 1)
    note = f"{u['name']}: {'duyệt' if action == 'approve' else 'từ chối'}; "
    db().execute("UPDATE requests SET step=?, status=?, log=log||? WHERE id=?", (step, status, note, rid))
    db().commit()
    return redirect("/")

def answer(u, text):
    rows = db().execute("SELECT * FROM requests WHERE user_id=? ORDER BY id DESC LIMIT 5", (u["id"],)).fetchall()
    context = (f"Ngày phép còn lại: {balance(u['id']):g}/{ANNUAL}. Quy trình: Trưởng phòng, Nhân sự; "
               "nghỉ trên 3 ngày thêm Giám đốc. Tăng ca tối đa 12 giờ/đơn. Đơn gần đây: "
               + ("; ".join(f"#{r['id']} {r['kind']} {r['start']} {r['status']}" for r in rows) or "không có"))
    key = os.getenv("ANTHROPIC_API_KEY")
    if key:
        body = {"model": os.getenv("CHAT_MODEL", "claude-haiku-5-5"), "max_tokens": 500,
                "system": "Bạn là trợ lý nghỉ phép và tăng ca. Trả lời ngắn bằng tiếng Việt, chỉ dựa trên: " + context,
                "messages": [{"role": "user", "content": text}]}
        req = urllib.request.Request("https://api.anthropic.com/v1/messages", json.dumps(body).encode(),
            {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as res:
                return "".join(b.get("text", "") for b in json.load(res)["content"])
        except Exception:
            app.logger.exception("Lỗi gọi AI")
    return context  # chế độ dự phòng khi chưa có API key

@app.post("/chat")
def chat():
    u = me()
    if not u: abort(401)
    text = str((request.get_json(silent=True) or {}).get("message", ""))[:500]
    return jsonify(reply=answer(u, text))

app.jinja_env.globals["ROLES"] = ROLES
init_db()
if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")

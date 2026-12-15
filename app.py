import os
import re
import secrets
import sqlite3
import sys
import time
import unicodedata
from datetime import date
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("AGNI_DB", os.path.join(BASE, "agni.db"))
SEARCH_LIMIT = int(os.environ.get("AGNI_SEARCH_LIMIT", "200"))  # প্রতি সেলার, প্রতিদিন

STATUS = {
    "delivered": "ডেলিভারি সফল",
    "cancelled": "ক্যানসেল",
    "returned": "রিটার্ন",
    "fake": "ভুয়া অর্ডার",
}


def _secret_key():
    key = os.environ.get("AGNI_SECRET")
    if key:
        return key
    path = os.path.join(BASE, ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


app = Flask(__name__)
app.secret_key = _secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("AGNI_HTTPS") == "1",
)


# ---------- ডাটাবেস ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    con = sqlite3.connect(DB_PATH)
    with open(os.path.join(BASE, "schema.sql"), encoding="utf-8") as f:
        con.executescript(f.read())
    if not con.execute("SELECT 1 FROM sellers WHERE role='admin'").fetchone():
        phone = os.environ.get("AGNI_ADMIN_PHONE", "01700000000")
        password = os.environ.get("AGNI_ADMIN_PASSWORD") or secrets.token_urlsafe(9)
        con.execute(
            "INSERT INTO sellers (shop_name, phone, password_hash, role, status) "
            "VALUES ('AGNI SHIELD Admin', ?, ?, 'admin', 'active')",
            (phone, generate_password_hash(password)),
        )
        con.commit()
        print(f"\n=== অ্যাডমিন তৈরি হয়েছে ===\nফোন: {phone}\nপাসওয়ার্ড: {password}\n"
              "এটা এখনই লিখে রাখুন, আর দেখাবে না।\n")
    con.commit()
    con.close()


# ---------- সাহায্যকারী ফাংশন ----------
def norm_phone(raw):
    """বাংলা/ইংরেজি ডিজিট, +880, স্পেস সব ঠিক করে 01XXXXXXXXX বানায়। ভুল হলে None।"""
    digits = "".join(str(unicodedata.decimal(c)) for c in (raw or "") if c.isdecimal())
    if digits.startswith("880"):
        digits = digits[3:]
    if len(digits) == 10 and digits.startswith("1"):
        digits = "0" + digits
    return digits if re.fullmatch(r"01[3-9]\d{8}", digits) else None


def current_user():
    if hasattr(g, "_user"):
        return g._user
    user = None
    uid = session.get("uid")
    if uid:
        user = db().execute("SELECT * FROM sellers WHERE id=?", (uid,)).fetchone()
        if not user or user["status"] != "active":
            user = None
            session.clear()
    g._user = user
    return user


def login_required(admin=False):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("login"))
            if admin and user["role"] != "admin":
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        real = session.get("csrf", "")
        if not real or not secrets.compare_digest(sent.encode(), real.encode()):
            abort(400)


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp


app.jinja_env.globals.update(STATUS=STATUS, csrf_token=csrf_token)


@app.context_processor
def inject_user():
    return {"user": current_user()}


FAILS = {}  # ফোন নাম্বার -> ভুল লগইনের সময়


def too_many_fails(phone):
    now = time.time()
    FAILS[phone] = [t for t in FAILS.get(phone, []) if now - t < 600]
    return len(FAILS[phone]) >= 5


# ---------- লগইন / রেজিস্ট্রেশন ----------
@app.route("/")
def home():
    return redirect(url_for("dashboard" if current_user() else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        shop = request.form.get("shop_name", "").strip()[:80]
        phone = norm_phone(request.form.get("phone"))
        password = request.form.get("password", "")
        if not shop or not phone:
            flash("দোকানের নাম আর সঠিক মোবাইল নাম্বার দিন (যেমন 017XXXXXXXX)।", "bad")
        elif len(password) < 8:
            flash("পাসওয়ার্ড কমপক্ষে ৮ অক্ষরের হতে হবে।", "bad")
        else:
            try:
                db().execute(
                    "INSERT INTO sellers (shop_name, phone, password_hash) VALUES (?,?,?)",
                    (shop, phone, generate_password_hash(password)),
                )
                db().commit()
                flash("অ্যাকাউন্ট খোলা হয়েছে। অ্যাডমিন অনুমোদন দিলে লগইন করতে পারবেন।", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("এই নাম্বার দিয়ে আগেই অ্যাকাউন্ট খোলা হয়েছে।", "bad")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        phone = norm_phone(request.form.get("phone"))
        password = request.form.get("password", "")
        if phone and too_many_fails(phone):
            flash("অনেকবার ভুল চেষ্টা হয়েছে। ১০ মিনিট পর আবার চেষ্টা করুন।", "bad")
        else:
            u = None
            if phone:
                u = db().execute("SELECT * FROM sellers WHERE phone=?", (phone,)).fetchone()
            if not u or not check_password_hash(u["password_hash"], password):
                if phone:
                    FAILS.setdefault(phone, []).append(time.time())
                flash("ফোন নাম্বার বা পাসওয়ার্ড মিলছে না।", "bad")
            elif u["status"] == "pending":
                flash("আপনার অ্যাকাউন্ট এখনো অনুমোদনের অপেক্ষায় আছে।", "warn")
            elif u["status"] == "blocked":
                flash("এই অ্যাকাউন্টটি বন্ধ করা হয়েছে।", "bad")
            else:
                session.clear()
                session["uid"] = u["id"]
                return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- সেলারের কাজ ----------
@app.route("/dashboard")
@login_required()
def dashboard():
    uid = current_user()["id"]
    orders = db().execute(
        "SELECT * FROM orders WHERE seller_id=? ORDER BY id DESC LIMIT 30", (uid,)
    ).fetchall()
    c = db().execute(
        "SELECT COUNT(*) AS total, COALESCE(SUM(status='delivered'),0) AS ok "
        "FROM orders WHERE seller_id=?", (uid,)
    ).fetchone()
    return render_template("dashboard.html", orders=orders,
                           total=c["total"], ok=c["ok"], bad=c["total"] - c["ok"])


@app.route("/orders/add", methods=["GET", "POST"])
@login_required()
def add_order():
    if request.method == "POST":
        phone = norm_phone(request.form.get("phone"))
        status = request.form.get("status")
        note = request.form.get("note", "").strip()[:200]
        if not phone:
            flash("কাস্টমারের সঠিক মোবাইল নাম্বার দিন (যেমন 017XXXXXXXX)।", "bad")
        elif status not in STATUS:
            flash("অর্ডারের ফলাফল বেছে নিন।", "bad")
        else:
            db().execute(
                "INSERT INTO orders (seller_id, customer_phone, status, note) VALUES (?,?,?,?)",
                (current_user()["id"], phone, status, note),
            )
            db().commit()
            flash("অর্ডার যোগ হয়েছে। চাইলে পরেরটা যোগ করুন।", "ok")
            return redirect(url_for("add_order"))
    return render_template("add_order.html")


@app.post("/orders/<int:oid>/status")
@login_required()
def update_status(oid):
    status = request.form.get("status")
    if status not in STATUS:
        abort(400)
    cur = db().execute(
        "UPDATE orders SET status=? WHERE id=? AND seller_id=?",
        (status, oid, current_user()["id"]),
    )
    db().commit()
    if cur.rowcount == 0:
        abort(404)
    flash("স্ট্যাটাস বদলানো হয়েছে।", "ok")
    return redirect(url_for("dashboard"))


def summarize(phone):
    rows = db().execute(
        "SELECT status, COUNT(*) AS c FROM orders WHERE customer_phone=? GROUP BY status",
        (phone,),
    ).fetchall()
    counts = {s: 0 for s in STATUS}
    for r in rows:
        counts[r["status"]] = r["c"]
    total = sum(counts.values())
    sellers = db().execute(
        "SELECT COUNT(DISTINCT seller_id) FROM orders WHERE customer_phone=?", (phone,)
    ).fetchone()[0]
    rate = round(counts["delivered"] * 100 / total) if total else None
    if total == 0:
        level = "none"
    elif total < 3:
        level = "few"
    elif rate >= 80:
        level = "safe"
    elif rate >= 50:
        level = "warn"
    else:
        level = "risk"
    parts = [(s, counts[s], counts[s] * 100 / total) for s in STATUS if counts[s]]
    return dict(phone=phone, total=total, counts=counts, sellers=sellers,
                rate=rate, level=level, parts=parts)


@app.route("/search")
@login_required()
def search():
    q = request.args.get("q", "").strip()
    result = None
    if q:
        phone = norm_phone(q)
        uid = current_user()["id"]
        today = date.today().isoformat()
        used = db().execute(
            "SELECT COUNT(*) FROM searches WHERE seller_id=? AND day=?", (uid, today)
        ).fetchone()[0]
        if not phone:
            flash("সঠিক মোবাইল নাম্বার দিন (যেমন 017XXXXXXXX)।", "bad")
        elif used >= SEARCH_LIMIT:
            flash(f"আজকের সার্চ লিমিট ({SEARCH_LIMIT}টি) শেষ। কাল আবার চেষ্টা করুন।", "warn")
        else:
            db().execute("INSERT INTO searches (seller_id, day) VALUES (?,?)", (uid, today))
            db().commit()
            result = summarize(phone)
    return render_template("search.html", q=q, result=result)


# ---------- অ্যাডমিন ----------
@app.route("/admin")
@login_required(admin=True)
def admin():
    stats = db().execute(
        "SELECT (SELECT COUNT(*) FROM sellers WHERE role='seller') AS sellers, "
        "(SELECT COUNT(*) FROM sellers WHERE status='pending') AS pending, "
        "(SELECT COUNT(*) FROM orders) AS orders, "
        "(SELECT COUNT(*) FROM searches WHERE day=?) AS searches",
        (date.today().isoformat(),),
    ).fetchone()
    sellers = db().execute(
        "SELECT s.*, (SELECT COUNT(*) FROM orders o WHERE o.seller_id=s.id) AS order_count "
        "FROM sellers s WHERE role='seller' ORDER BY (status='pending') DESC, id DESC"
    ).fetchall()
    return render_template("admin.html", stats=stats, sellers=sellers)


@app.post("/admin/sellers/<int:sid>/<action>")
@login_required(admin=True)
def admin_seller(sid, action):
    new_status = {"approve": "active", "unblock": "active", "block": "blocked"}.get(action)
    if not new_status:
        abort(404)
    db().execute("UPDATE sellers SET status=? WHERE id=? AND role='seller'", (new_status, sid))
    db().commit()
    flash("আপডেট হয়েছে।", "ok")
    return redirect(url_for("admin"))


init_db()

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "set-admin-password":
        con = sqlite3.connect(DB_PATH)
        con.execute("UPDATE sellers SET password_hash=? WHERE role='admin'",
                    (generate_password_hash(sys.argv[2]),))
        con.commit()
        print("অ্যাডমিনের পাসওয়ার্ড বদলানো হয়েছে।")
    else:
        app.run(host="127.0.0.1", port=5000, debug=False)

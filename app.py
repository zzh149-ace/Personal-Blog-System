from contextlib import closing
from datetime import timedelta
import hmac
import os
import secrets
import sqlite3
import time

import bcrypt
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from db import get_conn as get_db_conn, init_db

app = Flask(__name__)
# 本地默认使用随机密钥，重启后会话失效；部署时通过环境变量设置固定随机密钥。
app.config.update(
    SECRET_KEY=os.environ.get("BLOG_SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("BLOG_HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    MAX_CONTENT_LENGTH=512 * 1024,
)

# 每个来源地址最多在 5 分钟内提交 10 次登录请求。
LOGIN_LIMIT = 10
LOGIN_WINDOW = 300
# 对不存在的账号也执行 bcrypt 校验，避免轻易通过耗时判断账号是否存在。
DUMMY_HASH = bcrypt.hashpw(secrets.token_bytes(32), bcrypt.gensalt())


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def validate_csrf():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("csrf_token")
        supplied = request.form.get("csrf_token", "")
        if not isinstance(expected, str) or not hmac.compare_digest(
            expected.encode("utf-8"), supplied.encode("utf-8")
        ):
            abort(403, description="表单验证失败，请刷新页面后重试。")


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    if "csrf_token" in session or "user_id" in session:
        response.headers["Cache-Control"] = "no-store"
    return response


def consume_login_attempt(client_address):
    """原子计数：返回 0 表示可以尝试登录，否则返回剩余等待秒数。"""
    now = int(time.time())
    with closing(get_db_conn()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM login_attempt WHERE window_start <= ?", (now - LOGIN_WINDOW,))
        row = conn.execute(
            "SELECT window_start, attempts FROM login_attempt WHERE client_address=?",
            (client_address,),
        ).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO login_attempt(client_address, window_start, attempts) VALUES (?, ?, 1)",
                (client_address, now),
            )
        elif row["attempts"] >= LOGIN_LIMIT:
            return max(1, row["window_start"] + LOGIN_WINDOW - now)
        else:
            conn.execute(
                "UPDATE login_attempt SET attempts=attempts+1 WHERE client_address=?",
                (client_address,),
            )
    return 0


# 兼容旧数据库中 NULL 或空白分类，展示为“未分类”。
CATEGORY_SQL = "COALESCE(NULLIF(TRIM(a.category), ''), '未分类')"


def category_options(conn):
    rows = conn.execute(
        f"SELECT DISTINCT {CATEGORY_SQL} AS category FROM article a WHERE a.status='published' ORDER BY category"
    ).fetchall()
    return sorted({"未分类", *(row["category"] for row in rows)})


def literal_like(value):
    """将 LIKE 通配符当作普通字符搜索，并使用参数绑定。"""
    escaped = value.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    return f"%{escaped}%"


# ========== 路由：首页 / 文章列表、组合搜索 ==========
@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    if len(q) > 100 or len(category) > 120 or (q and not q.isprintable()) or (category and not category.isprintable()):
        abort(400, description="搜索关键词最多 100 字，分类筛选参数最多 120 字。")

    # 条件片段固定为程序内常量；用户输入全部通过占位符绑定。
    clauses = ["a.status = 'published'"]
    params = []
    if q:
        pattern = literal_like(q)
        clauses.append("(a.title LIKE ? ESCAPE '!' OR a.content LIKE ? ESCAPE '!')")
        params.extend([pattern, pattern])
    if category:
        clauses.append(f"{CATEGORY_SQL} = ?")
        params.append(category)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    source = " FROM article a JOIN user u ON a.user_id=u.id"
    page_size = 5
    with closing(get_db_conn()) as conn:
        total = conn.execute("SELECT COUNT(*)" + source + where, params).fetchone()[0]
        last_page = max(1, (total + page_size - 1) // page_size)
        page = max(1, min(request.args.get("page", 1, type=int), last_page))
        offset = (page - 1) * page_size
        articles = conn.execute(
            f"SELECT a.*, u.username, {CATEGORY_SQL} AS display_category" + source + where
            + " ORDER BY a.create_time DESC, a.id DESC LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        ).fetchall()
        categories = category_options(conn)
    return render_template(
        "index.html", articles=articles, page=page, total=total, page_size=page_size,
        q=q, category=category, categories=categories,
    )


# ========== 公开个人主页（仅已发布文章） ==========
@app.route("/user/<int:user_id>")
def user_profile(user_id):
    if not 1 <= user_id <= 2**63 - 1:
        abort(404)
    page_size = 5
    with closing(get_db_conn()) as conn:
        user = conn.execute("SELECT id,username FROM user WHERE id=?", (user_id,)).fetchone()
        if user is None:
            abort(404)
        total = conn.execute("SELECT COUNT(*) FROM article WHERE user_id=? AND status='published'", (user_id,)).fetchone()[0]
        page = max(1, min(request.args.get("page", 1, type=int), max(1, (total+page_size-1)//page_size)))
        articles = conn.execute(
            f"SELECT a.id,a.title,a.content,a.create_time,{CATEGORY_SQL} AS display_category FROM article a "
            "WHERE a.user_id=? AND a.status='published' ORDER BY a.create_time DESC,a.id DESC LIMIT ? OFFSET ?",
            (user_id, page_size, (page-1)*page_size),
        ).fetchall()
    return render_template("profile.html", user=user, articles=articles, total=total, page=page, page_size=page_size)


# ========== 私人创作中心 ==========
@app.route("/my/articles")
def my_articles():
    if "user_id" not in session:
        flash("请先登录")
        return redirect(url_for("login"))
    state = request.args.get("status", "all")
    if state not in {"all", "published", "draft"}:
        abort(400, description="无效的文章状态")
    user_id = session["user_id"]
    page_size = 5
    with closing(get_db_conn()) as conn:
        counts = {"published": 0, "draft": 0}
        for row in conn.execute("SELECT status,COUNT(*) AS n FROM article WHERE user_id=? GROUP BY status", (user_id,)):
            counts[row["status"]] = row["n"]
        counts["all"] = counts["published"] + counts["draft"]
        total = counts[state]
        page = max(1, min(request.args.get("page", 1, type=int), max(1, (total+page_size-1)//page_size)))
        where = "a.user_id=?"
        params = [user_id]
        if state != "all":
            where += " AND a.status=?"
            params.append(state)
        articles = conn.execute(
            f"SELECT a.id,a.title,a.content,a.status,a.create_time,{CATEGORY_SQL} AS display_category FROM article a "
            "WHERE " + where + " ORDER BY a.create_time DESC,a.id DESC LIMIT ? OFFSET ?",
            [*params, page_size, (page-1)*page_size],
        ).fetchall()
    return render_template("my_articles.html", articles=articles, counts=counts, state=state,
                           total=total, page=page, page_size=page_size)


# ========== 用户注册 ==========
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        raw_password = request.form.get("password", "")
        password = raw_password.encode("utf-8")
        if not 1 <= len(username) <= 50 or not username.isprintable():
            flash("用户名须为 1–50 个可见字符")
            return render_template("register.html"), 400
        if len(raw_password) < 8 or not raw_password.strip() or len(password) > 72:
            flash("密码至少 8 个字符，且 UTF-8 编码不超过 72 字节")
            return render_template("register.html"), 400

        hashed_pwd = bcrypt.hashpw(password, bcrypt.gensalt())
        try:
            with closing(get_db_conn()) as conn, conn:
                conn.execute(
                    "INSERT INTO user (username,password,create_time) VALUES (?,?,datetime('now','localtime'))",
                    (username, hashed_pwd),
                )
            flash("注册成功，请登录")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError as exc:
            if str(exc) == "UNIQUE constraint failed: user.username":
                flash("用户名已存在")
                return render_template("register.html"), 409
            app.logger.exception("用户注册时发生数据库约束错误")
            flash("注册失败，请稍后重试")
            return render_template("register.html"), 500
    return render_template("register.html")


# ========== 用户登录 ==========
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        # 不信任客户端自行发送的 X-Forwarded-For。
        retry_after = consume_login_attempt(request.remote_addr or "unknown")
        if retry_after:
            flash("登录尝试过于频繁，请稍后重试")
            return render_template("login.html"), 429, {"Retry-After": str(retry_after)}

        username = request.form.get("username", "")
        password = request.form.get("password", "").encode("utf-8")
        if username and 1 <= len(password) <= 72:
            with closing(get_db_conn()) as conn:
                user = conn.execute("SELECT * FROM user WHERE username=?", (username,)).fetchone()
            # 兼容 db.py 保存的文本哈希，以及旧注册路由保存的字节哈希。
            stored_password = user["password"] if user else DUMMY_HASH
            if isinstance(stored_password, str):
                stored_password = stored_password.encode("utf-8")
            try:
                valid = bcrypt.checkpw(password, stored_password)
            except (ValueError, TypeError):
                valid = False
            if user and valid:
                # 登录后清理匿名会话及旧的 CSRF token。
                session.clear()
                session.permanent = True
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                flash("登录成功")
                return redirect(url_for("index"))
        flash("账号或密码错误")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("已退出登录")
    return redirect(url_for("index"))


def article_values():
    return {
        "title": request.form.get("title", "").strip(),
        "content": request.form.get("content", "").strip(),
        "category": request.form.get("category", "").strip() or "未分类",
    }


def article_validation(values, draft=False):
    minimum = 0 if draft else 1
    if not minimum <= len(values["title"]) <= 120 or not minimum <= len(values["content"]) <= 20000:
        return "草稿标题最多 120 字，正文最多 20000 字" if draft else "标题须为 1–120 字，正文须为 1–20000 字"
    if not 1 <= len(values["category"]) <= 30 or not values["category"].isprintable():
        return "分类须为 1–30 个可见字符"
    return None


def article_form(values, article_id=None, status=200, state="new"):
    with closing(get_db_conn()) as conn:
        categories = category_options(conn)
    options = sorted(set(categories) | {"技术", "学习", "生活", "随笔"})
    return render_template("new_article.html", values=values, article_id=article_id, categories=options, state=state), status


# ========== 发布文章或保存草稿 ==========
@app.route("/article/new", methods=["GET", "POST"])
def new_article():
    if "user_id" not in session:
        flash("请先登录")
        return redirect(url_for("login"))
    if request.method == "POST":
        action = request.form.get("action", "publish")
        if action not in {"publish", "draft"}:
            abort(400)
        draft = action == "draft"
        values = article_values()
        error = article_validation(values, draft=draft)
        if error:
            flash(error)
            return article_form(values, status=400)
        with closing(get_db_conn()) as conn, conn:
            conn.execute(
                "INSERT INTO article(title,content,category,user_id,status,create_time) VALUES (?,?,?,?,?,datetime('now','localtime'))",
                (values["title"], values["content"], values["category"], session["user_id"], "draft" if draft else "published"),
            )
        if draft:
            flash("草稿已保存")
            return redirect(url_for("my_articles", status="draft"))
        flash("文章发布成功")
        return redirect(url_for("index"))
    return article_form({"title": "", "content": "", "category": "未分类"})


# ========== 编辑文章 / 草稿（仅作者可编辑） ==========
@app.route("/article/<int:article_id>/edit", methods=["GET", "POST"])
def edit_article(article_id):
    if not 1 <= article_id <= 2**63 - 1:
        abort(404)
    if "user_id" not in session:
        flash("请先登录")
        return redirect(url_for("login"))
    with closing(get_db_conn()) as conn:
        article = conn.execute(
            f"SELECT a.title,a.content,a.user_id,a.status,{CATEGORY_SQL} AS category FROM article a WHERE a.id=?",
            (article_id,),
        ).fetchone()
        if article is None:
            abort(404)
        state = article["status"]
        if article["user_id"] != session["user_id"]:
            abort(404 if state == "draft" else 403)
        values = {key: article[key] for key in ("title", "content", "category")}
        if request.method == "POST":
            action = request.form.get("action", "draft" if state == "draft" else "publish")
            if action not in {"publish", "draft"} or (state == "published" and action == "draft"):
                abort(400, description="已发布文章不能转成草稿")
            draft = action == "draft"
            values = article_values()
            error = article_validation(values, draft=draft)
            if error:
                flash(error)
                return article_form(values, article_id, 400, state=state)
            new_state = "draft" if draft else "published"
            with conn:
                result = conn.execute(
                    "UPDATE article SET title=?,content=?,category=?,status=?,create_time="
                    "CASE WHEN status='draft' AND ?='published' THEN datetime('now','localtime') ELSE create_time END "
                    "WHERE id=? AND user_id=? AND status=?",
                    (values["title"], values["content"], values["category"], new_state, new_state,
                     article_id, session["user_id"], state),
                )
                if result.rowcount != 1:
                    abort(409, description="文章已发生变化，请刷新页面重试")
            if draft:
                flash("草稿已保存")
                return redirect(url_for("my_articles", status="draft"))
            flash("文章发布成功" if state == "draft" else "文章修改成功")
            return redirect(url_for("article_detail", article_id=article_id))
    return article_form(values, article_id, state=state)


# ========== 文章详情 + 评论 ==========
@app.route("/article/<int:article_id>", methods=["GET", "POST"])
def article_detail(article_id):
    if not 1 <= article_id <= 2**63 - 1:
        abort(404)
    if request.method == "POST" and "user_id" not in session:
        flash("登录后才能评论")
        return redirect(url_for("login"))
    status = 200
    with closing(get_db_conn()) as conn:
        art = conn.execute(
            f"SELECT a.*,u.username,{CATEGORY_SQL} AS display_category FROM article a JOIN user u ON a.user_id=u.id WHERE a.id=? AND a.status='published'",
            (article_id,),
        ).fetchone()
        if art is None:
            abort(404)
        if request.method == "POST":
            content = request.form.get("content", "").strip()
            if not 1 <= len(content) <= 2000:
                flash("评论须为 1–2000 字")
                status = 400
            else:
                with conn:
                    conn.execute(
                        "INSERT INTO comment(article_id,user_id,content,create_time) VALUES (?,?,?,datetime('now','localtime'))",
                        (article_id, session["user_id"], content),
                    )
        comments = conn.execute(
            "SELECT c.*,u.username FROM comment c JOIN user u ON c.user_id=u.id WHERE c.article_id=?",
            (article_id,),
        ).fetchall()
    return render_template("detail.html", article=art, comments=comments), status


# ========== 删除文章（仅作者可删） ==========
@app.route("/article/delete/<int:article_id>", methods=["POST"])
def del_article(article_id):
    if not 1 <= article_id <= 2**63 - 1:
        abort(404)
    if "user_id" not in session:
        flash("请登录")
        return redirect(url_for("login"))
    with closing(get_db_conn()) as conn, conn:
        art = conn.execute("SELECT user_id,status FROM article WHERE id=?", (article_id,)).fetchone()
        if art is None:
            abort(404)
        if art["user_id"] != session["user_id"]:
            abort(404 if art["status"] == "draft" else 403)
        conn.execute("DELETE FROM article WHERE id=? AND user_id=?", (article_id, session["user_id"]))
    flash("删除成功")
    if art["status"] == "draft":
        return redirect(url_for("my_articles", status="draft"))
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    app.run(debug=False, host="127.0.0.1", port=5000)

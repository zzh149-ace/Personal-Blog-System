"""
db.py - 个人博客数据库模块
负责：数据库连接、建表、用户/文章/评论的增删改查
"""
from contextlib import closing
import sqlite3
from datetime import datetime
import bcrypt

DB_PATH = "blog.db"


# ==================== 数据库连接 ====================
def get_conn():
    """获取数据库连接，开启外键约束"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # 查询结果可以按列名访问
    conn.execute("PRAGMA foreign_keys = ON")  # 开启外键约束
    return conn


# ==================== 初始化建表 ====================
def init_db():
    """创建业务表和登录限流表"""
    with closing(get_conn()) as conn, conn:
        cur = conn.cursor()
        # 串行化初始化与迁移，避免多个进程同时添加列。
        cur.execute("BEGIN IMMEDIATE")

        # 用户表
        cur.execute("""
            CREATE TABLE IF NOT EXISTS user (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT UNIQUE NOT NULL,
                password    TEXT NOT NULL,
                create_time TEXT NOT NULL
            )
        """)

        # 文章表
        cur.execute("""
            CREATE TABLE IF NOT EXISTS article (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                title       TEXT NOT NULL,
                content     TEXT NOT NULL,
                user_id     INTEGER NOT NULL,
                category    TEXT DEFAULT '未分类',
                view_count  INTEGER DEFAULT 0,
                create_time TEXT NOT NULL,
                status      TEXT NOT NULL DEFAULT 'published' CHECK(status IN ('published','draft')),
                FOREIGN KEY (user_id) REFERENCES user(id) ON DELETE CASCADE
            )
        """)

        # 兼容旧数据库：历史文章全部为已发布状态，不重建表、不删除数据。
        columns = {row["name"] for row in cur.execute("PRAGMA table_info(article)")}
        if "status" not in columns:
            cur.execute("""ALTER TABLE article ADD COLUMN status
                TEXT NOT NULL DEFAULT 'published' CHECK(status IN ('published','draft'))""")

        # 评论表
        cur.execute("""
            CREATE TABLE IF NOT EXISTS comment (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                article_id  INTEGER NOT NULL,
                user_id     INTEGER NOT NULL,
                content     TEXT NOT NULL,
                create_time TEXT NOT NULL,
                FOREIGN KEY (article_id) REFERENCES article(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES user(id) ON DELETE CASCADE
            )
        """)

        # 登录限流：只保存来源地址、当前窗口起点和请求次数。
        # CREATE IF NOT EXISTS 保留已有数据库的数据。
        cur.execute("""
            CREATE TABLE IF NOT EXISTS login_attempt (
                client_address TEXT PRIMARY KEY,
                window_start INTEGER NOT NULL,
                attempts INTEGER NOT NULL
            )
        """)

    print("数据库初始化完成（表已创建）")


# ==================== 用户表操作 ====================
def create_user(username, password):
    """注册新用户，密码用 bcrypt 加密存储。返回 (成功?, 消息)"""
    # bcrypt 要求密码是 bytes，且最长 72 字节
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    try:
        conn = get_conn()
        conn.execute(
            "INSERT INTO user (username, password, create_time) VALUES (?, ?, ?)",
            (username, hashed.decode("utf-8"), datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
        conn.commit()
        conn.close()
        return True, "注册成功"
    except sqlite3.IntegrityError:
        return False, "用户名已存在"


def verify_user(username, password):
    """登录验证：比对密码。返回 user_id 或 None"""
    conn = get_conn()
    row = conn.execute(
        "SELECT id, password FROM user WHERE username = ?", (username,)
    ).fetchone()
    conn.close()
    if row is None:
        return None
    # bcrypt 比对
    if bcrypt.checkpw(password.encode("utf-8"), row["password"].encode("utf-8")):
        return row["id"]
    return None


def get_user_by_id(user_id):
    """根据 id 查用户信息（不含密码）"""
    conn = get_conn()
    row = conn.execute(
        "SELECT id, username, create_time FROM user WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


# ==================== 文章表操作 ====================
def create_article(title, content, user_id, category="未分类"):
    """发布新文章"""
    conn = get_conn()
    cur = conn.execute(
        """INSERT INTO article (title, content, user_id, category, create_time)
           VALUES (?, ?, ?, ?, ?)""",
        (title, content, user_id, category, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    conn.commit()
    article_id = cur.lastrowid
    conn.close()
    return article_id


def get_article_by_id(article_id):
    """根据 id 查文章详情，联表查作者名"""
    conn = get_conn()
    row = conn.execute(
        """SELECT a.*, u.username AS author
           FROM article a JOIN user u ON a.user_id = u.id
           WHERE a.id = ? AND a.status = 'published'""",
        (article_id,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_articles_paged(page=1, per_page=5):
    """分页查询文章列表（首页用），返回 (文章列表, 总条数)"""
    offset = (page - 1) * per_page
    conn = get_conn()
    rows = conn.execute(
        """SELECT a.id, a.title, a.category, a.view_count, a.create_time, u.username AS author
           FROM article a JOIN user u ON a.user_id = u.id
           WHERE a.status = 'published'
           ORDER BY a.create_time DESC, a.id DESC
           LIMIT ? OFFSET ?""",
        (per_page, offset),
    ).fetchall()
    total = conn.execute("SELECT COUNT(*) AS cnt FROM article WHERE status='published'").fetchone()["cnt"]
    conn.close()
    return [dict(r) for r in rows], total


def get_articles_by_user(user_id, page=1, per_page=5):
    """查某用户的文章（个人主页用）"""
    offset = (page - 1) * per_page
    conn = get_conn()
    rows = conn.execute(
        """SELECT id, title, category, view_count, create_time
           FROM article WHERE user_id = ? AND status = 'published'
           ORDER BY create_time DESC, id DESC
           LIMIT ? OFFSET ?""",
        (user_id, per_page, offset),
    ).fetchall()
    total = conn.execute(
        "SELECT COUNT(*) AS cnt FROM article WHERE user_id = ? AND status='published'", (user_id,)
    ).fetchone()["cnt"]
    conn.close()
    return [dict(r) for r in rows], total


def update_article(article_id, title, content, category):
    """编辑文章（权限校验在路由层做）"""
    conn = get_conn()
    conn.execute(
        "UPDATE article SET title = ?, content = ?, category = ? WHERE id = ?",
        (title, content, category, article_id),
    )
    conn.commit()
    conn.close()


def delete_article(article_id):
    """删除文章（外键 ON DELETE CASCADE 会自动删关联评论）"""
    conn = get_conn()
    conn.execute("DELETE FROM article WHERE id = ?", (article_id,))
    conn.commit()
    conn.close()


def increment_view(article_id):
    """浏览量 +1"""
    conn = get_conn()
    conn.execute(
        "UPDATE article SET view_count = view_count + 1 WHERE id = ? AND status='published'", (article_id,)
    )
    conn.commit()
    conn.close()


# ==================== 评论表操作 ====================
def create_comment(article_id, user_id, content):
    """发表评论"""
    conn = get_conn()
    try:
        with conn:
            result = conn.execute(
                """INSERT INTO comment (article_id, user_id, content, create_time)
                   SELECT ?, ?, ?, ? WHERE EXISTS (
                       SELECT 1 FROM article WHERE id=? AND status='published'
                   )""",
                (article_id, user_id, content, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), article_id),
            )
            if result.rowcount != 1:
                raise ValueError("文章不存在或尚未发布")
    finally:
        conn.close()


def get_comments_by_article(article_id):
    """查某篇文章的全部评论，联表查评论人名字"""
    conn = get_conn()
    rows = conn.execute(
        """SELECT c.id, c.content, c.create_time, u.username AS author
           FROM comment c JOIN user u ON c.user_id = u.id
           JOIN article a ON c.article_id = a.id
           WHERE c.article_id = ? AND a.status = 'published'
           ORDER BY c.create_time ASC""",
        (article_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_comment(comment_id):
    """删除评论"""
    conn = get_conn()
    conn.execute("DELETE FROM comment WHERE id = ?", (comment_id,))
    conn.commit()
    conn.close()


# ==================== 初始化入口 ====================
if __name__ == "__main__":
    # 仅初始化表；不创建默认账号、不插入测试数据。
    init_db()

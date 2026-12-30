"""Regression tests for the SQLite write paths; never use the real database."""
import os
import re
from html import unescape
from urllib.parse import urlencode, urlsplit, parse_qs
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
import tempfile
import unittest

import bcrypt
import db
from app import app
from db import init_db, create_user


SOURCE_DIR = Path(__file__).resolve().parent


class BlogTest(unittest.TestCase):
    def setUp(self):
        self.previous_directory = os.getcwd()
        self.temp_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_directory.cleanup)
        self.addCleanup(os.chdir, self.previous_directory)
        os.chdir(self.temp_directory.name)
        init_db()
        app.config["TESTING"] = True
        self.client = app.test_client()

    def post(self, path, data=None):
        self.client.get("/login")
        with self.client.session_transaction() as sess:
            token = sess.get("csrf_token", "missing-before-p0")
        return self.client.post(path, data={**(data or {}), "csrf_token": token})

    def row(self, sql, params=()):
        with sqlite3.connect("blog.db") as conn:
            return conn.execute(sql, params).fetchone()

    def seed_user(self):
        with sqlite3.connect("blog.db") as conn:
            return conn.execute(
                "INSERT INTO user(username,password,create_time) VALUES (?,?,CURRENT_TIMESTAMP)",
                ("existing_user", bcrypt.hashpw(b"test-password", bcrypt.gensalt()))
            ).lastrowid

    def sign_in(self, username="existing_user"):
        return self.post("/login", data={
            "username": username, "password": "test-password",
        })

    def test_register_then_login(self):
        response = self.post("/register", data={
            "username": "new_user", "password": "test-password",
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(self.row("SELECT create_time FROM user WHERE username=?", ("new_user",))[0])
        self.assertEqual(self.sign_in("new_user").status_code, 302)
        with self.client.session_transaction() as session:
            self.assertEqual(session["username"], "new_user")

    def test_duplicate_username_still_rejected(self):
        self.seed_user()
        response = self.post("/register", data={
            "username": "existing_user", "password": "test-password",
        })
        self.assertIn("用户名已存在", response.get_data(as_text=True))
        self.assertEqual(self.row("SELECT COUNT(*) FROM user")[0], 1)

    def test_non_duplicate_constraint_is_not_reported_as_duplicate(self):
        with sqlite3.connect("blog.db") as conn:
            conn.execute("""CREATE TRIGGER test_constraint BEFORE INSERT ON user
                BEGIN SELECT RAISE(ABORT, 'test constraint'); END""")
        with self.assertLogs(app.logger, level="ERROR"):
            response = self.post("/register", data={
                "username": "new_user", "password": "test-password",
            })
        self.assertIn("注册失败", response.get_data(as_text=True))
        self.assertNotIn("用户名已存在", response.get_data(as_text=True))

    def test_existing_text_hash_can_login(self):
        ok, _ = create_user("old_user", "test-password")
        self.assertTrue(ok)
        self.assertEqual(self.sign_in("old_user").status_code, 302)
        with self.client.session_transaction() as session:
            self.assertEqual(session["username"], "old_user")

    def test_publish_sets_creation_time(self):
        self.seed_user()
        self.assertEqual(self.sign_in().status_code, 302)
        response = self.post("/article/new", data={"title": "test post", "content": "body"})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(self.row("SELECT create_time FROM article WHERE title=?", ("test post",))[0])

    def test_comment_sets_creation_time(self):
        user_id = self.seed_user()
        with sqlite3.connect("blog.db") as conn:
            article_id = conn.execute(
                "INSERT INTO article(title,content,user_id,create_time) VALUES (?,?,?,CURRENT_TIMESTAMP)",
                ("seed", "body", user_id)
            ).lastrowid
        self.assertEqual(self.sign_in().status_code, 302)
        response = self.post(f"/article/{article_id}", data={"content": "test comment"})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.row("SELECT create_time FROM comment WHERE article_id=?", (article_id,))[0])
        self.assertIn("test comment", response.get_data(as_text=True))


    def test_csrf_required_for_registration_and_login(self):
        self.assertEqual(self.client.post("/register", data={"username": "new", "password": "long-password"}).status_code, 403)
        self.assertEqual(self.client.post("/login", data={"username": "new", "password": "long-password", "csrf_token": "wrong"}).status_code, 403)
        self.assertEqual(self.row("SELECT COUNT(*) FROM user")[0], 0)
        self.assertIn('name="csrf_token"', self.client.get("/register").get_data(as_text=True))

    def test_csrf_protects_logged_in_actions_and_logout(self):
        self.seed_user()
        self.assertEqual(self.sign_in().status_code, 302)
        self.assertEqual(self.client.post("/article/new", data={"title": "x", "content": "x"}).status_code, 403)
        self.assertEqual(self.client.post("/article/1", data={"content": "x"}).status_code, 403)
        self.assertEqual(self.client.post("/article/delete/1", data={}).status_code, 403)
        self.assertEqual(self.client.get("/logout").status_code, 405)
        self.assertEqual(self.client.post("/logout", data={"csrf_token": "invalid"}).status_code, 403)
        self.assertIn('name="csrf_token"', self.client.get("/article/new").get_data(as_text=True))
        self.assertEqual(self.post("/logout").status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertNotIn("user_id", sess)

    def test_login_rotates_csrf_token_and_sets_cookie_security(self):
        self.seed_user()
        self.client.get("/login")
        with self.client.session_transaction() as sess:
            old_token = sess.get("csrf_token")
        response = self.sign_in()
        self.assertEqual(response.status_code, 302)
        self.assertIsNotNone(old_token)
        self.client.get("/")
        with self.client.session_transaction() as sess:
            self.assertNotEqual(old_token, sess.get("csrf_token"))
        cookie = response.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertNotEqual(app.secret_key, "blog_secret_key_2026")

    def test_login_rate_limit(self):
        self.seed_user()
        for _ in range(10):
            response = self.post("/login", {"username": "existing_user", "password": "wrong-password"})
            self.assertEqual(response.status_code, 401)
        blocked = self.sign_in()
        self.assertEqual(blocked.status_code, 429)
        self.assertGreater(int(blocked.headers["Retry-After"]), 0)
        with self.client.session_transaction() as sess:
            token = sess["csrf_token"]
        response = self.client.post("/login", data={
            "username": "existing_user", "password": "test-password", "csrf_token": token,
        }, headers={"X-Forwarded-For": "192.0.2.20"})
        self.assertEqual(response.status_code, 429)
        with sqlite3.connect("blog.db") as conn:
            conn.execute("UPDATE login_attempt SET window_start=?", (int(time.time()) - 301,))
        self.assertEqual(self.sign_in().status_code, 302)

    def test_login_missing_and_wrong_credentials_are_rejected(self):
        self.seed_user()
        for data in ({}, {"username":"existing_user", "password":"wrong"}, {"username":"unknown", "password":"wrong"}):
            with self.subTest(data=data):
                response = self.post("/login", data)
                self.assertEqual(response.status_code, 401)
                self.assertIn("账号或密码错误", response.get_data(as_text=True))
                with self.client.session_transaction() as sess:
                    self.assertNotIn("user_id", sess)

    def test_registration_rejects_invalid_inputs(self):
        invalid = ({}, {"username":"   ", "password":"long-password"},
                   {"username":"a"*51, "password":"long-password"},
                   {"username":"new_user", "password":"short"},
                   {"username":"new_user", "password":"密码"*13})
        for data in invalid:
            with self.subTest(data=data):
                self.assertEqual(self.post("/register", data).status_code, 400)
        self.assertEqual(self.row("SELECT COUNT(*) FROM user")[0], 0)

    def test_article_and_comment_validation(self):
        self.seed_user()
        self.assertEqual(self.sign_in().status_code, 302)
        for data in ({}, {"title":" ", "content":"hello"}, {"title":"x"*121, "content":"body"}, {"title":"ok","content":" "}):
            with self.subTest(data=data):
                self.assertEqual(self.post("/article/new", data).status_code, 400)
        self.assertEqual(self.row("SELECT COUNT(*) FROM article")[0], 0)
        self.assertEqual(self.post("/article/new", {"title":"valid", "content":"body"}).status_code, 302)
        article_id = self.row("SELECT id FROM article")[0]
        self.assertEqual(self.client.get("/article/99999").status_code, 404)
        self.assertEqual(self.post("/article/99999", {"content":"orphan"}).status_code, 404)
        self.assertEqual(self.post(f"/article/{article_id}", {"content":" "}).status_code, 400)
        self.assertEqual(self.post(f"/article/{article_id}", {"content":"x"*2001}).status_code, 400)
        self.assertEqual(self.row("SELECT COUNT(*) FROM comment")[0], 0)

    def test_article_owner_only_and_comments_cascade(self):
        self.seed_user()
        self.sign_in()
        self.post("/article/new", {"title":"post", "content":"body"})
        article_id = self.row("SELECT id FROM article")[0]
        self.post(f"/article/{article_id}", {"content":"comment"})
        self.post("/logout")
        create_user("other_user", "test-password")
        self.sign_in("other_user")
        self.assertEqual(self.post(f"/article/delete/{article_id}").status_code, 403)
        self.assertEqual(self.row("SELECT COUNT(*) FROM article")[0], 1)
        self.post("/logout")
        self.sign_in()
        self.assertEqual(self.post(f"/article/delete/{article_id}").status_code, 302)
        self.assertEqual(self.row("SELECT COUNT(*) FROM article")[0], 0)
        self.assertEqual(self.row("SELECT COUNT(*) FROM comment")[0], 0)

    def test_jinja_escapes_user_content(self):
        self.seed_user()
        self.sign_in()
        self.post("/article/new", {"title":"post", "content":"<script>alert(1)</script>"})
        article_id = self.row("SELECT id FROM article")[0]
        html = self.client.get(f"/article/{article_id}").get_data(as_text=True)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)

    def test_invalid_page_numbers_are_clamped(self):
        for page in ("0", "-2", "999999999999999999999999999999"):
            with self.subTest(page=page):
                response = self.client.get("/?page=" + page)
                self.assertEqual(response.status_code, 200)
                self.assertIn("第1页", response.get_data(as_text=True))


    def test_old_database_init_keeps_accounts_and_articles(self):
        uid = self.seed_user()
        with sqlite3.connect("blog.db") as conn:
            conn.execute("DROP TABLE login_attempt")
            conn.execute(
                "INSERT INTO article(title,content,user_id,create_time) VALUES (?,?,?,CURRENT_TIMESTAMP)",
                ("existing", "keep me", uid),
            )
        init_db()
        self.assertEqual(self.row("SELECT COUNT(*) FROM user")[0], 1)
        self.assertEqual(self.row("SELECT content FROM article")[0], "keep me")
        self.assertEqual(self.sign_in().status_code, 302)

    def test_database_script_does_not_create_default_accounts(self):
        script = SOURCE_DIR / "db.py"
        subprocess.run([sys.executable, str(script)], check=True, capture_output=True)
        self.assertEqual(self.row("SELECT COUNT(*) FROM user")[0], 0)
        self.assertEqual(self.row("SELECT COUNT(*) FROM article")[0], 0)

    def test_out_of_range_article_id(self):
        self.seed_user()
        self.sign_in()
        for article_id in (0, 999999999999999999999999999999):
            self.assertEqual(self.client.get(f"/article/{article_id}").status_code, 404)
            self.assertEqual(self.post(f"/article/{article_id}", {"content":"x"}).status_code, 404)
            self.assertEqual(self.post(f"/article/delete/{article_id}").status_code, 404)

    def test_csrf_token_from_other_session_is_rejected(self):
        self.client.get("/register")
        with self.client.session_transaction() as sess:
            token = sess["csrf_token"]
        other = app.test_client()
        other.get("/register")
        response = other.post("/register", data={
            "username": "x", "password": "long-password", "csrf_token": token,
        })
        self.assertEqual(response.status_code, 403)


    def test_category_create_default_and_validation(self):
        self.seed_user()
        self.sign_in()
        response = self.post("/article/new", {"title":"python", "content":"hello", "category":" 技术 "})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.row("SELECT category FROM article WHERE title='python'")[0], "技术")
        self.post("/article/new", {"title":"default", "content":"body"})
        self.assertEqual(self.row("SELECT category FROM article WHERE title='default'")[0], "未分类")
        self.assertEqual(self.post("/article/new", {"title":"bad", "content":"body", "category":"a"*31}).status_code, 400)
        self.assertEqual(self.row("SELECT COUNT(*) FROM article")[0], 2)

    def test_edit_preserves_author_timestamp_and_comments(self):
        uid = self.seed_user()
        self.sign_in()
        self.post("/article/new", {"title":"before-edit", "content":"original", "category":"随笔"})
        aid, created = self.row("SELECT id, create_time FROM article")
        self.post(f"/article/{aid}", {"content":"existing-comment"})
        form = self.client.get(f"/article/{aid}/edit")
        self.assertEqual(form.status_code, 200)
        self.assertIn("before-edit", form.get_data(as_text=True))
        self.assertIn("original", form.get_data(as_text=True))
        self.assertIn("随笔", form.get_data(as_text=True))
        self.assertIn('name="csrf_token"', form.get_data(as_text=True))
        self.assertEqual(self.post(f"/article/{aid}/edit", {"title":"after-edit","content":"updated","category":"技术"}).status_code, 302)
        self.assertEqual(self.row("SELECT title,content,category,user_id,create_time FROM article"),
                         ("after-edit","updated","技术",uid,created))
        self.assertEqual(self.row("SELECT COUNT(*) FROM article")[0], 1)
        self.assertEqual(self.row("SELECT content FROM comment")[0], "existing-comment")
        details = self.client.get(f"/article/{aid}").get_data(as_text=True)
        self.assertIn("after-edit", details)
        self.assertIn("技术", details)
        self.assertIn("existing-comment", details)

    def test_edit_validation_and_unauthorized_requests(self):
        uid = self.seed_user()
        self.sign_in()
        self.post("/article/new", {"title":"original-post", "content":"body"})
        aid = self.row("SELECT id FROM article")[0]
        path = f"/article/{aid}/edit"
        self.assertEqual(self.client.post(path, data={"title":"x","content":"y"}).status_code, 403)
        invalid = self.post(path, {"title":"   ","content":"kept text","category":"随笔"})
        self.assertEqual(invalid.status_code, 400)
        self.assertIn("kept text", invalid.get_data(as_text=True))
        self.assertEqual(self.row("SELECT title, user_id FROM article"), ("original-post",uid))
        self.assertEqual(self.client.get("/article/999999/edit").status_code, 404)
        self.post("/logout")
        self.assertEqual(self.client.get(path).status_code, 302)
        create_user("other_user","test-password")
        self.sign_in("other_user")
        self.assertEqual(self.client.get(path).status_code, 403)
        self.assertEqual(self.post(path, {"title":"hijacked","content":"bad","category":"技术"}).status_code, 403)
        self.assertEqual(self.row("SELECT title,user_id FROM article"), ("original-post",uid))
        self.assertNotIn("编辑文章", self.client.get(f"/article/{aid}").get_data(as_text=True))

    def test_combined_search_and_filter_paginate_matching_results(self):
        uid = self.seed_user()
        with sqlite3.connect("blog.db") as conn:
            for i in range(6):
                conn.execute("INSERT INTO article(title,content,user_id,category,create_time) VALUES (?,?,?,?,CURRENT_TIMESTAMP)",
                             (f"MATCH-{i}", "python tutorial",uid,"技术"))
            conn.execute("INSERT INTO article(title,content,user_id,category,create_time) VALUES (?,?,?,?,CURRENT_TIMESTAMP)",
                         ("WRONG-CATEGORY","python tutorial",uid,"生活"))
            conn.execute("INSERT INTO article(title,content,user_id,category,create_time) VALUES (?,?,?,?,CURRENT_TIMESTAMP)",
                         ("WRONG-KEYWORD","other",uid,"技术"))
        response = self.client.get("/?" + urlencode({"q":"python","category":"技术"}))
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("共 6 篇", html)
        self.assertNotIn("WRONG-CATEGORY", html)
        self.assertNotIn("WRONG-KEYWORD", html)
        self.assertEqual(len(re.findall(r"MATCH-[0-5]", html)), 5)
        next_url = unescape(re.search(r'href="([^"]+)">下一页',html).group(1))
        self.assertEqual(parse_qs(urlsplit(next_url).query), {"q":["python"],"category":["技术"],"page":["2"]})
        html2 = self.client.get(next_url).get_data(as_text=True)
        self.assertEqual(len(re.findall(r"MATCH-[0-5]",html2)), 1)
        self.assertIn("第2页", html2)
        self.assertNotIn("下一页", html2)
        self.assertIn("未找到符合条件的文章", self.client.get("/?q=not-a-match").get_data(as_text=True))

    def test_search_literal_wildcards_and_legacy_uncategorized(self):
        uid = self.seed_user()
        with sqlite3.connect("blog.db") as conn:
            values = [
                ("EXACT-RESULT", "100%_done!", uid, None),
                ("OTHER-RESULT","100XXdone!", uid, ""),
                ("TITLE-NEEDLE","not in body",uid,"技术"),
            ]
            for row in values:
                conn.execute("INSERT INTO article(title,content,user_id,category,create_time) VALUES (?,?,?,?,CURRENT_TIMESTAMP)",row)
        html = self.client.get("/?" + urlencode({"q":"100%_done!","category":"未分类"})).get_data(as_text=True)
        self.assertIn("EXACT-RESULT",html)
        self.assertNotIn("OTHER-RESULT",html)
        self.assertIn("TITLE-NEEDLE",self.client.get("/?q=TITLE-NEEDLE").get_data(as_text=True))
        html = self.client.get("/?" + urlencode({"category":"未分类"})).get_data(as_text=True)
        self.assertIn("EXACT-RESULT",html)
        self.assertIn("OTHER-RESULT",html)
        self.assertNotIn("TITLE-NEEDLE",html)
        self.assertEqual(self.client.get("/?q="+"x"*101).status_code,400)
        inject = self.client.get("/?" + urlencode({"q":"x' OR 1=1 --"})).get_data(as_text=True)
        self.assertIn("未找到符合条件的文章",inject)


    def test_draft_is_private_on_all_public_surfaces(self):
        uid = self.seed_user()
        self.sign_in()
        response = self.post("/article/new", {"title":"PRIVATE-DRFT","content":"SECRET-BODY","category":"PRIVATE-CATEGORY","action":"draft"})
        self.assertEqual(response.status_code, 302)
        aid, state = self.row("SELECT id,status FROM article WHERE title='PRIVATE-DRFT'")
        self.assertEqual(state, "draft")
        self.assertEqual(self.client.get(f"/article/{aid}").status_code, 404)
        self.assertEqual(self.post(f"/article/{aid}", {"content":"no comments"}).status_code, 404)
        self.assertEqual(self.row("SELECT COUNT(*) FROM comment")[0],0)
        # 搜索栏会回显查询者自己输入的词，但结果必须为零，且不能出现草稿详情链接。
        for path in ("/", f"/user/{uid}"):
            html = self.client.get(path).get_data(as_text=True)
            for private in ("PRIVATE-DRFT","SECRET-BODY","PRIVATE-CATEGORY"):
                self.assertNotIn(private,html)
        for query in ("PRIVATE-DRFT","SECRET-BODY"):
            html = self.client.get("/?" + urlencode({"q": query})).get_data(as_text=True)
            self.assertIn("共 0 篇",html)
            self.assertIn("未找到符合条件的文章",html)
            self.assertNotIn(f'href="/article/{aid}"',html)
            self.assertNotIn("PRIVATE-CATEGORY",html)
        html = self.client.get("/?" + urlencode({"category":"PRIVATE-CATEGORY"})).get_data(as_text=True)
        self.assertIn("共 0 篇",html)
        self.assertNotIn("PRIVATE-DRFT",html)
        self.assertIn("PRIVATE-DRFT",self.client.get("/my/articles?status=draft").get_data(as_text=True))
        self.post("/logout")
        self.assertEqual(self.client.get("/my/articles").status_code,302)
        self.assertEqual(self.client.get(f"/article/{aid}").status_code,404)

    def test_incomplete_draft_edit_publish_and_no_unpublish(self):
        uid = self.seed_user()
        self.sign_in()
        self.assertEqual(self.post("/article/new", {"title":"","content":"","action":"draft"}).status_code,302)
        aid = self.row("SELECT id FROM article")[0]
        edit = f"/article/{aid}/edit"
        self.assertIn("草稿",self.client.get(edit).get_data(as_text=True))
        self.assertEqual(self.post(edit, {"title":"Working draft","content":"","category":"技术","action":"draft"}).status_code,302)
        self.assertEqual(self.row("SELECT status,title FROM article"),("draft","Working draft"))
        self.assertEqual(self.post(edit, {"title":"Working draft","content":"","category":"技术","action":"publish"}).status_code,400)
        self.assertEqual(self.row("SELECT status FROM article")[0],"draft")
        with sqlite3.connect("blog.db") as conn:
            conn.execute("UPDATE article SET create_time='2000-01-01 00:00:00' WHERE id=?",(aid,))
        self.assertEqual(self.post(edit, {"title":"Finished article","content":"ready","category":"技术","action":"publish"}).status_code,302)
        row = self.row("SELECT status,title,user_id,create_time FROM article")
        self.assertEqual(row[:3],("published","Finished article",uid))
        self.assertNotEqual(row[3],"2000-01-01 00:00:00")
        self.assertIn("Finished article",self.client.get(f"/user/{uid}").get_data(as_text=True))
        self.assertEqual(self.client.get(f"/article/{aid}").status_code,200)
        self.assertEqual(self.post(edit, {"title":"hide it","content":"x","action":"draft"}).status_code,400)
        self.assertEqual(self.row("SELECT status,title FROM article"),("published","Finished article"))

    def test_draft_ownership_and_delete_protected(self):
        uid = self.seed_user()
        self.sign_in()
        self.post("/article/new", {"title":"OWNER-DRAFT","content":"private","action":"draft"})
        aid = self.row("SELECT id FROM article")[0]
        edit, delete = f"/article/{aid}/edit", f"/article/delete/{aid}"
        self.assertEqual(self.client.post(delete,data={}).status_code,403)
        self.post("/logout")
        create_user("other_user","test-password")
        self.sign_in("other_user")
        self.assertNotIn("OWNER-DRAFT",self.client.get("/my/articles").get_data(as_text=True))
        self.assertEqual(self.client.get(edit).status_code,404)
        self.assertEqual(self.post(edit, {"title":"hacked","content":"x","action":"publish"}).status_code,404)
        self.assertEqual(self.post(delete).status_code,404)
        self.assertEqual(self.row("SELECT title,status,user_id FROM article"),("OWNER-DRAFT","draft",uid))
        self.post("/logout")
        self.sign_in()
        self.assertEqual(self.post(delete).status_code,302)
        self.assertEqual(self.row("SELECT COUNT(*) FROM article")[0],0)

    def test_profile_and_dashboard_are_paginated_and_isolated(self):
        uid = self.seed_user()
        create_user("other_user","test-password")
        other = self.row("SELECT id FROM user WHERE username='other_user'")[0]
        with sqlite3.connect("blog.db") as conn:
            for i in range(6):
                for state in ("published","draft"):
                    conn.execute("INSERT INTO article(title,content,user_id,category,create_time,status) VALUES (?,?,?,?,CURRENT_TIMESTAMP,?)",
                                 (f"{state.upper()}-{i}","body",uid,"技术",state))
            conn.execute("INSERT INTO article(title,content,user_id,create_time,status) VALUES (?,?,?,CURRENT_TIMESTAMP,?)",("OTHER-POST","body",other,"published"))
        res = self.client.get(f"/user/{uid}")
        self.assertEqual(res.status_code,200)
        html = res.get_data(as_text=True)
        self.assertEqual(len(re.findall(r"PUBLISHED-[0-5]",html)),5)
        self.assertNotIn("DRAFT-",html)
        self.assertNotIn("OTHER-POST",html)
        self.assertIn("共 6 篇",html)
        self.assertEqual(len(re.findall(r"PUBLISHED-[0-5]",self.client.get(f"/user/{uid}?page=2").get_data(as_text=True))),1)
        self.assertEqual(self.client.get("/user/999999").status_code,404)
        self.sign_in()
        dashboard = self.client.get("/my/articles?status=draft").get_data(as_text=True)
        self.assertEqual(len(re.findall(r"DRAFT-[0-5]",dashboard)),5)
        self.assertNotIn("PUBLISHED-",dashboard)
        self.assertNotIn("OTHER-POST",dashboard)
        next_url = unescape(re.search(r'href="([^"]+)">下一页',dashboard).group(1))
        self.assertEqual(parse_qs(urlsplit(next_url).query),{"status":["draft"],"page":["2"]})
        self.assertEqual(len(re.findall(r"DRAFT-[0-5]",self.client.get(next_url).get_data(as_text=True))),1)
        self.assertEqual(self.client.get("/my/articles?status=invalid").status_code,400)

    def test_legacy_article_migration_preserves_history(self):
        uid = self.seed_user()
        with sqlite3.connect("blog.db") as conn:
            conn.execute("DROP TABLE comment")
            conn.execute("DROP TABLE article")
            conn.execute("""CREATE TABLE article (
                id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, content TEXT NOT NULL,
                user_id INTEGER NOT NULL, category TEXT DEFAULT '未分类', view_count INTEGER DEFAULT 0,
                create_time TEXT NOT NULL, FOREIGN KEY(user_id) REFERENCES user(id) ON DELETE CASCADE)""")
            conn.execute("""CREATE TABLE comment (
                id INTEGER PRIMARY KEY AUTOINCREMENT, article_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
                content TEXT NOT NULL, create_time TEXT NOT NULL,
                FOREIGN KEY(article_id) REFERENCES article(id) ON DELETE CASCADE,
                FOREIGN KEY(user_id) REFERENCES user(id) ON DELETE CASCADE)""")
            conn.execute("INSERT INTO article(id,title,content,user_id,category,create_time) VALUES (?,?,?,?,?,?)",
                         (42,"legacy title","legacy content",uid,"学习","2020-01-01 12:00:00"))
            conn.execute("INSERT INTO comment(article_id,user_id,content,create_time) VALUES (?,?,?,?)",
                         (42,uid,"legacy comment","2020-01-01 12:00:01"))
        init_db()
        init_db()
        self.assertEqual(self.row("SELECT id,title,content,status,create_time FROM article"),
                         (42,"legacy title","legacy content","published","2020-01-01 12:00:00"))
        self.assertEqual(self.row("SELECT article_id,content FROM comment"),(42,"legacy comment"))
        self.assertIn("legacy title",self.client.get("/").get_data(as_text=True))
        self.assertEqual(self.client.get("/article/42").status_code,200)
        self.assertEqual(self.row("PRAGMA foreign_key_check"),None)

    def test_public_database_helpers_hide_drafts(self):
        uid = self.seed_user()
        self.sign_in()
        self.post("/article/new", {"title":"DRAFT-HELPER","content":"private","action":"draft"})
        aid = self.row("SELECT id FROM article")[0]
        self.assertIsNone(db.get_article_by_id(aid))
        self.assertEqual(db.get_articles_paged(),([],0))
        self.assertEqual(db.get_articles_by_user(uid),([],0))
        self.assertEqual(db.get_comments_by_article(aid),[])
        with self.assertRaises(ValueError):
            db.create_comment(aid, uid, "should not exist")
        self.assertEqual(self.row("SELECT COUNT(*) FROM comment")[0],0)


if __name__ == "__main__":
    unittest.main()

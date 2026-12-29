"""Regression tests for the SQLite write paths; never use the real database."""
import os
import sqlite3
import tempfile
import unittest

import bcrypt
from app import app
from db import init_db, create_user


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
        return self.client.post("/login", data={
            "username": username, "password": "test-password",
        })

    def test_register_then_login(self):
        response = self.client.post("/register", data={
            "username": "new_user", "password": "test-password",
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue(self.row("SELECT create_time FROM user WHERE username=?", ("new_user",))[0])
        self.assertEqual(self.sign_in("new_user").status_code, 302)
        with self.client.session_transaction() as session:
            self.assertEqual(session["username"], "new_user")

    def test_duplicate_username_still_rejected(self):
        self.seed_user()
        response = self.client.post("/register", data={
            "username": "existing_user", "password": "test-password",
        })
        self.assertIn("用户名已存在", response.get_data(as_text=True))
        self.assertEqual(self.row("SELECT COUNT(*) FROM user")[0], 1)

    def test_non_duplicate_constraint_is_not_reported_as_duplicate(self):
        with sqlite3.connect("blog.db") as conn:
            conn.execute("""CREATE TRIGGER test_constraint BEFORE INSERT ON user
                BEGIN SELECT RAISE(ABORT, 'test constraint'); END""")
        with self.assertLogs(app.logger, level="ERROR"):
            response = self.client.post("/register", data={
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
        response = self.client.post("/article/new", data={"title": "test post", "content": "body"})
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
        response = self.client.post(f"/article/{article_id}", data={"content": "test comment"})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.row("SELECT create_time FROM comment WHERE article_id=?", (article_id,))[0])
        self.assertIn("test comment", response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()

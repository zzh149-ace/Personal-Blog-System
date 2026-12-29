# 个人博客系统

基于 Flask 的个人博客学习项目，支持用户注册、登录、退出、文章发布与删除、分页浏览及评论。

## 技术栈

Python 3.9+、Flask、SQLite、bcrypt、Jinja2、Bootstrap。

## 功能

- 用户注册与登录：bcrypt 密码哈希、Flask Session。
- 文章发布、分页列表和评论，仅作者可以删除文章。
- P0 安全加固：CSRF 令牌保护所有写入表单；退出改为 POST；随机会话签名密钥、HttpOnly 和 SameSite Cookie；成功登录时更新会话。
- 表单后端校验：用户名 1–50 字符，注册密码至少 8 字符且 UTF-8 不超过 72 字节，标题 1–120 字、正文 1–20000 字、评论 1–2000 字。数据库约束和参数化 SQL 保持启用。
- 登录限流：每个请求来源地址 5 分钟内最多 10 次登录 POST，超限返回 429 和 Retry-After；计数存储在 SQLite 新增的 login_attempt 表。无论密码正确与否均消耗次数，不信任客户端自行传入的转发地址。

## 本地运行

建议使用 Python 3.9 或更新的版本，并在虚拟环境中安装依赖：

```shell
python -m pip install -r requirements.txt
python app.py
```

访问 http://127.0.0.1:5000 。首次运行自动建表；升级已有项目时自动建立限流表，不会清空现有账号、文章和评论。也可以运行 `python db.py` 仅初始化数据库，不会再插入示例账号。

本地默认随机生成会话密钥，重启服务后需要重新登录。部署时通过环境变量 `BLOG_SECRET_KEY` 注入稳定的高强度随机密钥（可以使用 `python -c "import secrets; print(secrets.token_hex(32))"` 生成），不要将实际值提交到 Git。仅在 HTTPS 服务中设置 `BLOG_HTTPS=1`，使会话 Cookie 只通过 HTTPS 发送。开发服务默认关闭调试、仅监听本机。

如旧数据库曾由旧版 `db.py` 创建示例账号，应在对外部署前审查并处理这些已知弱密码的账号；本次升级不会修改或删除用户数据。

## 自动化测试

```shell
python -m unittest -v
```

测试在独立临时数据库中运行，不会使用现有 blog.db。覆盖注册登录、旧账号兼容、文章与评论写入、CSRF、参数校验、限流、作者权限和分页。

## 适用范围

本项目是后端 CRUD 和基础 Web 安全学习项目，不代表完整的生产级安全方案。公开部署前还应配置生产 WSGI 服务、HTTPS、可信代理处理、监控及更全面的限流和账号安全机制。

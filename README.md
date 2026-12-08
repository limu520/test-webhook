# test-webhook

Sandbox repository used to exercise the pull-request security audit pipeline.

```bash
pip install -r requirements.txt
python app.py
```

Notes are stored in a local SQLite database (`APP_DB`, default `app.db`).

## 安全辅助

security.py 收口几处容易写错的实现：常量时间比较、CSPRNG 会话标识、
safe_load、目录越界校验、LIKE 通配符转义、出网地址校验、不走 shell 的外部命令。
调用方只传原始值，边界判断都在这里做。

    pip install -r requirements-dev.txt
    pytest -q test_security.py

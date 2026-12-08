# test-webhook

Sandbox repository used to exercise the pull-request security audit pipeline.

```bash
pip install -r requirements.txt
python app.py
```

Notes are stored in a local SQLite database (`APP_DB`, default `app.db`).

## Browse API

`GET /notes/browse?limit=20&after=0&q=term` and `GET /notes/browse/count?q=term`
return cursor paginated notes. Both require the `X-Api-Key` header matching the
`BROWSE_API_KEY` environment variable; requests are rejected with `401` when the
key is wrong and `503` when the server side key is unset.

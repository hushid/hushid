# Chat proxy

From a clone of this repository, `hushid-proxy` listens on `127.0.0.1:8078` unless `--listen` is set. On Windows, `localhost` listens on `127.0.0.1` and `::1`. It shields a chat request, forwards it to `--upstream`, and restores tokens in the response. A UTF-8 BOM at the start of that body is not forwarded. The chat path is `/v1/chat/completions` on that host. A path that already ends in `/v1/chat/completions` is kept. A path that ends in `/v1` gets `/chat/completions`. Any other path gets `/v1/chat/completions` appended. A query string stays. A fragment is dropped. The session header is `X-Hushid-Session`.

```text
cargo run -p hushid-proxy -- --upstream URL --vault-dir DIR
```

`--glossary FILE` is optional. `HUSHID_VAULT_DIR` and `HUSHID_GLOSSARY` are the same settings as environment variables.

One local session, from the workspace root:

```text
cargo run -p hushid-proxy -- --upstream http://127.0.0.1:8080 --vault-dir ./vault
```

```bash
curl -sS http://127.0.0.1:8078/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -H 'X-Hushid-Session: demo' \
  -H 'Authorization: Bearer YOUR_UPSTREAM_KEY' \
  -d '{"model":"local","messages":[{"role":"user","content":"Write ada@example.com about Tuesday."}]}'
```

A host with no path, including `http://127.0.0.1:8080`, is posted to `/v1/chat/completions` on that host and that port. `https://api.openai.com/v1` is a second example. That path ends in `/v1`, so the post is still `/v1/chat/completions`, and the port is 443 because the URL names none.

The status code is the upstream code. The reason is kept when it is non-empty, at most 80 bytes, and free of ASCII controls. Otherwise the proxy substitutes `OK`, `Bad Request`, `Not Found`, `Error`, or `Bad Gateway` for 200, 400, 404, 500, and 502, and `Error` for every other code, including 429. The content type is kept only when the upstream names a safe one.

The proxy forwards `Authorization` when the caller set it. It forwards no other caller header. It does not send X-Hushid-Session upstream.

The only path is `POST /v1/chat/completions`. The body is read up to 1 MiB. A redirect is not followed. The proxy does not forward the body until the request has been read.

| What happened | Response |
|---|---|
| No `X-Hushid-Session` | HTTP 400 `{"error":"missing session"}` |
| A session name the vault rejects, including one that would open another session's file on a case-insensitive volume | HTTP 400 `{"error":"bad session"}` |
| A bad header, a bad `Content-Length`, or a carriage return in `Authorization` | HTTP 400 `{"error":"headers"}` or `{"error":"length"}`. The process stays up. A line break in the upstream URL is HTTP 502 `{"error":"upstream"}` before the proxy opens a socket. The process stays up. |
| A bad chunk, or a body that is not UTF-8 | HTTP 400 `{"error":"body"}`. The process stays up. |
| The vault file cannot be read or written | HTTP 500 `{"error":"vault"}` |
| The upstream dial or write fails | HTTP 502 `{"error":"upstream"}` |
| The reply quotes `h1_secret` | HTTP 200. That mark stays, other tokens are restored, and the secret is not copied back. |
| The reply quotes a token minted with `Forget` | HTTP 200. That token stays, and a stored token in the same reply is restored. |
| The upstream names a content type | That type is kept. An event stream stays `text/event-stream`. A token split across two or more streamed `delta` content values for one choice, or across `function` argument fragments for one choice and one tool index, is restored. The `hushid` crate exposes that join as `StreamLanes`, and the proxy calls it. `reasoning`, `reasoning_content`, `thinking`, and `refusal` are restored the same way, and a content part is too. A string in a `content` array joins that choice. A string in a `reasoning` array joins reasoning, and a string in a `refusal` array joins refusal. A part object joins when its body is `text`, `content`, or `output_text`, and a `content` object does too. `thinking` joins with `reasoning` and `reasoning_content`. A `text` value inside `reasoning_details` joins across events for that choice, including when `reasoning_details` is an object, and a `summary` value joins with other summary values. Text does not finish a summary, a content token, or a tool argument. `delta.audio.transcript` joins for that choice and stays apart from content, reasoning, refusal, and tool arguments. A base64 `data` field stays as written. A different choice is its own stream, including when it reuses the tool index. A different tool index is its own stream. A fragment that omits the tool index continues the one tool call for that choice, including when the index is named on a later event. Two tool indexes on that choice stay apart. A fragment that omits the choice index belongs to the only choice in that reply, including a fragment that arrives before the choice is named. That includes content, reasoning, refusal, and tool arguments. When two choices are present, a fragment that omits the choice stays on its own. `StreamLanes::finish_restore` returns the one open lane. When more than one lane is still open it returns empty, and `finish_lanes` returns each lane with its choice. A newline or a carriage return between the choice index and the delta still selects that choice. An index after `delta` applies only to that object, including when the next choice is in the same chunk. A nested index is not the choice. A missing or unsafe type is `application/json`. |
| The upstream status is `429 Too Many Requests` | The same status line is returned. A token in that body is restored. |
| The reply contains an `h1_` token this vault did not mint | HTTP 502 `{"error":"restore"}`. The unrestored body is not forwarded. |

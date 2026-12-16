<p align="center">
  <img src="brand/ember.svg" alt="Hushid" width="420">
</p>

# Hushid

Send a chat request to a local proxy. The upstream receives a typed token instead of a direct identifier this crate recognized, such as an email or a payment card. Where the reply quotes that token, you see the original again.

Text no detector recognizes stays as written. A secret-shaped value becomes `h1_secret` and is not stored, so it does not come back.

## Send one chat request

`hushid-proxy` is not published to crates.io. Run it from a clone of this repository, at the workspace root. You need Rust 1.87 or newer.

```text
cargo run -p hushid-proxy -- --upstream http://127.0.0.1:8080 --vault-dir ./vault
```

The process listens on `127.0.0.1:8078` unless `--listen` is set. Replace `http://127.0.0.1:8080` with your OpenAI-compatible host. A host with no path, including `http://127.0.0.1:8080`, is posted to `/v1/chat/completions` on that host and that port. An upstream of `https://api.openai.com/v1` is also posted to `/v1/chat/completions`. The proxy accepts only `POST /v1/chat/completions`.

```bash
curl -sS http://127.0.0.1:8078/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -H 'X-Hushid-Session: demo' \
  -H 'Authorization: Bearer YOUR_UPSTREAM_KEY' \
  -d '{"model":"local","messages":[{"role":"user","content":"Write ada@example.com about Tuesday."}]}'
```

`Authorization` is optional when the upstream does not require it. The session name is letters, digits, `_`, or `-`, at most 64 characters. `--glossary FILE` is optional. `HUSHID_VAULT_DIR` and `HUSHID_GLOSSARY` are the same settings as environment variables.

## What that request did

You sent `Write ada@example.com about Tuesday.`

The upstream JSON keeps `Write`, `about`, and `Tuesday.` The address is a token that starts with `h1_email_`. The eight characters and the check character are new for this vault. Do not copy a token from this page and expect it to restore.

Where the reply quotes that token, the JSON you read has `ada@example.com` again. A reply that quotes `h1_secret` keeps that mark. A secret is not stored, and this page does not show one being restored.

Session `demo` is stored at `./vault/demo.vault`. On Unix the file mode is `0600`. Deleting that file drops tokens already issued. The next chat stores the address again, under a new token. A reply that quotes a token from the deleted file is not returned. The chat proxy page lists that failure as HTTP 502 `{"error":"restore"}`.

The proxy scans every JSON string in the body. It also scans object keys and numbers the detectors recognize. It forwards `Authorization` and does not store that header. It does not forward any other request header. `X-Hushid-Session` is not sent upstream.

Names stay as written unless you pass `--glossary glossary/popular-names.txt`. That file is not loaded on its own.

A streamed reply is restored too. Listen addresses, path joining, Windows `localhost`, and the error table are on the [chat proxy](https://hushid.github.io/hushid/getting-started/proxy.html) page.

Shape of the shielded user string, not a recorded body:

```text
Write h1_email_<8 chars><check> about Tuesday.
```

Shape of a non-streaming reply after restore, if the upstream quoted that token inside `choices[0].message.content`:

```json
{"choices":[{"message":{"role":"assistant","content":"Write ada@example.com about Tuesday."}}]}
```

## What a detector recognizes

Email, a phone number with separators, a payment card, a SIN next to a cue, a RAMQ number, a postal code next to a cue, a civic address, and a birth date next to a cue. Names match only when the host loads a glossary.

Cues and the shapes that stay unchanged are in [What matches](https://hushid.github.io/hushid/what-matches.html).

## What stays as written

A city, a diagnosis, an account number with no recognized shape, a person who is not in the loaded glossary, and text inside an image or a PDF. The optional `ner` feature is off unless the host turns it on, and `shield_text` does not use it.

## The same replacement in Rust

A host that is not a chat proxy calls `shield_text`, keeps the `Vault`, and later calls `Vault::restore_write`. That is the same replacement. The proxy runs `shield_json_strings` on the chat body and `restore_json_reply` on the model reply. For this email, both copy the original back.

`restore_write` fails if the text still contains `h1_secret`, a forgotten token, or an `h1_` token this vault did not mint. The proxy reply keeps `h1_secret` and a forgotten token, and it still fails on a token this vault did not mint.

```rust
use hushid::{shield_text, Glossary, Vault};

let mut vault = Vault::new();
let (shielded, _) =
    shield_text(&mut vault, &Glossary::empty(), "Write ada@example.com").unwrap();
let restored = vault.restore_write(&shielded).unwrap();
assert_eq!(restored, "Write ada@example.com");
```

## Add it to a crate

```toml
[dependencies]
hushid = "0.1"
```

Cargo selects the latest 0.1 release. Rust 1.87 or newer.

## MCP

From a clone of this repository, `hushid-mcp` reads MCP frames on stdin and writes frames on stdout. `shield` and `restore` each take `session` and `text`. `HUSHID_VAULT_DIR` is required. `HUSHID_GLOSSARY` is optional.

```text
HUSHID_VAULT_DIR=DIR cargo run -p hushid-proxy --bin hushid-mcp
```

Frame rules and tool errors are on the [MCP](https://hushid.github.io/hushid/getting-started/mcp.html) page.

## The rest of the contract

- [Replace and restore](https://hushid.github.io/hushid/getting-started/replace-and-restore.html) covers JSON numbers, `shield_text_with`, `Operator::Forget`, and masks.
- [Chat proxy](https://hushid.github.io/hushid/getting-started/proxy.html) covers listen addresses, path joining, streaming, and errors.
- [Vault](https://hushid.github.io/hushid/vault.html) covers the session file.
- [Host](https://hushid.github.io/hushid/host.html) covers tool-call judgment.
- [Install](https://hushid.github.io/hushid/getting-started/install.html) repeats the crate line above.

## Status

[![CI](https://github.com/hushid/hushid/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hushid/hushid/actions/workflows/ci.yml)
[![Security](https://github.com/hushid/hushid/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/hushid/hushid/actions/workflows/security.yml)
[![Coverage](https://github.com/hushid/hushid/actions/workflows/coverage.yml/badge.svg?branch=main)](https://github.com/hushid/hushid/actions/workflows/coverage.yml)
[![Release](https://img.shields.io/github/v/release/hushid/hushid?logo=github&sort=semver)](https://github.com/hushid/hushid/releases/latest)
[![crates.io](https://img.shields.io/crates/v/hushid)](https://crates.io/crates/hushid)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](./LICENSE)

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/hushid/hushid/badge)](https://securityscorecards.dev/viewer/?uri=github.com/hushid/hushid)
[![FOSSA Status](https://github.com/hushid/hushid/actions/workflows/fossa.yml/badge.svg?event=push)](https://github.com/hushid/hushid/actions/workflows/fossa.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16867/badge)](https://www.bestpractices.dev/projects/16867)
[![Docs](https://img.shields.io/badge/docs-hushid.github.io-blue)](https://hushid.github.io/hushid/)
[![docs.rs](https://img.shields.io/docsrs/hushid)](https://docs.rs/hushid)

## Security

Report a vulnerability through [GitHub security advisories](https://github.com/hushid/hushid/security/advisories/new). See [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).

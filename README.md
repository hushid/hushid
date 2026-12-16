<p align="center">
  <img src="brand/ember.svg" alt="Hushid" width="420">
</p>

# Hushid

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

Hushid replaces a direct identifier it recognizes, such as an email or a payment card, with a typed token. The original bytes stay in a session vault and are copied back only when that vault is asked to restore a token it issued. A value no detector recognizes is left unchanged.

The token looks like `h1_<kind>_<8 characters><check>`. A secret-shaped value becomes `h1_secret` and is not stored, so it cannot be restored.

## Add it to a crate

```toml
[dependencies]
hushid = "0.1"
```

Cargo selects the latest 0.1 release. Rust 1.87 or newer.

## Replace and restore

```rust
use hushid::{shield_text, Glossary, Vault};

let mut vault = Vault::new();
let (shielded, _) =
    shield_text(&mut vault, &Glossary::empty(), "Write ada@example.com").unwrap();
let restored = vault.restore_write(&shielded).unwrap();
assert_eq!(restored, "Write ada@example.com");
```

`Glossary::empty()` matches no names. A host that wants the optional name list passes the path `glossary/popular-names.txt` to `Glossary::load`. That file is not loaded on its own. A UTF-8 BOM at the start of a line is ignored.

`shield_text` writes tokens. When the whole text is a JSON object or array, it uses the JSON shield, so a recognized number becomes a quoted token and a later shield of that number reuses it. A JSON number of 13 to 19 digits that passes the card check is recognized without a nearby word, including in an array and beside another number. The same digits in prose, or in a JSON string, still need that word or separators. `shield_text_with` can write digit stand-ins or a same-kind stand-in instead. Those stand-ins restore to the original bytes as well. `Operator::Forget` writes a token and does not store the original. A local write of that token fails. A reply keeps the token and still restores a stored token. A mask is for a display or a log and is not restored. `shield_json_strings` stores tokens. `shield_json_strings_with` takes the same operators, including `Operator::Forget`.

## What a detector recognizes

Email, a phone number with separators, a payment card, a SIN next to a cue, a RAMQ number, a postal code next to a cue, a civic address, and a birth date next to a cue. Names match only when the host loads a glossary.

## What stays as written

A city, a diagnosis, an account number with no recognized shape, a person who is not in the loaded glossary, and text inside an image or a PDF. The optional `ner` feature is off unless the host turns it on, and `shield_text` does not use it.

## Chat proxy

From a clone of this repository, `hushid-proxy` listens on `127.0.0.1:8078` unless `--listen` is set. On Windows, `localhost` listens on `127.0.0.1` and `::1`. It shields a chat request, forwards it to `--upstream`, and restores tokens in the response. A UTF-8 BOM at the start of that body is not forwarded. The chat path is `/v1/chat/completions` on that host. A path that already ends in `/v1/chat/completions` is kept. A path that ends in `/v1` gets `/chat/completions`. Any other path gets `/v1/chat/completions` appended. A query string stays. A fragment is dropped. The reply keeps the upstream content type and the status reason. A secret in the request becomes `h1_secret` upstream. A reply that quotes that mark keeps the mark and still restores the other tokens. A reply that quotes a token minted with `Forget` keeps that token the same way. The secret is not stored, so it is not copied back. The session header is `X-Hushid-Session`. On a case-insensitive volume, a session name that would open another session's file is rejected.

```text
cargo run -p hushid-proxy -- --upstream URL --vault-dir DIR
```

`--glossary FILE` is optional. `HUSHID_VAULT_DIR` and `HUSHID_GLOSSARY` are the same settings as environment variables.

## MCP

From a clone of this repository, `hushid-mcp` reads MCP frames on stdin and writes frames on stdout. `shield` and `restore` each take `session` and `text`. `shield` uses `shield_text`, so a JSON object or array gets a quoted token for a recognized number. `restore` copies back tokens this vault issued. A JSON object or array comes back with a number as digits. It leaves `h1_secret` as the mark and keeps a token minted with `Forget`. `HUSHID_VAULT_DIR` is required. `HUSHID_GLOSSARY` is optional.

```text
HUSHID_VAULT_DIR=DIR cargo run -p hushid-proxy --bin hushid-mcp
```

## Security

Report a vulnerability through [GitHub security advisories](https://github.com/hushid/hushid/security/advisories/new). See [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).

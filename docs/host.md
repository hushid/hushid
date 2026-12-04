# Host

`shield_text` returns the rewritten text and an `AuditRecord`. The record counts each kind. It does not contain the original values, so a log can say how many emails were replaced without writing the addresses.

`shield_json_strings` walks string values in a JSON document, including a string that is itself JSON. It uses `Operator::Token` and stores a reversible value. A JSON number becomes a quoted token, and a later shield of that number reuses it. A JSON number of 13 to 19 digits that passes the card check is that number, including when another number is present and when the number sits in an array. The same digits in a JSON string still need a cue or separators. `Operator::Digits` and `Operator::Surrogate` keep that one number token too. A token stored for the same digits as a string is not reused. `shield_text` and `Session::shield_message` use that JSON shield when the whole message is a JSON object or array. Prose stays on the text shield. `shield_json_strings_with` accepts an operator. `Operator::Forget` writes `h1_<kind>_` and does not store the original, including a recognized phone, card, or SIN written as a JSON number. A second call mints another token. Two copies in one call share one token. `restore_json_write` of that token fails. A reply keeps it. The chat proxy stays on `shield_json_strings`. A key that names an API-key assignment is replaced with `h1_secret` and is not stored. A number or a key that no detector recognizes stays as it is. `restore_json_write` fails when an `h1_` token is still unresolved. `restore_json_reply` is what the chat proxy uses for a model reply: issued tokens come back, `h1_secret` stays the mark, and a forgotten token stays in the text. The chat proxy joins event-stream `delta` content values and `function` argument fragments before that call, so a token split across those values is restored, including a split across more than two events. `reasoning`, `reasoning_content`, `thinking`, and `refusal` are joined the same way, and a content part is too. A string in a `content` array joins that choice. A string in a `reasoning` array joins reasoning, and a string in a `refusal` array joins refusal. A part object joins when its body is `text`, `content`, or `output_text`, and a `content` object does too. `thinking` joins with `reasoning` and `reasoning_content`. A `text` value inside `reasoning_details` is its own join, including when `reasoning_details` is an object, and a `summary` value is another. Those do not finish a content token or a tool argument. `delta.audio.transcript` joins for that choice and stays apart from content, reasoning, refusal, and tool arguments. A base64 `data` field stays as written. `HeldStream` has no choice or tool index, so two chunks are always one lane. A host that still has the choice uses `StreamLanes`. The hold that waits for a second choice does not apply to `HeldStream`. `StreamLanes::push_restore` takes one fragment at a time and returns the text to append. A fragment that is still the start of a token returns empty. `StreamLanes::finish_restore` returns the one open lane. When more than one lane is open it returns empty and leaves them, and `StreamLanes::finish_lanes` returns each lane with its field and choice. `StreamLanes::reassemble` returns one string per fragment for a caller that still has every piece. The proxy calls `reassemble`. Content for one choice index is one stream. A fragment that omits the choice belongs to the only choice in the reply, including when that choice is named later. When two choices are present, a fragment that omits the choice stays on its own. Each `tool_calls` index is another, so a different choice or a different tool's arguments do not break the token. A fragment that omits the tool index continues the one tool call for that choice. Two tool indexes on that choice stay apart. A token this vault did not mint still fails. The MCP `restore` tool uses that JSON reply when the text is a JSON object or array, so a number token becomes digits again. Other text uses `restore_reply`. The MCP `shield` tool uses `shield_text`.

`judge` decides what a finished tool call may do with those tokens.

| Call | Result |
|---|---|
| A local read | Runs. The arguments stay as they are. |
| A display | Runs after `restore_display`. |
| A local write, such as `write_file` | Runs with the original bytes. The token is not what the tool should write. |
| A local write that still contains `h1_secret`, a forgotten token, or an `h1_` token this vault did not mint | Rejected. |
| A shell, or a call that leaves the machine | Refused when the arguments contain `h1_`, including a hex spelling of that prefix. |
| A tool name this crate does not list | Treated as leaving the machine. |
| An MCP call | Treated as leaving the machine. |

```rust
use hushid::{judge, shield_text, Glossary, Judgment, Sink, Vault};

let mut vault = Vault::new();
let (token, _) = shield_text(&mut vault, &Glossary::empty(), "a@b.co").unwrap();
let judgment = judge(&vault, "write_file", &token, false);
assert!(matches!(
    judgment,
    Judgment::RestoreAndRun {
        sink: Sink::LocalWrite,
        ref restored,
    } if restored == "a@b.co"
));
```

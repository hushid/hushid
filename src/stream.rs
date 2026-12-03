use crate::sink::{judge, Judgment};
use crate::token::{
    is_hold_symbol, parse_token_at, secret_mark_at, Kind, PAYLOAD_LEN, SECRET_MARK,
};
use crate::vault::Vault;
use std::sync::LazyLock;

/// Holds a suffix that can still grow into an `h1_` token.
///
/// A trailing `h` or `h1` is held too, so a token split across chunks
/// stays in one piece. `finish` releases whatever is left, complete or not.
#[derive(Clone, Debug, Default)]
pub struct HeldStream {
    buf: String,
}

impl HeldStream {
    pub fn new() -> Self {
        Self { buf: String::new() }
    }

    pub fn push(&mut self, chunk: &str) -> String {
        self.buf.push_str(chunk);
        let hold = hold_len(&self.buf);
        let split = self.buf.len() - hold;
        debug_assert!(self.buf.is_char_boundary(split));
        let emit = self.buf[..split].to_string();
        self.buf.drain(..split);
        emit
    }

    pub fn finish(&mut self) -> String {
        std::mem::take(&mut self.buf)
    }

    pub fn push_restore(&mut self, chunk: &str, vault: &Vault) -> String {
        let stable = self.push(chunk);
        vault.restore_display(&stable)
    }

    pub fn finish_restore(&mut self, vault: &Vault) -> String {
        let tail = self.finish();
        vault.restore_display(&tail)
    }
}

/// Tool-argument deltas stay buffered until the host calls [`ArgumentBuffer::judge`].
#[derive(Clone, Debug, Default)]
pub struct ArgumentBuffer {
    text: String,
}

impl ArgumentBuffer {
    pub fn new() -> Self {
        Self {
            text: String::new(),
        }
    }

    pub fn push(&mut self, delta: &str) {
        self.text.push_str(delta);
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn judge(&self, name: &str, mcp: bool, vault: &Vault) -> Judgment {
        judge(vault, name, &self.text, mcp)
    }
}

fn hold_len(text: &str) -> usize {
    // A finished token can end in `H` or `H1`. Those bytes also start `h1_`.
    // Consume the finished span first. Holding that tail emits the token
    // without its check character, so restore cannot put the bytes back.
    let mut index = 0;
    while index < text.len() {
        if let Some(end) = secret_mark_at(text, index) {
            index = end;
            continue;
        }
        if let Some(parsed) = parse_token_at(text, index) {
            index = parsed.end;
            continue;
        }
        if is_incomplete_prefix(&text[index..]) {
            return text.len() - index;
        }
        let Some(ch) = text[index..].chars().next() else {
            break;
        };
        index += ch.len_utf8();
    }
    0
}

fn is_incomplete_prefix(suffix: &str) -> bool {
    // Only the first token's worth of bytes can still be incomplete.
    // Lowercasing the whole suffix at every byte makes one large chunk
    // quadratic. A longer body is not this prefix.
    let mut end = peek_limit().min(suffix.len());
    while end > 0 && !suffix.is_char_boundary(end) {
        end -= 1;
    }
    let lower = suffix[..end].to_ascii_lowercase();
    if lower == SECRET_MARK {
        return false;
    }
    if SECRET_MARK.starts_with(&lower) {
        return true;
    }
    for head in HEADS.iter() {
        if head.starts_with(&lower) && lower.len() < head.len() {
            return true;
        }
        if let Some(rest) = lower.strip_prefix(head.as_str()) {
            return rest.len() < PAYLOAD_LEN + 1 && rest.bytes().all(is_hold_symbol);
        }
    }
    false
}

fn peek_limit() -> usize {
    let longest_head = HEADS.iter().map(String::len).max().unwrap_or(0);
    longest_head.max(SECRET_MARK.len()) + PAYLOAD_LEN + 1 + 1
}

static HEADS: LazyLock<Vec<String>> = LazyLock::new(|| {
    [
        Kind::Email,
        Kind::Phone,
        Kind::Card,
        Kind::Sin,
        Kind::Ramq,
        Kind::Postal,
        Kind::Address,
        Kind::Birth,
        Kind::Glossary,
    ]
    .into_iter()
    .map(|kind| format!("h1_{}_", kind.as_str()))
    .collect()
});

/// Which streamed string a fragment belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamField {
    Content,
    Reasoning,
    Refusal,
    Arguments,
}

/// One open lane, restored on its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlushedLane {
    pub field: StreamField,
    pub choice: Option<u64>,
    pub tool: Option<u64>,
    pub text: String,
}

/// One already-decoded stream fragment.
///
/// `choice` and `tool` are the indexes that fragment named. A missing
/// choice stays missing here. [`StreamLanes`] decides when a tool-only
/// fragment continues an earlier choice.
#[derive(Clone, Copy, Debug)]
pub struct StreamDelta<'a> {
    pub field: StreamField,
    pub choice: Option<u64>,
    pub tool: Option<u64>,
    pub text: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LaneKey {
    field: StreamField,
    choice: Option<u64>,
    tool: Option<u64>,
}

/// Joins streamed fragments that belong to one choice, and to one tool
/// call when the fragment is arguments.
///
/// Content, reasoning, and refusal are separate. A fragment that omits
/// the choice belongs to the only choice in the reply, including when
/// that choice is named on a later fragment. Two choices leave the
/// fragment on its own. A newline in the original event is the caller's
/// problem: pass the choice that belonged to the fragment.
///
/// [`StreamLanes::push_restore`] is for a live display. It returns text
/// to append. A hold returns empty, and the chunk that finishes a token
/// returns the restored value. [`StreamLanes::reassemble`] is for a
/// caller that still has every fragment. A fragment that does not
/// continue a token stays in its own string. One fragment is returned
/// unchanged. The vault file format is not involved.
#[derive(Clone, Debug, Default)]
pub struct StreamLanes {
    seen: Vec<(StreamField, Option<u64>, Option<u64>)>,
    holds: Vec<(LaneKey, String)>,
}

impl StreamLanes {
    pub fn new() -> Self {
        Self::default()
    }

    /// Text to append. A hold returns empty. The chunk that finishes a
    /// token returns the restored value. A chunk that does not continue
    /// returns the released hold plus that chunk.
    pub fn push_restore(&mut self, delta: StreamDelta<'_>, vault: &Vault) -> String {
        let before = sole_choice(&self.seen);
        self.seen.push((delta.field, delta.choice, delta.tool));
        let after = sole_choice(&self.seen);
        if let (None, Some(choice)) = (before, after) {
            for (key, _) in &mut self.holds {
                if key.choice.is_none() {
                    key.choice = Some(choice);
                }
            }
            coalesce_holds(&mut self.holds);
        }
        retarget_argument_holds(&mut self.holds, &self.seen);
        let key = lane_key(&self.seen, self.seen.len() - 1);
        let pending = take_pending(&mut self.holds, key);
        let next = delta.text;
        if pending.is_empty() {
            let (piece, hold) = fresh_restore(next, vault);
            if !hold.is_empty() {
                set_pending(&mut self.holds, key, hold);
            }
            return piece;
        }
        if join_completes_token(&pending, next, vault) {
            let (piece, hold) = fresh_restore(&format!("{pending}{next}"), vault);
            if !hold.is_empty() {
                set_pending(&mut self.holds, key, hold);
            }
            return piece;
        }
        if join_extends_prefix(&pending, next) {
            set_pending(&mut self.holds, key, format!("{pending}{next}"));
            return String::new();
        }
        let mut out = vault.restore_display(&pending);
        let (piece, hold) = fresh_restore(next, vault);
        if !hold.is_empty() {
            set_pending(&mut self.holds, key, hold);
        }
        out.push_str(&piece);
        out
    }

    /// Restores the one open lane.
    ///
    /// When more than one lane is open this returns empty and leaves them.
    /// [`StreamLanes::finish_lanes`] returns each lane with its choice.
    pub fn finish_restore(&mut self, vault: &Vault) -> String {
        let open = self
            .holds
            .iter()
            .filter(|(_, pending)| !pending.is_empty())
            .count();
        if open > 1 {
            return String::new();
        }
        self.finish_lanes(vault)
            .into_iter()
            .next()
            .map(|lane| lane.text)
            .unwrap_or_default()
    }

    /// Restores every open lane. Two choices are not concatenated.
    pub fn finish_lanes(&mut self, vault: &Vault) -> Vec<FlushedLane> {
        let mut out = Vec::new();
        for (key, pending) in &mut self.holds {
            if pending.is_empty() {
                continue;
            }
            out.push(FlushedLane {
                field: key.field,
                choice: key.choice,
                tool: key.tool,
                text: vault.restore_display(pending),
            });
            pending.clear();
        }
        self.seen.clear();
        out
    }

    /// One replacement string per fragment.
    pub fn reassemble(deltas: &[StreamDelta<'_>], vault: &Vault) -> Vec<String> {
        let parts: Vec<_> = deltas
            .iter()
            .map(|delta| (delta.field, delta.choice, delta.tool))
            .collect();
        let mut pieces: Vec<String> = deltas.iter().map(|delta| delta.text.to_string()).collect();
        if deltas.len() < 2 {
            return pieces;
        }
        let mut groups: Vec<(LaneKey, Vec<usize>)> = Vec::new();
        for index in 0..deltas.len() {
            let key = lane_key(&parts, index);
            if let Some((_, indexes)) = groups.iter_mut().find(|(lane, _)| *lane == key) {
                indexes.push(index);
            } else {
                groups.push((key, vec![index]));
            }
        }
        for (_, indexes) in &groups {
            if indexes.len() < 2 {
                continue;
            }
            for (slot, piece) in indexes.iter().zip(join_lane(deltas, indexes, vault)) {
                pieces[*slot] = piece;
            }
        }
        pieces
    }
}

fn take_pending(holds: &mut Vec<(LaneKey, String)>, key: LaneKey) -> String {
    if let Some((_, pending)) = holds.iter_mut().find(|(lane, _)| *lane == key) {
        return std::mem::take(pending);
    }
    holds.push((key, String::new()));
    String::new()
}

fn set_pending(holds: &mut Vec<(LaneKey, String)>, key: LaneKey, value: String) {
    if let Some((_, pending)) = holds.iter_mut().find(|(lane, _)| *lane == key) {
        *pending = value;
        return;
    }
    holds.push((key, value));
}

fn fresh_restore(chunk: &str, vault: &Vault) -> (String, String) {
    let mut held = HeldStream::new();
    let piece = held.push_restore(chunk, vault);
    (piece, held.finish())
}

fn sole_choice(parts: &[(StreamField, Option<u64>, Option<u64>)]) -> Option<u64> {
    let mut found: Option<u64> = None;
    for (_, choice, _) in parts {
        let Some(choice) = *choice else {
            continue;
        };
        match found {
            None => found = Some(choice),
            Some(existing) if existing != choice => return None,
            _ => {}
        }
    }
    found
}

fn sole_choice_for_tool(
    parts: &[(StreamField, Option<u64>, Option<u64>)],
    tool_index: u64,
) -> Option<u64> {
    let mut found: Option<u64> = None;
    for (field, choice, tool) in parts {
        if *field != StreamField::Arguments {
            continue;
        }
        let (Some(choice), Some(tool)) = (*choice, *tool) else {
            continue;
        };
        if tool != tool_index {
            continue;
        }
        match found {
            None => found = Some(choice),
            Some(existing) if existing != choice => return None,
            _ => {}
        }
    }
    found
}

fn sole_tool_for_choice(
    parts: &[(StreamField, Option<u64>, Option<u64>)],
    choice_index: u64,
) -> Option<u64> {
    let mut found: Option<u64> = None;
    for (field, choice, tool) in parts {
        if *field != StreamField::Arguments {
            continue;
        }
        let (Some(choice), Some(tool)) = (*choice, *tool) else {
            continue;
        };
        if choice != choice_index {
            continue;
        }
        match found {
            None => found = Some(tool),
            Some(existing) if existing != tool => return None,
            _ => {}
        }
    }
    found
}

fn lane_key(parts: &[(StreamField, Option<u64>, Option<u64>)], index: usize) -> LaneKey {
    let (field, mut choice, mut tool) = parts[index];
    if field == StreamField::Arguments {
        if choice.is_none() {
            choice = match tool {
                Some(tool_index) => sole_choice_for_tool(parts, tool_index),
                None => sole_choice(parts),
            };
        }
        if tool.is_none() {
            if let Some(choice_index) = choice {
                if let Some(only) = sole_tool_for_choice(parts, choice_index) {
                    tool = Some(only);
                }
            }
        }
    } else if choice.is_none() {
        choice = sole_choice(parts);
    }
    LaneKey {
        field,
        choice,
        tool,
    }
}

fn retarget_argument_holds(
    holds: &mut Vec<(LaneKey, String)>,
    seen: &[(StreamField, Option<u64>, Option<u64>)],
) {
    for (key, _) in holds.iter_mut() {
        if key.field != StreamField::Arguments {
            continue;
        }
        if key.choice.is_none() {
            if let Some(tool) = key.tool {
                if let Some(choice) = sole_choice_for_tool(seen, tool) {
                    key.choice = Some(choice);
                }
            }
        }
        if key.tool.is_none() {
            if let Some(choice) = key.choice {
                if let Some(tool) = sole_tool_for_choice(seen, choice) {
                    key.tool = Some(tool);
                }
            }
        }
    }
    coalesce_holds(holds);
}

fn coalesce_holds(holds: &mut Vec<(LaneKey, String)>) {
    let mut merged: Vec<(LaneKey, String)> = Vec::new();
    for (key, pending) in holds.drain(..) {
        if let Some((_, existing)) = merged.iter_mut().find(|(lane, _)| *lane == key) {
            existing.push_str(&pending);
        } else {
            merged.push((key, pending));
        }
    }
    *holds = merged;
}

fn join_lane(deltas: &[StreamDelta<'_>], indexes: &[usize], vault: &Vault) -> Vec<String> {
    let mut pending = String::new();
    let mut pending_parts: Vec<String> = Vec::new();
    let mut emitted: Vec<String> = Vec::with_capacity(indexes.len());
    for (position, slot_index) in indexes.iter().enumerate() {
        let next = deltas[*slot_index].text;
        let chunk = if pending.is_empty() {
            next.to_string()
        } else if join_completes_token(&pending, next, vault) {
            let combined = format!("{pending}{next}");
            pending.clear();
            pending_parts.clear();
            combined
        } else if join_extends_prefix(&pending, next) {
            pending.push_str(next);
            pending_parts.push(next.to_string());
            emitted.push(String::new());
            if position + 1 == indexes.len() {
                restore_pending_parts(&mut emitted, &pending_parts);
                pending.clear();
                pending_parts.clear();
            }
            continue;
        } else {
            restore_pending_parts(&mut emitted, &pending_parts);
            pending.clear();
            pending_parts.clear();
            next.to_string()
        };
        let (mut piece, hold) = fresh_restore(&chunk, vault);
        if position + 1 == indexes.len() || hold.is_empty() {
            piece.push_str(&vault.restore_display(&hold));
            pending.clear();
            pending_parts.clear();
        } else {
            pending.clone_from(&hold);
            pending_parts = vec![hold];
        }
        emitted.push(piece);
    }
    if !pending_parts.is_empty() {
        restore_pending_parts(&mut emitted, &pending_parts);
    }
    emitted
}

fn join_completes_token(hold: &str, next: &str, vault: &Vault) -> bool {
    if hold.is_empty() || next.is_empty() {
        return false;
    }
    let joined = format!("{hold}{next}");
    if hold.len() < SECRET_MARK.len()
        && SECRET_MARK.as_bytes()[..hold.len()].eq_ignore_ascii_case(hold.as_bytes())
        && joined.len() >= SECRET_MARK.len()
        && joined.as_bytes()[..SECRET_MARK.len()].eq_ignore_ascii_case(SECRET_MARK.as_bytes())
    {
        return true;
    }
    let restored = vault.restore_display(&joined);
    if restored == joined {
        return false;
    }
    let same = joined
        .bytes()
        .zip(restored.bytes())
        .take_while(|(left, right)| left == right)
        .count();
    same < hold.len()
}

fn join_extends_prefix(hold: &str, next: &str) -> bool {
    if hold.is_empty() {
        return false;
    }
    if next.is_empty() {
        return true;
    }
    let joined = format!("{hold}{next}");
    let mut stream = HeldStream::new();
    let stable = stream.push(&joined);
    let still = stream.finish();
    stable.is_empty() && still.len() > hold.len()
}

fn restore_pending_parts(emitted: &mut [String], parts: &[String]) {
    if parts.is_empty() {
        return;
    }
    let start = emitted.len() - parts.len();
    for (offset, part) in parts.iter().enumerate() {
        emitted[start + offset].push_str(part);
    }
}

#[cfg(test)]
mod rest_edges {
    use super::{HeldStream, StreamDelta, StreamField, StreamLanes};
    use crate::{shield_text, Glossary, Vault};

    fn email_parts(vault: &mut Vault) -> (String, String) {
        let (token, _) = shield_text(vault, &Glossary::empty(), "ada@example.com").unwrap();
        assert!(token.starts_with("h1_email_"), "{token}");
        let cut = "h1_".len();
        (token[..cut].to_string(), token[cut..].to_string())
    }

    fn delta(
        field: StreamField,
        choice: Option<u64>,
        tool: Option<u64>,
        text: &str,
    ) -> StreamDelta<'_> {
        StreamDelta {
            field,
            choice,
            tool,
            text,
        }
    }

    #[test]
    fn a_finished_secret_is_released_and_a_short_head_is_held() {
        let mut held = HeldStream::new();
        let emit = held.push("h1_secret next");
        assert!(emit.contains("h1_secret"), "{emit}");
        let mut held = HeldStream::new();
        assert!(held.push("h1_e").is_empty());
        assert_eq!(held.finish(), "h1_e");
        let mut held = HeldStream::new();
        let wide = "é".repeat(40);
        let emit = held.push(&wide);
        assert_eq!(emit, wide);
        let _ = crate::token::find_h1("éh", 1);
    }

    #[test]
    fn a_tool_only_continuation_restores_the_email() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        let pieces = StreamLanes::reassemble(
            &[
                delta(StreamField::Arguments, Some(0), Some(0), &head),
                delta(StreamField::Arguments, None, Some(0), &tail),
            ],
            &vault,
        );
        assert_eq!(pieces[0], "");
        assert_eq!(pieces[1], "ada@example.com");
    }

    #[test]
    fn two_choices_do_not_receive_each_others_tail() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        let pieces = StreamLanes::reassemble(
            &[
                delta(StreamField::Content, Some(0), None, &head),
                delta(StreamField::Content, Some(1), None, &tail),
            ],
            &vault,
        );
        assert_eq!(pieces[0], head);
        assert_eq!(pieces[1], tail);
        assert!(!pieces.join("").contains("ada@example.com"));
    }

    #[test]
    fn reasoning_restores_while_another_choice_stays() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        let pieces = StreamLanes::reassemble(
            &[
                delta(StreamField::Reasoning, Some(0), None, &head),
                delta(StreamField::Content, Some(1), None, "hello"),
                delta(StreamField::Reasoning, Some(0), None, &tail),
            ],
            &vault,
        );
        assert_eq!(pieces[1], "hello");
        assert!(pieces.join("").contains("ada@example.com"));
        assert!(!pieces.join("").contains("h1_email_"));
    }

    #[test]
    fn push_restore_holds_the_prefix_and_emits_the_address() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        let mut lanes = StreamLanes::new();
        let held = lanes.push_restore(delta(StreamField::Content, Some(0), None, &head), &vault);
        assert!(held.is_empty(), "{held}");
        let restored =
            lanes.push_restore(delta(StreamField::Content, Some(0), None, &tail), &vault);
        assert_eq!(restored, "ada@example.com");
        assert!(lanes.finish_restore(&vault).is_empty());
    }

    fn prefix(token: &str) -> &str {
        let end = "h1_email_".len();
        assert!(token.starts_with("h1_email_"), "{token}");
        &token[..end]
    }

    #[test]
    fn finish_restore_keeps_each_open_choice() {
        let mut vault = Vault::new();
        let (ada, _) = shield_text(&mut vault, &Glossary::empty(), "ada@example.com").unwrap();
        let (bob, _) = shield_text(&mut vault, &Glossary::empty(), "bob@example.com").unwrap();
        let ada_head = prefix(&ada).to_string();
        let bob_head = prefix(&bob).to_string();
        let mut lanes = StreamLanes::new();
        let first = lanes.push_restore(
            delta(StreamField::Content, Some(0), None, &ada_head),
            &vault,
        );
        let second = lanes.push_restore(
            delta(StreamField::Content, Some(1), None, &bob_head),
            &vault,
        );
        assert!(first.is_empty(), "{first}");
        assert!(second.is_empty(), "{second}");
        let glued = format!("{ada_head}{bob_head}");
        let done = lanes.finish_restore(&vault);
        assert_ne!(done, glued);
        assert!(!done.contains(&glued), "{done}");
        let flushed = lanes.finish_lanes(&vault);
        assert_eq!(flushed.len(), 2, "{flushed:?}");
        assert_eq!(flushed[0].field, StreamField::Content);
        assert_eq!(flushed[0].choice, Some(0));
        assert_eq!(flushed[0].text, ada_head);
        assert_eq!(flushed[1].field, StreamField::Content);
        assert_eq!(flushed[1].choice, Some(1));
        assert_eq!(flushed[1].text, bob_head);
    }

    #[test]
    fn finish_restore_keeps_content_and_reasoning_apart() {
        let mut vault = Vault::new();
        let (ada, _) = shield_text(&mut vault, &Glossary::empty(), "ada@example.com").unwrap();
        let (bob, _) = shield_text(&mut vault, &Glossary::empty(), "bob@example.com").unwrap();
        let ada_head = prefix(&ada).to_string();
        let bob_head = prefix(&bob).to_string();
        let mut lanes = StreamLanes::new();
        assert!(lanes
            .push_restore(
                delta(StreamField::Content, Some(0), None, &ada_head),
                &vault,
            )
            .is_empty());
        assert!(lanes
            .push_restore(
                delta(StreamField::Reasoning, Some(0), None, &bob_head),
                &vault,
            )
            .is_empty());
        let done = lanes.finish_restore(&vault);
        assert!(!done.contains(&format!("{ada_head}{bob_head}")), "{done}");
        let flushed = lanes.finish_lanes(&vault);
        assert_eq!(flushed.len(), 2, "{flushed:?}");
        assert_eq!(flushed[0].field, StreamField::Content);
        assert_eq!(flushed[1].field, StreamField::Reasoning);
        assert_eq!(flushed[0].text, ada_head);
        assert_eq!(flushed[1].text, bob_head);
    }

    #[test]
    fn finish_restore_keeps_two_tool_indexes_apart() {
        let mut vault = Vault::new();
        let (ada, _) = shield_text(&mut vault, &Glossary::empty(), "ada@example.com").unwrap();
        let (bob, _) = shield_text(&mut vault, &Glossary::empty(), "bob@example.com").unwrap();
        let ada_head = prefix(&ada).to_string();
        let bob_head = prefix(&bob).to_string();
        let mut lanes = StreamLanes::new();
        assert!(lanes
            .push_restore(
                delta(StreamField::Arguments, Some(0), Some(0), &ada_head),
                &vault,
            )
            .is_empty());
        assert!(lanes
            .push_restore(
                delta(StreamField::Arguments, Some(0), Some(1), &bob_head),
                &vault,
            )
            .is_empty());
        assert!(lanes.finish_restore(&vault).is_empty());
        let flushed = lanes.finish_lanes(&vault);
        assert_eq!(flushed.len(), 2, "{flushed:?}");
        assert_eq!(flushed[0].tool, Some(0));
        assert_eq!(flushed[1].tool, Some(1));
        assert_eq!(flushed[0].text, ada_head);
        assert_eq!(flushed[1].text, bob_head);
    }

    #[test]
    fn one_open_lane_still_flushes_its_prefix() {
        let mut vault = Vault::new();
        let (ada, _) = shield_text(&mut vault, &Glossary::empty(), "ada@example.com").unwrap();
        let ada_head = prefix(&ada).to_string();
        let mut lanes = StreamLanes::new();
        assert!(lanes
            .push_restore(
                delta(StreamField::Content, Some(0), None, &ada_head),
                &vault
            )
            .is_empty());
        assert_eq!(lanes.finish_restore(&vault), ada_head);
        assert!(lanes.finish_lanes(&vault).is_empty());
    }

    #[test]
    fn a_missing_choice_joins_the_only_choice() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        for (first_choice, second_choice) in [(None, Some(0u64)), (Some(0), None)] {
            for field in [
                StreamField::Content,
                StreamField::Reasoning,
                StreamField::Refusal,
            ] {
                let pieces = StreamLanes::reassemble(
                    &[
                        delta(field, first_choice, None, &head),
                        delta(field, second_choice, None, &tail),
                    ],
                    &vault,
                );
                assert!(
                    pieces.join("").contains("ada@example.com"),
                    "{field:?} {first_choice:?} {second_choice:?} {pieces:?}"
                );
            }
        }
        let pieces = StreamLanes::reassemble(
            &[
                delta(StreamField::Arguments, None, Some(0), &head),
                delta(StreamField::Arguments, Some(0), Some(0), &tail),
            ],
            &vault,
        );
        assert_eq!(pieces[1], "ada@example.com", "{pieces:?}");
    }

    #[test]
    fn two_choices_leave_an_untagged_fragment_on_its_own() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        let pieces = StreamLanes::reassemble(
            &[
                delta(StreamField::Content, Some(0), None, &head),
                delta(StreamField::Content, Some(1), None, "hello"),
                delta(StreamField::Content, None, None, &tail),
            ],
            &vault,
        );
        assert!(!pieces.join("").contains("ada@example.com"), "{pieces:?}");
        assert!(pieces.join("").contains(&head), "{pieces:?}");
        assert!(pieces.join("").contains(&tail), "{pieces:?}");
    }

    #[test]
    fn a_different_tool_index_does_not_take_the_only_choice_tail() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        let pieces = StreamLanes::reassemble(
            &[
                delta(StreamField::Arguments, None, Some(0), &head),
                delta(StreamField::Arguments, Some(0), Some(1), &tail),
            ],
            &vault,
        );
        assert!(!pieces.join("").contains("ada@example.com"), "{pieces:?}");
    }

    #[test]
    fn a_full_token_followed_by_a_new_prefix_restores_both() {
        let mut vault = Vault::new();
        let (ada, _) = shield_text(&mut vault, &Glossary::empty(), "ada@example.com").unwrap();
        let (bob, _) = shield_text(&mut vault, &Glossary::empty(), "bob@example.com").unwrap();
        let cut = "h1_email_".len();
        let pieces = StreamLanes::reassemble(
            &[
                delta(StreamField::Content, Some(0), None, &ada),
                delta(StreamField::Content, Some(0), None, &bob[..cut]),
                delta(StreamField::Content, Some(0), None, &bob[cut..]),
            ],
            &vault,
        );
        let joined = pieces.join("");
        assert!(joined.contains("ada@example.com"), "{pieces:?}");
        assert!(joined.contains("bob@example.com"), "{pieces:?}");
        assert!(!joined.contains("h1_email_"), "{pieces:?}");
    }

    #[test]
    fn push_restore_joins_a_prefix_when_the_later_event_names_the_only_choice() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        let mut lanes = StreamLanes::new();
        assert!(lanes
            .push_restore(delta(StreamField::Content, None, None, &head), &vault)
            .is_empty());
        let restored =
            lanes.push_restore(delta(StreamField::Content, Some(0), None, &tail), &vault);
        assert_eq!(restored, "ada@example.com");
    }

    #[test]
    fn an_omitted_tool_index_joins_the_only_tool_for_that_choice() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        for (first_tool, second_tool) in [(Some(0u64), None), (None, Some(0))] {
            let pieces = StreamLanes::reassemble(
                &[
                    delta(StreamField::Arguments, Some(0), first_tool, &head),
                    delta(StreamField::Arguments, Some(0), second_tool, &tail),
                ],
                &vault,
            );
            assert!(
                pieces.join("").contains("ada@example.com"),
                "{first_tool:?} {second_tool:?} {pieces:?}"
            );
        }
    }

    #[test]
    fn two_tool_indexes_on_one_choice_stay_apart() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        let pieces = StreamLanes::reassemble(
            &[
                delta(StreamField::Arguments, Some(0), Some(0), &head),
                delta(StreamField::Arguments, Some(0), Some(1), &tail),
            ],
            &vault,
        );
        assert!(!pieces.join("").contains("ada@example.com"), "{pieces:?}");
    }

    #[test]
    fn an_omitted_tool_does_not_pick_between_two_tools() {
        let mut vault = Vault::new();
        let (head, tail) = email_parts(&mut vault);
        let pieces = StreamLanes::reassemble(
            &[
                delta(StreamField::Arguments, Some(0), Some(0), &head),
                delta(StreamField::Arguments, Some(0), Some(1), "hello"),
                delta(StreamField::Arguments, Some(0), None, &tail),
            ],
            &vault,
        );
        assert!(!pieces.join("").contains("ada@example.com"), "{pieces:?}");
        assert!(pieces.join("").contains("hello"), "{pieces:?}");
    }
}

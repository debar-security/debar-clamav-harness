use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const BOUNDARY: &[u8] = b"boundary";

pub fn is_text_as_written(message: &[u8], member: &Path) -> io::Result<bool> {
    let length = usize::try_from(member.metadata()?.len()).map_err(io::Error::other)?;
    if length > message.len() {
        return Ok(false);
    }
    let mut content = Vec::with_capacity(length);
    File::open(member)?.read_to_end(&mut content)?;
    Ok(message.ends_with(&content) || without_its_last_line_end(message).ends_with(&content))
}

fn without_its_last_line_end(text: &[u8]) -> &[u8] {
    let without = text.strip_suffix(b"\n").unwrap_or(text);
    without.strip_suffix(b"\r").unwrap_or(without)
}

pub fn states_a_boundary_that_delimits_nothing(message: &[u8]) -> bool {
    message
        .windows(BOUNDARY.len())
        .enumerate()
        .filter(|(_, word)| word.eq_ignore_ascii_case(BOUNDARY))
        .filter_map(|(at, _)| message.get(at.saturating_add(BOUNDARY.len())..))
        .filter_map(stated_value)
        .any(|value| value.iter().all(|byte| *byte == b'-'))
}

fn stated_value(after_the_name: &[u8]) -> Option<&[u8]> {
    let equals = after_the_name
        .iter()
        .position(|byte| !matches!(byte, b'*' | b'0'..=b'9' | b' ' | b'\t'))?;
    let stated = after_the_name.get(equals..)?.strip_prefix(b"=")?;
    let blanks = stated
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    let value = stated.get(blanks..)?;
    let (value, ends): (&[u8], &[u8]) = match value.strip_prefix(b"\"") {
        Some(quoted) => (quoted, b"\"\r\n"),
        None => (value, b"; \t\r\n"),
    };
    value
        .split(|byte| ends.contains(byte))
        .next()
        .map(<[u8]>::trim_ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_as_written_goes_on_to_the_end_with_or_without_the_last_line_end() {
        let member = std::env::temp_dir().join(format!("text-as-written-{}", std::process::id()));
        for (message, content, as_written) in [
            ("\u{feff}From a\nwords\r\n", "words\r\n", true),
            ("\u{feff}From a\nwords\r\n", "words", true),
            ("From a\nwords\n", "words", true),
            ("From a\nwords\n\n", "words", false),
            ("From a\nwords", "words", true),
            ("From a\nwords\n", "word", false),
            ("From a\nwords\n", "other", false),
            ("a", "longer than the message", false),
        ] {
            std::fs::write(&member, content).unwrap();
            assert_eq!(
                is_text_as_written(message.as_bytes(), &member).unwrap(),
                as_written,
                "{message:?} {content:?}"
            );
        }
        std::fs::remove_file(&member).unwrap();
    }

    #[test]
    fn a_boundary_that_is_empty_or_only_dashes_delimits_nothing() {
        for (header, delimits_nothing) in [
            ("boundary=", true),
            ("boundary=\n\nwords", true),
            ("boundary=\"\"; a=b", true),
            ("BOUNDARY = \"--\"", true),
            ("boundary*0=-;", true),
            ("boundary=b", false),
            ("boundary=\"--b\"", false),
            ("boundary=--=_1", false),
            ("a boundary is stated", false),
            ("", false),
        ] {
            assert_eq!(
                states_a_boundary_that_delimits_nothing(header.as_bytes()),
                delimits_nothing,
                "{header}"
            );
        }
        assert!(states_a_boundary_that_delimits_nothing(
            b"boundary=b\n\nContent-Type: multipart/x; boundary=-\n"
        ));
    }
}

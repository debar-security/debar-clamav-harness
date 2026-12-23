const LINE_ENDS: [&[u8]; 3] = [b"\r\n", b"\n", b"\r"];

pub fn body_below_the_header(message: &[u8]) -> Option<&[u8]> {
    let mut rest = message;
    loop {
        if let Some(body) = after_a_line_end(rest) {
            return Some(body);
        }
        let text = rest.iter().position(|byte| matches!(byte, b'\r' | b'\n'))?;
        rest = after_a_line_end(rest.get(text..)?)?;
    }
}

fn after_a_line_end(text: &[u8]) -> Option<&[u8]> {
    LINE_ENDS.iter().find_map(|end| text.strip_prefix(*end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_is_what_follows_the_first_empty_line() {
        for end in ["\n", "\r\n", "\r"] {
            let message = format!("A: b{end} c{end}{end}words{end}{end}more");
            let body = format!("words{end}{end}more");
            assert_eq!(
                body_below_the_header(message.as_bytes()),
                Some(body.as_bytes())
            );
        }
        for without in ["A: b\nwords", "A: b", ""] {
            assert_eq!(body_below_the_header(without.as_bytes()), None);
        }
    }
}

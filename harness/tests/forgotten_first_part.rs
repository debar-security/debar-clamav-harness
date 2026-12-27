#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use harness::forgotten_first_part::{ForgottenFirstPart, TwoLiteralParts};

const FORGOTTEN_BEHIND: usize = 8;
const LEFT_IN_A_COPY: usize = 7;
const MOST_PROVED: usize = 22;

struct Numbers(u64);

impl Numbers {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).unwrap() % limit
    }

    fn bytes(&mut self, most: usize, alphabet: &[u8]) -> Vec<u8> {
        (0..=self.below(most))
            .map(|_| alphabet[self.below(alphabet.len())])
            .collect()
    }
}

struct Body {
    first: Vec<u8>,
    second: Vec<u8>,
    shortest: usize,
    longest: usize,
}

impl Body {
    fn searched_in(&self, content: &[u8]) -> Option<ForgottenFirstPart> {
        let hexadecimal = |part: &[u8]| {
            let digits: Vec<String> = part.iter().map(|byte| format!("{byte:02x}")).collect();
            digits.concat()
        };
        let line = format!(
            "X:0:*:{}{{{}-{}}}{}",
            hexadecimal(&self.first),
            self.shortest,
            self.longest,
            hexadecimal(&self.second)
        );
        TwoLiteralParts::of_the_one_signature_named("X.UNOFFICIAL", &[line])
            .unwrap()
            .forgotten_in(content)
    }

    fn forgotten_by_definition(&self, content: &[u8]) -> Option<(usize, usize, Vec<usize>)> {
        let ends: Vec<usize> = (0..content.len())
            .filter(|start| content[*start..].starts_with(&self.first))
            .map(|start| start + self.first.len())
            .collect();
        (0..content.len())
            .filter(|second| content[*second..].starts_with(&self.second))
            .find_map(|second| {
                let near = *ends.iter().rfind(|end| {
                    (**end + self.shortest..=**end + self.longest).contains(&second)
                })?;
                let later: Vec<usize> = ends
                    .iter()
                    .copied()
                    .filter(|end| *end >= near + self.first.len() && *end <= second)
                    .collect();
                ((FORGOTTEN_BEHIND..=MOST_PROVED).contains(&later.len())
                    && ends[0] < near
                    && later.iter().all(|end| end + self.shortest > second))
                .then_some((near, second, later))
            })
    }
}

#[test]
fn a_first_part_is_forgotten_exactly_where_the_signature_and_eight_later_ones_say_so() {
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    let mut found = 0;
    for _ in 0..60_000 {
        let shortest = numbers.below(40);
        let body = Body {
            first: numbers.bytes(3, b"A./B"),
            second: numbers.bytes(3, b"A./B"),
            shortest,
            longest: shortest + numbers.below(6),
        };
        let mut content = Vec::new();
        let length = 20 + numbers.below(60);
        while content.len() < length {
            if numbers.below(4) == 0 {
                content.extend(numbers.bytes(4, b"A./B"));
            } else {
                content.extend(&body.first);
            }
        }
        content.extend(&body.second);

        let expected = body.forgotten_by_definition(&content);
        let searched = body.searched_in(&content);
        assert_eq!(
            searched.as_ref().map(|part| (
                part.first_part_ends_at,
                part.second_part_starts_at,
                part.later_occurrences
            )),
            expected
                .as_ref()
                .map(|(near, second, later)| (*near, *second, later.len()))
        );
        let (Some(searched), Some((_, _, later))) = (searched, expected) else {
            continue;
        };
        found += 1;
        let blank = (b'.'..=u8::MAX)
            .find(|byte| !body.first.contains(byte) && !body.second.contains(byte))
            .unwrap();
        let copies: Vec<Vec<u8>> = later
            .windows(LEFT_IN_A_COPY)
            .map(|left| {
                let in_one_of = |ends: &[usize], at: usize| {
                    ends.iter()
                        .any(|end| (*end - body.first.len()..*end).contains(&at))
                };
                content
                    .iter()
                    .enumerate()
                    .map(|(at, byte)| {
                        if in_one_of(&later, at) && !in_one_of(left, at) {
                            blank
                        } else {
                            *byte
                        }
                    })
                    .collect()
            })
            .collect();
        assert_eq!(searched.copies_with_seven_left, copies);
    }
    assert!(found > 1_000, "{found}");
}

#[test]
fn bytes_are_blanked_with_one_neither_part_holds_and_a_body_of_every_byte_is_never_proved() {
    let body = |second: Vec<u8>| Body {
        first: b"AB".to_vec(),
        second,
        shortest: 16,
        longest: 20,
    };
    let holding = |second: &[u8]| [b"AB".repeat(10), second.to_vec()].concat();

    let all_from_the_dot: Vec<u8> = (b'.'..=u8::MAX).collect();
    let copies = body(all_from_the_dot.clone())
        .searched_in(&holding(&all_from_the_dot))
        .unwrap()
        .copies_with_seven_left;
    assert_eq!(copies[0][18..20], [0, 0]);

    let every_byte: Vec<u8> = (0..=u8::MAX).collect();
    assert_eq!(
        body(every_byte.clone()).searched_in(&holding(&every_byte)),
        None
    );
}

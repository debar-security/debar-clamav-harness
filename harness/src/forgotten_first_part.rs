use harness_report::Sha256;
use sha2::{Digest as _, Sha256 as Sha256Hasher};

const LATEST_OCCURRENCES_THE_REFERENCE_KEEPS: usize = 8;
const LATER_OCCURRENCES_LEFT_IN_A_COPY: usize = LATEST_OCCURRENCES_THE_REFERENCE_KEEPS - 1;
const MOST_LATER_OCCURRENCES_PROVED: usize = 22;
const NAME_SUFFIX_OF_UNSIGNED_DATABASES: &str = ".UNOFFICIAL";
const ANY_TARGET: &str = "0";
const ANYWHERE: &str = "*";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoLiteralParts {
    first: Vec<u8>,
    shortest_distance: usize,
    longest_distance: usize,
    second: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgottenFirstPart {
    pub first_part_ends_at: usize,
    pub second_part_starts_at: usize,
    pub later_occurrences: usize,
    pub copies_with_seven_left: Vec<Vec<u8>>,
}

impl TwoLiteralParts {
    #[must_use]
    pub fn of_the_one_signature_named(
        reported_name: &str,
        extended_signatures: &[String],
    ) -> Option<Self> {
        let name = reported_name.strip_suffix(NAME_SUFFIX_OF_UNSIGNED_DATABASES)?;
        let mut named = extended_signatures
            .iter()
            .map(|line| line.split(':').collect::<Vec<&str>>())
            .filter(|fields| fields.first() == Some(&name));
        let (Some(only), None) = (named.next(), named.next()) else {
            return None;
        };
        match only.as_slice() {
            [_, ANY_TARGET, ANYWHERE, body] => Self::read(body),
            _ => None,
        }
    }

    fn read(body: &str) -> Option<Self> {
        let (first, rest) = body.split_once('{')?;
        let (distance, second) = rest.split_once('}')?;
        let (shortest, longest) = distance.split_once('-')?;
        Some(Self {
            first: literal_bytes(first)?,
            shortest_distance: shortest.parse().ok()?,
            longest_distance: longest.parse().ok()?,
            second: literal_bytes(second)?,
        })
    }

    #[must_use]
    pub fn forgotten_in(&self, content: &[u8]) -> Option<ForgottenFirstPart> {
        let first_part_ends: Vec<usize> = starts_of(&self.first, content)
            .map(|start| start.saturating_add(self.first.len()))
            .collect();
        starts_of(&self.second, content)
            .find_map(|second| self.forgotten_before(second, &first_part_ends, content))
    }

    fn forgotten_before(
        &self,
        second_part_starts_at: usize,
        first_part_ends: &[usize],
        content: &[u8],
    ) -> Option<ForgottenFirstPart> {
        let far_enough = first_part_ends.partition_point(|end| {
            end.saturating_add(self.shortest_distance) <= second_part_starts_at
        });
        let (up_to_the_near_one, too_close) = first_part_ends.split_at_checked(far_enough)?;
        let [_, .., first_part_ends_at] = up_to_the_near_one else {
            return None;
        };
        let first_part_ends_at = *first_part_ends_at;
        if second_part_starts_at.checked_sub(first_part_ends_at)? > self.longest_distance {
            return None;
        }
        let between: Vec<(usize, usize)> = too_close
            .iter()
            .map(|end| (end.saturating_sub(self.first.len()), *end))
            .filter(|(start, end)| *start >= first_part_ends_at && *end <= second_part_starts_at)
            .collect();
        if between.len() < LATEST_OCCURRENCES_THE_REFERENCE_KEEPS {
            return None;
        }
        if between.len() > MOST_LATER_OCCURRENCES_PROVED {
            return None;
        }
        let blank = self.byte_of_neither_part()?;
        Some(ForgottenFirstPart {
            first_part_ends_at,
            second_part_starts_at,
            later_occurrences: between.len(),
            copies_with_seven_left: between
                .windows(LATER_OCCURRENCES_LEFT_IN_A_COPY)
                .map(|left| copy_with_only(left, &between, content, blank))
                .collect::<Option<Vec<Vec<u8>>>>()?,
        })
    }

    fn byte_of_neither_part(&self) -> Option<u8> {
        (b'.'..=u8::MAX)
            .chain(0..b'.')
            .find(|byte| !self.first.contains(byte) && !self.second.contains(byte))
    }
}

impl ForgottenFirstPart {
    #[must_use]
    pub fn copies(&self) -> Vec<Sha256> {
        self.copies_with_seven_left
            .iter()
            .map(|copy| content_of_bytes(copy))
            .collect()
    }
}

fn content_of_bytes(content: &[u8]) -> Sha256 {
    Sha256::from_digest(Sha256Hasher::digest(content).into())
}

fn copy_with_only(
    left: &[(usize, usize)],
    occurrences: &[(usize, usize)],
    content: &[u8],
    blank: u8,
) -> Option<Vec<u8>> {
    let mut copy = content.to_vec();
    for (start, end) in occurrences {
        copy.get_mut(*start..*end)?.fill(blank);
    }
    for (start, end) in left {
        copy.get_mut(*start..*end)?
            .copy_from_slice(content.get(*start..*end)?);
    }
    Some(copy)
}

fn starts_of<'content>(
    part: &'content [u8],
    content: &'content [u8],
) -> impl Iterator<Item = usize> + 'content {
    content
        .windows(part.len())
        .enumerate()
        .filter(move |(_, bytes)| *bytes == part)
        .map(|(start, _)| start)
}

fn literal_bytes(hexadecimal: &str) -> Option<Vec<u8>> {
    let (pairs, []) = hexadecimal.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[high, low]| Some(half_byte(*high)? << 4 | half_byte(*low)?))
        .collect()
}

fn half_byte(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

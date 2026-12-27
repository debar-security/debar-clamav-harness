const FILE_MAGIC: &[u8] = b"ClamBC";
const KIND_STARTED_AS_THE_DATABASES_LOAD: u64 = 1;
const TEXT_MARK: u8 = b'|';
const NO_DIGITS: u8 = 0x60;
const MOST_DIGITS: usize = 16;
const DIGITS_OF_A_BYTE: usize = 2;

#[must_use]
pub fn is_a_start_up_program(content: &[u8]) -> bool {
    kind_of_a_program(content) == Some(KIND_STARTED_AS_THE_DATABASES_LOAD)
}

fn kind_of_a_program(content: &[u8]) -> Option<u64> {
    let after_format = after_a_number(content.strip_prefix(FILE_MAGIC)?)?;
    let after_time = after_a_number(after_format)?;
    let after_author = after_a_text(after_time)?;
    let after_optimisation = after_a_number(after_author)?;
    number_at(after_optimisation).map(|(kind, _)| kind)
}

fn after_a_number(text: &[u8]) -> Option<&[u8]> {
    number_at(text).map(|(_, after)| after)
}

fn after_a_text(text: &[u8]) -> Option<&[u8]> {
    let (length, after) = number_at(text.strip_prefix(&[TEXT_MARK])?)?;
    let digits = usize::try_from(length)
        .ok()?
        .checked_mul(DIGITS_OF_A_BYTE)?;
    after.get(digits..)
}

fn number_at(text: &[u8]) -> Option<(u64, &[u8])> {
    let (count, after) = text.split_first()?;
    let count = usize::from(count.checked_sub(NO_DIGITS)?);
    if count > MOST_DIGITS {
        return None;
    }
    let (digits, after) = after.split_at_checked(count)?;
    let mut value = 0u64;
    for digit in digits.iter().rev() {
        value = value.checked_shl(4)?
            | u64::from(digit.checked_sub(NO_DIGITS).filter(|digit| *digit < 16)?);
    }
    Some((value, after))
}

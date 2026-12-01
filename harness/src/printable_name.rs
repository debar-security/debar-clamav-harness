use std::path::Path;

pub(crate) fn printable(untrusted_name: &str) -> String {
    let mut printed = String::new();
    for character in untrusted_name.chars() {
        if character.is_control() {
            printed.extend(character.escape_default());
        } else {
            printed.push(character);
        }
    }
    printed
}

pub(crate) fn printable_path(untrusted_path: &Path) -> String {
    printable(&untrusted_path.display().to_string())
}

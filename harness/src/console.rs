use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use harness_report::{Limit, Sha256};

use crate::difference::{Difference, short_hash};
use crate::run::Outcome;

pub fn print_outcome(outcome: &Outcome, output: &mut impl Write) -> io::Result<()> {
    let names: BTreeMap<Sha256, &str> = outcome
        .compared
        .iter()
        .map(|input| (input.input, input.name.as_str()))
        .collect();
    let judgement = &outcome.judgement;
    print_section(
        output,
        &names,
        "New differences. Each fails the run: fix Debar, or add its line to the known differences once the difference is accepted.",
        &judgement.new,
    )?;
    print_section(output, &names, "Known differences.", &judgement.known)?;
    print_section(
        output,
        &names,
        "Known differences that no longer occur. Remove their lines from the known differences.",
        &judgement.no_longer_occurring,
    )?;
    if !judgement.rules_not_used.is_empty() {
        writeln!(
            output,
            "Known-difference rules that covered nothing in this run. Remove them once no input needs them."
        )?;
        for rule in &judgement.rules_not_used {
            writeln!(output, "    {rule}")?;
        }
        writeln!(output)?;
    }
    print_limits_not_judged(outcome, output)?;
    if let Some(built) = &outcome.built_inputs {
        writeln!(
            output,
            "Built inputs: {} of {} detected by the reference under the signature each was built for; Debar detected {} of those, and {} others.",
            built.detected_by_reference,
            built.inputs,
            built.detected_by_both,
            built.detected_by_debar_only
        )?;
    }
    writeln!(
        output,
        "{} inputs compared: {} new, {} known, {} no longer occurring.",
        outcome.compared.len(),
        judgement.new.len(),
        judgement.known.len(),
        judgement.no_longer_occurring.len()
    )
}

fn print_section(
    output: &mut impl Write,
    names: &BTreeMap<Sha256, &str>,
    heading: &str,
    differences: &[Difference],
) -> io::Result<()> {
    if differences.is_empty() {
        return Ok(());
    }
    writeln!(output, "{heading}")?;
    for difference in differences {
        let name = names
            .get(&difference.input)
            .map_or_else(|| short_hash(&difference.input), |name| printable(name));
        writeln!(output, "  {name}: {}", difference.kind)?;
        writeln!(
            output,
            "    {}",
            serde_json::to_string(difference).map_err(io::Error::from)?
        )?;
    }
    writeln!(output)
}

fn print_limits_not_judged(outcome: &Outcome, output: &mut impl Write) -> io::Result<()> {
    let unsaying = outcome
        .compared
        .iter()
        .filter(|input| !input.debar_said_which_limits_it_reached)
        .count();
    if unsaying > 0 {
        writeln!(
            output,
            "{unsaying} of {} Debar reports did not say which limits their scans reached, so they were not judged on limits.",
            outcome.compared.len()
        )?;
        writeln!(output)?;
    }
    let mut inputs_by_limit: BTreeMap<Limit, BTreeSet<&str>> = BTreeMap::new();
    for input in &outcome.compared {
        for limit in &input.limits_left_to_the_run {
            inputs_by_limit
                .entry(*limit)
                .or_default()
                .insert(input.name.as_str());
        }
    }
    if inputs_by_limit.is_empty() {
        return Ok(());
    }
    writeln!(
        output,
        "Limits Debar reached that this run sets, not judged by limit: the reference may reach them without saying so."
    )?;
    for (limit, inputs) in &inputs_by_limit {
        let names: Vec<String> = inputs.iter().map(|name| printable(name)).collect();
        writeln!(output, "  {limit}: {}", names.join(", "))?;
    }
    writeln!(output)
}

fn printable(untrusted_name: &str) -> String {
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

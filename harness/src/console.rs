use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use harness_report::{Limit, Sha256};

use crate::clean::CleanJudgement;
use crate::difference::{Difference, short_hash};
use crate::printable_name::printable;
use crate::ratchet::{AdditionFailure, AdditionsJudgement, Judgement, PassingGround};
use crate::run::{Judged, Outcome};

pub fn print_outcome(outcome: &Outcome, output: &mut impl Write) -> io::Result<()> {
    let names: BTreeMap<Sha256, &str> = outcome
        .compared
        .iter()
        .map(|input| (input.input, input.name.as_str()))
        .collect();
    match &outcome.judged {
        Judged::Differences(judgement) => print_differences(outcome, &names, judgement, output),
        Judged::CleanInputs(judgement) => print_clean(outcome, &names, judgement, output),
    }
}

fn print_clean(
    outcome: &Outcome,
    names: &BTreeMap<Sha256, &str>,
    judgement: &CleanJudgement,
    output: &mut impl Write,
) -> io::Result<()> {
    if !judgement.false_positives.is_empty() {
        writeln!(
            output,
            "False positives: detections Debar makes on clean inputs that the reference does not make there. Each fails the run: fix Debar."
        )?;
        for false_positive in &judgement.false_positives {
            writeln!(
                output,
                "  {}: {false_positive}",
                input_name(names, &false_positive.input())
            )?;
        }
        writeln!(output)?;
    }
    writeln!(
        output,
        "{} clean inputs compared: {} false positives.",
        outcome.compared.len(),
        judgement.false_positives.len()
    )
}

fn print_differences(
    outcome: &Outcome,
    names: &BTreeMap<Sha256, &str>,
    judgement: &Judgement,
    output: &mut impl Write,
) -> io::Result<()> {
    print_section(
        output,
        names,
        "New differences. Each fails the run: fix Debar, or add its line to the known differences once the difference is accepted.",
        &judgement.new,
    )?;
    print_section(output, names, "Known differences.", &judgement.known)?;
    print_section(
        output,
        names,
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
    print_additions(output, names, &judgement.additions)?;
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
        "{} inputs compared: {} new, {} known, {} no longer occurring; additions: {} failing, {} passing, {} no longer occurring.",
        outcome.compared.len(),
        judgement.new.len(),
        judgement.known.len(),
        judgement.no_longer_occurring.len(),
        judgement.additions.failing.len(),
        judgement.additions.passing.len(),
        judgement.additions.no_longer_occurring.len()
    )
}

fn print_additions(
    output: &mut impl Write,
    names: &BTreeMap<Sha256, &str>,
    additions: &AdditionsJudgement,
) -> io::Result<()> {
    if !additions.failing.is_empty() {
        writeln!(
            output,
            "Additions that fail: detections only Debar makes that are not proved, objects only Debar reached whose kind is not admitted, and stronger verdicts no passing detection explains. Each fails the run: fix Debar. A detection passes when the reference makes it on the same content in its own run over the whole input with its limits raised; or, under an admitted kind of object only Debar reached, when an independent extractor finds the object in the input and the reference makes it on that object with no ancestor trusted; or, under an admitted kind, by a person's decision on that one detection, recorded with its evidence."
        )?;
        for addition in &additions.failing {
            print_difference(output, names, &addition.difference)?;
            writeln!(output, "    fails: {}", failure_text(&addition.failure))?;
        }
        writeln!(output)?;
    }
    if !additions.passing.is_empty() {
        writeln!(output, "Additions that pass.")?;
        for addition in &additions.passing {
            print_difference(output, names, &addition.difference)?;
            writeln!(output, "    passes: {}", ground_text(&addition.ground))?;
        }
        writeln!(output)?;
    }
    print_section(
        output,
        names,
        "Listed additions that no longer occur, or that the reference now confirms. Remove their lines from the additions.",
        &additions.no_longer_occurring,
    )?;
    if !additions.rules_not_used.is_empty() {
        writeln!(
            output,
            "Addition rules that covered nothing in this run. Remove them once no input needs them."
        )?;
        for rule in &additions.rules_not_used {
            writeln!(output, "    {rule}")?;
        }
        writeln!(output)?;
    }
    Ok(())
}

fn failure_text(failure: &AdditionFailure) -> String {
    match failure {
        AdditionFailure::NotConfirmed(unconfirmed) => {
            format!("not proved: {unconfirmed}")
        }
        AdditionFailure::NotUnderAnAdmittedKind => {
            "proved only alone, on an object the reference never reaches, and no admitted kind of object only Debar reached covers it".to_owned()
        }
        AdditionFailure::NotListed => {
            "no line of the additions admits this kind of object with its cause".to_owned()
        }
        AdditionFailure::AdmittedCauseNotVerified {
            debar_path,
            extractors,
        } => {
            let found_by: Vec<&str> = extractors.iter().map(|extractor| extractor.name()).collect();
            format!(
                "proved alone, but the object at {debar_path} was found by {}, and no admitted kind of object only Debar reached covers it with a cause that extractor verified on that link",
                found_by.join(" and ")
            )
        }
        AdditionFailure::NoPassingDetectionOfItsClass => {
            "no passing detection only Debar makes on this input is of the class this verdict reports".to_owned()
        }
    }
}

fn ground_text(ground: &PassingGround) -> String {
    match ground {
        PassingGround::ConfirmedByReference(confirmation) => confirmation.to_string(),
        PassingGround::Decided(decision) => format!(
            "a person's decision: {} Evidence: {}",
            decision.decision, decision.evidence
        ),
        PassingGround::Cause(cause) => format!("admitted kind, cause: {cause}"),
        PassingGround::FollowsFrom { signature, ground } => {
            format!(
                "follows from {signature}, which passes: {}",
                ground_text(ground)
            )
        }
    }
}

fn input_name(names: &BTreeMap<Sha256, &str>, input: &Sha256) -> String {
    names
        .get(input)
        .map_or_else(|| short_hash(input), |name| printable(name))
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
        print_difference(output, names, difference)?;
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

fn print_difference(
    output: &mut impl Write,
    names: &BTreeMap<Sha256, &str>,
    difference: &Difference,
) -> io::Result<()> {
    let name = input_name(names, &difference.input);
    writeln!(output, "  {name}: {}", difference.kind)?;
    writeln!(
        output,
        "    {}",
        serde_json::to_string(difference).map_err(io::Error::from)?
    )
}

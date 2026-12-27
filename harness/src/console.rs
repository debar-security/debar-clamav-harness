use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use harness_report::{Limit, Sha256};

use crate::clean::CleanJudgement;
use crate::difference::{Difference, DifferenceKind, short_hash};
use crate::expectations::Unmet;
use crate::printable_name::printable;
use crate::ratchet::{AdditionFailure, AdditionsJudgement, Judgement, PassingGround};
use crate::run::{ComparedInput, Judged, Outcome};

pub fn print_outcome(outcome: &Outcome, output: &mut impl Write) -> io::Result<()> {
    let names = names_of_inputs(outcome);
    match &outcome.judged {
        Judged::Differences(judgement) => print_differences(outcome, &names, judgement, output),
        Judged::CleanInputs(judgement) => print_clean(outcome, &names, judgement, output),
    }
}

pub fn print_failures(
    outcome: &Outcome,
    unmet: &[Unmet],
    output: &mut impl Write,
) -> io::Result<()> {
    let names = names_of_inputs(outcome);
    match &outcome.judged {
        Judged::Differences(judgement) => {
            print_new_differences(&names, judgement, output)?;
            print_failing_additions(&names, &judgement.additions, output)?;
        }
        Judged::CleanInputs(judgement) => print_false_positives(&names, judgement, output)?,
    }
    print_unmet_expectations(outcome, unmet, output)
}

fn names_of_inputs(outcome: &Outcome) -> BTreeMap<Sha256, &str> {
    outcome
        .compared
        .iter()
        .map(|input| (input.input, input.name.as_str()))
        .collect()
}

fn print_clean(
    outcome: &Outcome,
    names: &BTreeMap<Sha256, &str>,
    judgement: &CleanJudgement,
    output: &mut impl Write,
) -> io::Result<()> {
    print_false_positives(names, judgement, output)?;
    print_limits_only_debar_reached(outcome, output)?;
    print_limits_not_judged(outcome, output)?;
    writeln!(
        output,
        "{} clean inputs compared: {} false positives.",
        outcome.compared.len(),
        judgement.false_positives.len()
    )
}

fn print_false_positives(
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
    Ok(())
}

fn print_differences(
    outcome: &Outcome,
    names: &BTreeMap<Sha256, &str>,
    judgement: &Judgement,
    output: &mut impl Write,
) -> io::Result<()> {
    print_new_differences(names, judgement, output)?;
    print_section(output, names, "Known differences.", &judgement.known)?;
    print_section(
        output,
        names,
        "Known differences that no longer occur. Remove their lines from the known differences.",
        &judgement.no_longer_occurring,
    )?;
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

fn print_new_differences(
    names: &BTreeMap<Sha256, &str>,
    judgement: &Judgement,
    output: &mut impl Write,
) -> io::Result<()> {
    print_section(
        output,
        names,
        "New differences. Each fails the run: fix Debar, or add its line to the known differences once the difference is accepted; a verdict that names no detection of its class can only be fixed.",
        &judgement.new,
    )
}

fn print_additions(
    output: &mut impl Write,
    names: &BTreeMap<Sha256, &str>,
    additions: &AdditionsJudgement,
) -> io::Result<()> {
    print_failing_additions(names, additions, output)?;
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

fn print_failing_additions(
    names: &BTreeMap<Sha256, &str>,
    additions: &AdditionsJudgement,
    output: &mut impl Write,
) -> io::Result<()> {
    if !additions.failing.is_empty() {
        writeln!(
            output,
            "Additions that fail: detections only Debar makes that are not proved, objects only Debar reached whose kind is not admitted, and stronger verdicts no passing detection explains. Each fails the run: fix Debar. A detection passes when the reference makes it on the same content in its own run over the whole input with its limits raised; or, under an admitted kind of object only Debar reached, when an independent extractor finds the object in the input and the reference makes it on that object with no ancestor trusted; or, where the additions admit forgotten first parts, when both parts of its body lie in the input at a distance it allows, every database is a .ndb, and the reference makes it in every copy that leaves seven of the later first parts; or, where the additions admit programs turned off, when the reference makes it on the same object once the program that runs as its databases load is taken out of them; or, where the additions admit types never scanned, when the reference types the object so and reports nothing on it, there and alone, trusts neither it nor anything it lies in, and makes the detection on it alone when told it is binary data; or, under an admitted kind, by a person's decision on that one detection, recorded with its evidence."
        )?;
        for addition in &additions.failing {
            print_difference(output, names, &addition.difference)?;
            writeln!(output, "    fails: {}", failure_text(&addition.failure))?;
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
        AdditionFailure::ForgottenFirstPartNotAdmitted(confirmation) => {
            format!("no line of the additions admits a detection whose first part the reference forgets, though {confirmation}")
        }
        AdditionFailure::TypeNeverScannedNotAdmitted(confirmation) => {
            format!("no line of the additions admits a detection in an object of a type the reference never scans, though {confirmation}")
        }
        AdditionFailure::ProgramsTurnedOffNotAdmitted(confirmation) => {
            format!("no line of the additions admits a detection of a program that another turned off, though {confirmation}")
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

fn print_limits_only_debar_reached(outcome: &Outcome, output: &mut impl Write) -> io::Result<()> {
    let inputs_by_limit = inputs_by_limit(outcome, |input| {
        input
            .differences
            .iter()
            .filter_map(|difference| match difference.kind {
                DifferenceKind::LimitOnlyInDebar { limit } => Some(limit),
                _ => None,
            })
            .collect()
    });
    print_inputs_by_limit(
        output,
        "Limits only Debar reached, not judged in a clean-file run:",
        &inputs_by_limit,
    )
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
    let inputs_by_limit = inputs_by_limit(outcome, |input| input.limits_left_to_the_run.clone());
    print_inputs_by_limit(
        output,
        "Limits Debar reached that this run leaves unjudged: the run sets them, or does not alert on limits, or the reference spent its one shared limit alert on the input.",
        &inputs_by_limit,
    )
}

fn inputs_by_limit(
    outcome: &Outcome,
    limits_of: impl Fn(&ComparedInput) -> BTreeSet<Limit>,
) -> BTreeMap<Limit, BTreeSet<&str>> {
    let mut inputs_by_limit: BTreeMap<Limit, BTreeSet<&str>> = BTreeMap::new();
    for input in &outcome.compared {
        for limit in limits_of(input) {
            inputs_by_limit
                .entry(limit)
                .or_default()
                .insert(input.name.as_str());
        }
    }
    inputs_by_limit
}

fn print_inputs_by_limit(
    output: &mut impl Write,
    heading: &str,
    inputs_by_limit: &BTreeMap<Limit, BTreeSet<&str>>,
) -> io::Result<()> {
    if inputs_by_limit.is_empty() {
        return Ok(());
    }
    writeln!(output, "{heading}")?;
    for (limit, inputs) in inputs_by_limit {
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

pub fn print_unmet_expectations(
    outcome: &Outcome,
    unmet: &[Unmet],
    output: &mut impl Write,
) -> io::Result<()> {
    if unmet.is_empty() {
        return Ok(());
    }
    writeln!(
        output,
        "Expectations not met. Each fails the run whatever the known differences and additions say: Debar must report what is required of an input, and nothing on an input where it must claim none."
    )?;
    let names = names_of_inputs(outcome);
    for unmet in unmet {
        let name = names
            .get(&unmet.input())
            .copied()
            .unwrap_or("an input not compared");
        writeln!(output, "  {}: {unmet}", printable(name))?;
    }
    Ok(())
}

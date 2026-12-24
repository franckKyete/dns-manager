//! `dns-manager doctor`.

use std::fmt::Write as _;
use std::process::ExitCode;

use dns_manager_core::diagnostics::doctor::{DoctorReport, Severity};
use dns_manager_core::error::ExitCategory;
use dns_manager_core::paths::Paths;

use crate::api;
use crate::cli::{args::OutputArgs, client, output};
use crate::daemon::doctor::SharedDoctor;

pub fn run(args: &OutputArgs, paths: &Paths) -> ExitCode {
    let reply = client::get_after(paths, api::DOCTOR, SharedDoctor::LIMIT);
    let report = reply.as_ref().ok().map(client::Reply::data::<DoctorReport>);
    let printed = output::reply(args.json, reply, describe);
    match report {
        Some(Ok(report)) if has_failed(&report) => ExitCode::from(ExitCategory::Runtime.code()),
        // JSON is printed without a look at it, but it must not pass for a good report.
        Some(Err(error)) => ExitCode::from(error.code.exit_category().code()),
        _ => printed,
    }
}

fn count(report: &DoctorReport, severity: Severity) -> usize {
    let checks = report.checks.iter();
    checks.filter(|check| check.severity == severity).count()
}

fn has_failed(report: &DoctorReport) -> bool {
    report.severity == Severity::Fail || count(report, Severity::Fail) > 0
}

fn describe(report: &DoctorReport) -> String {
    let width = report.checks.iter().map(|check| check.id.chars().count());
    let width = width.max().unwrap_or_default();
    let indent = " ".repeat("UNKNOWN  ".len() + width + 2);
    let mut text = String::new();
    for check in &report.checks {
        let severity = match check.severity {
            Severity::Pass => "pass",
            Severity::Warn => "WARN",
            Severity::Fail => "FAIL",
            Severity::Unknown => "UNKNOWN",
        };
        let summary = indented(&check.summary, &indent);
        let _ = writeln!(text, "{severity:<7}  {:<width$}  {summary}", check.id);
        if let Some(hint) = &check.hint {
            let hint = indented(hint, &format!("{indent}   "));
            let _ = writeln!(text, "{indent}-> {hint}");
        }
    }
    let (failed, warned) = (count(report, Severity::Fail), count(report, Severity::Warn));
    let verdict = match (failed, warned) {
        (0, 0) if report.severity == Severity::Pass => "Everything is in order.".to_owned(),
        (0, 0) => "Some results are unknown to this version of the command.".to_owned(),
        (0, 1) => "Nothing is broken, but there is 1 warning.".to_owned(),
        (0, _) => format!("Nothing is broken, but there are {warned} warnings."),
        _ => format!("{failed} failed, {warned} with a warning."),
    };
    let _ = write!(text, "\n{verdict}");
    text
}

/// Puts `indent` before every line but the first.
fn indented(text: &str, indent: &str) -> String {
    text.trim_end().replace('\n', &format!("\n{indent}"))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn report(value: Value) -> DoctorReport {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn a_good_report_is_short() {
        let report = report(json!({
            "severity": "pass",
            "checks": [
                { "id": "units", "severity": "pass", "summary": "good", "hint": null },
                { "id": "port-53", "severity": "pass", "summary": "free", "hint": null },
            ],
        }));
        assert_eq!(
            describe(&report),
            "\
pass     units    good
pass     port-53  free

Everything is in order."
        );
        assert!(!has_failed(&report));
    }

    #[test]
    fn problems_stand_out_and_long_texts_keep_their_place() {
        let mut value = json!({
            "severity": "fail",
            "checks": [
                { "id": "config", "severity": "fail", "summary": "bad:\n  |\n1 | x\n", "hint": "a\nb" },
                { "id": "units", "severity": "warn", "summary": "slow", "hint": "wait" },
                { "id": "new", "severity": "of-the-future", "summary": "odd", "hint": null },
            ],
        });
        let broken = report(value.clone());
        assert_eq!(
            describe(&broken),
            "\
FAIL     config  bad:
                   |
                 1 | x
                 -> a
                    b
WARN     units   slow
                 -> wait
UNKNOWN  new     odd

1 failed, 1 with a warning."
        );
        assert!(has_failed(&broken));

        value["severity"] = "warn".into();
        value["checks"].as_array_mut().unwrap().remove(0);
        let warned = report(value);
        assert!(!has_failed(&warned));
        assert!(describe(&warned).ends_with("\nNothing is broken, but there is 1 warning."));
    }
}

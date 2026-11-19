use crate::parser::{Action, Category};

#[derive(Debug)]
pub(super) enum RecordKind<'a> {
    Ignored,
    Complete(&'a str),
    // strace split this call's output; a later "resumed" record supplies the rest.
    Unfinished(&'a str),
    Resumed { syscall: &'a str, suffix: &'a str },
}

#[derive(Debug)]
pub(super) struct Record<'a> {
    pub(super) pid: Option<u32>,
    pub(super) timestamp: Option<&'a str>,
    pub(super) kind: RecordKind<'a>,
}

pub(super) fn parse_record(line: &str) -> Option<Record<'_>> {
    let (pid, body) = split_pid(line.trim());
    let (timestamp, body) = split_timestamp(body);
    let kind = classify_record(body)?;

    Some(Record {
        pid,
        timestamp,
        kind,
    })
}

fn classify_record(body: &str) -> Option<RecordKind<'_>> {
    if body.is_empty() || body.starts_with("--- ") || body.starts_with("+++ ") {
        return Some(RecordKind::Ignored);
    }

    if let Some(prefix) = body.strip_suffix(" <unfinished ...>") {
        return Some(RecordKind::Unfinished(prefix));
    }

    if let Some(resumed) = body.strip_prefix("<... ") {
        let (syscall, suffix) = resumed.split_once(" resumed>")?;
        return Some(RecordKind::Resumed { syscall, suffix });
    }

    Some(RecordKind::Complete(body))
}

fn split_pid(line: &str) -> (Option<u32>, &str) {
    if let Some(rest) = line.strip_prefix("[pid ")
        && let Some((pid, body)) = rest.split_once(']')
        && let Ok(pid) = pid.trim().parse()
    {
        return (Some(pid), body.trim_start());
    }
    if let Some((pid, body)) = line.split_once(char::is_whitespace)
        && let Ok(pid) = pid.parse()
    {
        return (Some(pid), body.trim_start());
    }
    (None, line)
}

fn split_timestamp(line: &str) -> (Option<&str>, &str) {
    let Some((timestamp, body)) = line.split_once(char::is_whitespace) else {
        return (None, line);
    };

    if is_timestamp(timestamp) {
        (Some(timestamp), body.trim_start())
    } else {
        (None, line)
    }
}

fn is_timestamp(timestamp: &str) -> bool {
    let clock = match timestamp.split_once('.') {
        Some((clock, fraction)) => {
            if fraction.is_empty() || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
                return false;
            }
            clock
        }
        None => timestamp,
    };

    let mut parts = clock.split(':');
    let (Some(hours), Some(minutes), Some(seconds), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };

    is_time_component(hours, 23) && is_time_component(minutes, 59) && is_time_component(seconds, 60)
}

fn is_time_component(component: &str, maximum: u8) -> bool {
    component.len() == 2
        && component.bytes().all(|byte| byte.is_ascii_digit())
        && component.parse::<u8>().is_ok_and(|value| value <= maximum)
}

/// Uses the last separator so arguments may contain ` = `.
/// Assumes results do not contain that separator; argument syntax is not validated.
fn split_call_and_result(line: &str) -> Option<(&str, &str)> {
    line.rsplit_once(" = ")
}

pub(super) fn parse_action(
    pid: Option<u32>,
    timestamp: Option<&str>,
    line: &str,
) -> Option<Action> {
    let (call, result) = split_call_and_result(line)?;
    let (result, duration_seconds) = if let Some((prefix, suffix)) = result.rsplit_once(" <")
        && let Some(duration) = suffix
            .strip_suffix('>')
            .and_then(|duration| duration.parse::<f64>().ok())
            .filter(|duration| duration.is_finite() && *duration >= 0.0)
    {
        (prefix, Some(duration))
    } else {
        (result, None)
    };
    let call = call.trim_end().strip_suffix(')')?;
    let (syscall, arguments) = call.split_once('(')?;
    if syscall.is_empty()
        || !syscall
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return None;
    }
    let success = match result.split_whitespace().next()? {
        "?" => None,
        "-1" => Some(false),
        first
            if first.starts_with(|c: char| c.is_ascii_digit()) || first.parse::<i64>().is_ok() =>
        {
            Some(true)
        }
        _ => return None,
    };
    Some(Action {
        pid,
        timestamp: timestamp.map(str::to_owned),
        duration_seconds,
        category: Category::from_syscall(syscall),
        syscall: syscall.to_owned(),
        arguments: arguments.to_owned(),
        result: result.to_owned(),
        success,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_record_headers_and_kinds() {
        let record = parse_record("[pid 12] 12:00:00.000001 close( <unfinished ...>").unwrap();
        assert_eq!(record.pid, Some(12));
        assert_eq!(record.timestamp, Some("12:00:00.000001"));
        assert!(matches!(record.kind, RecordKind::Unfinished("close(")));

        let record = parse_record("12 12:00:00.000002 <... close resumed>3) = 0").unwrap();
        assert_eq!(record.pid, Some(12));
        assert_eq!(record.timestamp, Some("12:00:00.000002"));
        assert!(matches!(
            record.kind,
            RecordKind::Resumed {
                syscall: "close",
                suffix: "3) = 0"
            }
        ));

        let record = parse_record("close(3) = 0").unwrap();
        assert_eq!(record.pid, None);
        assert_eq!(record.timestamp, None);
        assert!(matches!(record.kind, RecordKind::Complete("close(3) = 0")));
    }

    #[test]
    fn distinguishes_ignored_records_from_malformed_resumptions() {
        for line in [
            "",
            "  ",
            "12:00:00.1 --- SIGCHLD {} ---",
            "12 +++ exited with 0 +++",
        ] {
            assert!(matches!(
                parse_record(line).unwrap().kind,
                RecordKind::Ignored
            ));
        }
        assert!(parse_record("12 <... malformed").is_none());
    }

    #[test]
    fn accepts_negative_non_error_returns_from_all_syscall_capture() {
        let action = parse_action(None, None, "fcntl(3, F_GETOWN) = -123").unwrap();
        assert_eq!(action.success, Some(true));
        assert_eq!(action.result, "-123");
    }

    #[test]
    fn preserves_invalid_duration_suffixes_in_results() {
        for duration in ["", "-0.1", "NaN", "inf", "-inf", "1e999", "invalid"] {
            let result = format!("0 <{duration}>");
            let line = format!("close(3) = {result}");
            let action = parse_action(None, None, &line).unwrap();
            assert_eq!(action.duration_seconds, None, "input {line:?}");
            assert_eq!(action.result, result, "input {line:?}");
            assert_eq!(action.success, Some(true), "input {line:?}");
        }
    }

    #[test]
    fn preserves_equals_and_parentheses_in_arguments() {
        let arguments = r#"1, "value) = 42", 11"#;
        let line = format!("write({arguments}) = 11 <0.0>");
        let action = parse_action(Some(12), Some("12:00:00"), &line).unwrap();
        assert_eq!(action.arguments, arguments);
        assert_eq!(action.result, "11");
        assert_eq!(action.duration_seconds, Some(0.0));
        assert_eq!(action.pid, Some(12));
        assert_eq!(action.timestamp.as_deref(), Some("12:00:00"));
    }

    #[test]
    fn preserves_descriptor_results_without_equals_separators() {
        for result in ["3</work/a b>", "3</work/a)b>", "3</work/é 文件>"] {
            let line = format!("openat(AT_FDCWD, \"/work/a = b\", O_RDONLY) = {result} <0.000001>");
            let action = parse_action(None, None, &line).unwrap();
            assert_eq!(action.result, result);
            assert_eq!(action.duration_seconds, Some(0.000_001));
            assert_eq!(action.success, Some(true));
        }
    }

    #[test]
    fn splits_after_nested_and_escaped_arguments() {
        for (syscall, arguments) in [
            ("write", r#"1, "value\") = 42", 12"#),
            ("write", r#"1, "ends in \\", 9"#),
            ("write", r#"3</work/a) = b"c>, "x", 1"#),
            ("write", r#"3</work/a\x3e) = b>, "x", 1"#),
            ("clone", "child_stack=NULL, flags=(1<<17)"),
            ("openat", r#"AT_FDCWD</work/(unfinished>, "x", O_RDONLY"#),
            (
                "connect",
                "3<TCP:[127.0.0.1:123->127.0.0.1:80]>, {sin_port=htons(80)}, 16",
            ),
            ("connect", "3, {sin_port=htons(80), flags=(1 | 2)}, 16"),
        ] {
            let line = format!("{syscall}({arguments})   = 0 <0.0>");
            let action = parse_action(None, None, &line).unwrap();
            assert_eq!(action.syscall, syscall);
            assert_eq!(action.arguments, arguments);
            assert_eq!(action.result, "0");
        }
    }

    #[test]
    fn leaves_argument_syntax_unvalidated() {
        for line in [
            r#"write(1, "unterminated) = 1"#,
            "close(3</work/unfinished) = 0",
            "connect(3, htons(80) = 0",
        ] {
            assert!(parse_action(None, None, line).is_some(), "{line}");
        }
    }

    #[test]
    fn rejects_missing_call_boundaries_or_results() {
        for line in [
            "close(3)",
            "close(3 = 0",
            "close(3) trailing = 0",
            "close(3) = ",
        ] {
            assert!(parse_action(None, None, line).is_none(), "{line}");
        }
    }

    #[test]
    fn splits_at_the_last_equals_separator() {
        assert_eq!(
            split_call_and_result("write(1, \"a = b\", 5) = 5"),
            Some(("write(1, \"a = b\", 5)", "5"))
        );
        assert_eq!(
            split_call_and_result("openat(AT_FDCWD, \"a\", O_RDONLY) = 3</work/a = b>"),
            Some(("openat(AT_FDCWD, \"a\", O_RDONLY) = 3</work/a", "b>"))
        );
    }

    #[test]
    fn leaves_invalid_timestamps_unconsumed() {
        for timestamp in [
            "24:00:00",
            "12:60:00",
            "12:00:61",
            "1:02:03",
            "01:2:03",
            "01:02:3",
            "12:00",
            "12:00:00:00",
            "12:00:00.",
            "12:00:00.1.2",
            "12:00:00.-1",
            "12:00:00.abc",
            "12:00:00.１２",
            "１２:00:00",
            "+1:00:00",
        ] {
            let line = format!("{timestamp} exit_group(0) = ?");
            assert_eq!(split_timestamp(&line), (None, line.as_str()));
        }
    }
}

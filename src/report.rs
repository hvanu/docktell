//! Serializable analysis results and fallible, escaped terminal summaries.

use std::io::{self, Write};

use serde::Serialize;

use crate::parser::Trace;

const PREVIEW_LIMIT: usize = 4096;
const SUMMARY_ITEM_LIMIT: usize = 100;

/// Distinguishes guest completion from interruption, deadlines, and analysis failures.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Exited,
    TimedOut,
    Interrupted,
    Failed,
}

/// A final writable-layer change, not a content diff or a transient action.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct FileChange {
    pub path: String,
    pub kind: String,
}

/// Captured evidence and collection diagnostics, including whether cleanup succeeded.
#[derive(Debug, Serialize)]
pub(crate) struct Report {
    pub schema_version: u32,
    pub container_id: String,
    pub image: String,
    pub image_id: String,
    pub command: Vec<String>,
    pub network_enabled: bool,
    pub outcome: Outcome,
    pub exit_code: Option<i64>,
    pub duration_ms: u128,
    pub oom_killed: bool,
    pub container_removed: bool,
    pub stdout: String,
    pub stderr: String,
    pub output_truncated: bool,
    pub raw_trace: String,
    pub trace: Trace,
    pub filesystem_changes: Vec<FileChange>,
    pub warnings: Vec<String>,
}

impl Report {
    /// Maps the outcome to a CLI exit status, prioritizing failed container cleanup.
    #[must_use]
    pub(crate) fn status(&self) -> u8 {
        if !self.container_removed {
            return 125;
        }
        match self.outcome {
            Outcome::TimedOut => 124,
            Outcome::Interrupted => 130,
            Outcome::Failed => 125,
            Outcome::Exited => self
                .exit_code
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(125),
        }
    }

    /// Writes bounded evidence previews, escaping text controlled by the guest.
    ///
    /// # Errors
    /// Returns the writer's I/O error if any part of the summary cannot be written.
    pub(crate) fn write_summary(&self, mut writer: impl Write) -> io::Result<()> {
        writeln!(writer, "--")?;
        writeln!(
            writer,
            "Outcome: {:?} (exit code: {})",
            self.outcome,
            self.exit_code
                .map_or_else(|| "unknown".into(), |code| code.to_string())
        )?;
        writeln!(writer, "Stdout (escaped): {:?}", preview(&self.stdout))?;
        writeln!(writer, "Stderr (escaped): {:?}", preview(&self.stderr))?;
        writeln!(writer, "---")?;
        writeln!(
            writer,
            "Network: {}",
            if self.network_enabled {
                "enabled (bridge)"
            } else {
                "disabled"
            }
        )?;
        writeln!(
            writer,
            "Table text is escaped ASCII and clipped at 96 characters; full observations are in JSON."
        )?;
        self.write_syscalls(&mut writer)?;
        self.write_file_accesses(&mut writer)?;
        self.write_network(&mut writer)?;
        let totals = &self.trace.activity.file_totals;
        writeln!(
            writer,
            "\nIntermediate file activity (distinct observed paths):"
        )?;
        writeln!(
            writer,
            "  Files created (estimate): {}",
            totals.created_estimate
        )?;
        writeln!(writer, "  Files written: {}", totals.written)?;
        writeln!(writer, "  Files deleted: {}", totals.deleted)?;

        writeln!(
            writer,
            "\nFinal filesystem changes ({} paths; first {SUMMARY_ITEM_LIMIT} shown):",
            self.filesystem_changes.len()
        )?;
        if self.filesystem_changes.is_empty() {
            writeln!(writer, "  None observed.")?;
        }
        for change in self.filesystem_changes.iter().take(SUMMARY_ITEM_LIMIT) {
            writeln!(writer, "  {} {:?}", change.kind, change.path)?;
        }
        for warning in &self.warnings {
            writeln!(writer, "Warning: {warning:?}")?;
        }
        Ok(())
    }

    fn write_syscalls(&self, writer: &mut impl Write) -> io::Result<()> {
        let metrics = &self.trace.activity.syscalls;
        let total_seconds: f64 = metrics.values().map(|m| m.seconds).sum();
        let total_calls: u64 = metrics.values().map(|m| m.calls).sum();
        let timed_calls: u64 = metrics.values().map(|m| m.timed_calls).sum();
        writeln!(
            writer,
            "\nSyscall metrics (all {total_calls} parsed calls; {timed_calls} timed):"
        )?;
        writeln!(
            writer,
            "Time is summed syscall duration, not CPU time; missing durations are excluded."
        )?;
        let mut metrics: Vec<_> = metrics.iter().collect();
        metrics.sort_by(|(a_name, a), (b_name, b)| {
            b.seconds
                .total_cmp(&a.seconds)
                .then_with(|| a_name.cmp(b_name))
        });
        let rows: Vec<_> = metrics
            .iter()
            .map(|(name, metric)| {
                [
                    if total_seconds > 0.0 && metric.timed_calls > 0 {
                        format!("{:.2}", metric.seconds / total_seconds * 100.0)
                    } else {
                        "-".into()
                    },
                    if metric.timed_calls > 0 {
                        format!("{:.6}", metric.seconds)
                    } else {
                        "-".into()
                    },
                    metric.calls.to_string(),
                    metric.errors.to_string(),
                    if metric.error_returns.is_empty() {
                        "-".into()
                    } else {
                        metric
                            .error_returns
                            .iter()
                            .map(|(errno, count)| format!("{errno}({count})"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    (*name).clone(),
                ]
            })
            .collect();
        write_table(
            writer,
            [
                "% time",
                "seconds",
                "calls",
                "errors",
                "error_ret_string",
                "syscall",
            ],
            &rows,
            &[0, 1, 2, 3],
        )?;
        if self.trace.unparsed_lines > 0 || self.trace.unfinished_calls > 0 {
            writeln!(
                writer,
                "Incomplete evidence: {} unparsed lines, {} unfinished calls.",
                self.trace.unparsed_lines, self.trace.unfinished_calls
            )?;
        }
        if self.trace.actions_truncated {
            writeln!(
                writer,
                "Metrics include calls beyond the retained-action limit; capture itself remains bounded."
            )?;
        }
        Ok(())
    }

    fn write_file_accesses(&self, writer: &mut impl Write) -> io::Result<()> {
        writeln!(
            writer,
            "\nFirst 10 file accesses ({} observed paths; completion order):",
            self.trace.activity.file_access_count
        )?;
        writeln!(
            writer,
            "Executable paths follow successful execs and inherited processes; '-' means unknown."
        )?;
        let rows: Vec<_> = self
            .trace
            .activity
            .file_accesses
            .iter()
            .take(10)
            .map(|file| {
                [
                    file.timestamp.clone().unwrap_or_else(|| "-".into()),
                    file.pid.map_or_else(|| "-".into(), |pid| pid.to_string()),
                    file.executable.clone().unwrap_or_else(|| "-".into()),
                    file.syscall.clone(),
                    file.filepath.clone(),
                    file.ret_int
                        .map_or_else(|| "-".into(), |value| value.to_string()),
                    if file.ret_str.is_empty() {
                        "-".into()
                    } else {
                        file.ret_str.clone()
                    },
                ]
            })
            .collect();
        write_table(
            writer,
            [
                "timestamp",
                "pid",
                "executable",
                "syscall",
                "filepath",
                "ret_int",
                "ret_str",
            ],
            &rows,
            &[1, 5],
        )?;
        if self.trace.activity.attribution_truncated {
            writeln!(
                writer,
                "Executable tracking reached its process limit; attribution may be incomplete."
            )?;
        }
        Ok(())
    }

    fn write_network(&self, writer: &mut impl Write) -> io::Result<()> {
        let network = &self.trace.network;
        writeln!(
            writer,
            "\nDNS queries ({} observed; first {SUMMARY_ITEM_LIMIT} shown):",
            network.dns_queries.len()
        )?;
        writeln!(
            writer,
            "Plaintext port-53 questions only; encrypted, truncated, or unavailable payloads are not inferred."
        )?;
        let queries: Vec<_> = network
            .dns_queries
            .iter()
            .take(SUMMARY_ITEM_LIMIT)
            .map(|query| {
                [
                    query.timestamp.clone().unwrap_or_else(|| "-".into()),
                    query.pid.map_or_else(|| "-".into(), |pid| pid.to_string()),
                    query.name.clone(),
                    query.query_type.clone(),
                    query.server.clone(),
                    query.transport.clone(),
                    query.status.clone(),
                ]
            })
            .collect();
        write_table(
            writer,
            [
                "timestamp",
                "pid",
                "query",
                "type",
                "server",
                "transport",
                "status",
            ],
            &queries,
            &[1],
        )?;
        writeln!(
            writer,
            "\nIP connection attempts ({} observed; first {SUMMARY_ITEM_LIMIT} shown):",
            network.connections.len()
        )?;
        writeln!(
            writer,
            "Includes failed attempts; pending does not mean connected. UDP sends do not prove a connection."
        )?;
        let connections: Vec<_> = network
            .connections
            .iter()
            .take(SUMMARY_ITEM_LIMIT)
            .map(|connection| {
                [
                    connection.timestamp.clone().unwrap_or_else(|| "-".into()),
                    connection
                        .pid
                        .map_or_else(|| "-".into(), |pid| pid.to_string()),
                    connection.ip.clone(),
                    connection.port.to_string(),
                    connection.syscall.clone(),
                    connection.status.clone(),
                    connection.result.clone(),
                ]
            })
            .collect();
        write_table(
            writer,
            [
                "timestamp",
                "pid",
                "ip",
                "port",
                "syscall",
                "status",
                "result",
            ],
            &connections,
            &[1, 3],
        )?;
        writeln!(writer, "{}", crate::network::NETWORK_LIMITATIONS)?;
        if network.truncated {
            writeln!(
                writer,
                "Network observation/state limits reached; these tables may be incomplete."
            )?;
        }
        Ok(())
    }
}

fn write_table<const N: usize>(
    writer: &mut impl Write,
    headers: [&str; N],
    rows: &[[String; N]],
    right_align: &[usize],
) -> io::Result<()> {
    let rows: Vec<[String; N]> = rows
        .iter()
        .map(|row| std::array::from_fn(|index| table_cell(&row[index])))
        .collect();
    let widths: [usize; N] = std::array::from_fn(|index| {
        rows.iter()
            .map(|row| row[index].len())
            .max()
            .unwrap_or(0)
            .max(headers[index].len())
    });
    for (index, header) in headers.iter().enumerate() {
        if index > 0 {
            write!(writer, " | ")?;
        }
        write!(writer, "{header:<width$}", width = widths[index])?;
    }
    writeln!(writer)?;
    for (index, width) in widths.iter().enumerate() {
        if index > 0 {
            write!(writer, "-+-")?;
        }
        write!(writer, "{}", "-".repeat(*width))?;
    }
    writeln!(writer)?;
    for row in &rows {
        for (index, cell) in row.iter().enumerate() {
            if index > 0 {
                write!(writer, " | ")?;
            }
            if right_align.contains(&index) {
                write!(writer, "{cell:>width$}", width = widths[index])?;
            } else {
                write!(writer, "{cell:<width$}", width = widths[index])?;
            }
        }
        writeln!(writer)?;
    }
    if rows.is_empty() {
        writeln!(writer, "  None observed.")?;
    }
    Ok(())
}

fn table_cell(text: &str) -> String {
    const CELL_LIMIT: usize = 96;
    let mut cell = String::new();
    for character in text.chars() {
        if character == '|' {
            cell.push_str("\\x7c");
        } else {
            cell.extend(character.escape_default());
        }
        if cell.len() > CELL_LIMIT {
            cell.truncate(CELL_LIMIT);
            cell.push_str("...");
            break;
        }
    }
    cell
}

fn preview(text: &str) -> &str {
    let mut end = text.len().min(PREVIEW_LIMIT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn report(outcome: Outcome) -> Report {
        Report {
            schema_version: 1,
            container_id: "test-container".into(),
            image: "test-image".into(),
            image_id: "sha256:test".into(),
            command: vec!["true".into()],
            network_enabled: false,
            outcome,
            exit_code: Some(0),
            duration_ms: 0,
            oom_killed: false,
            container_removed: true,
            stdout: String::new(),
            stderr: String::new(),
            output_truncated: false,
            raw_trace: String::new(),
            trace: Trace::default(),
            filesystem_changes: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn status_preserves_guest_codes_and_prioritizes_cleanup_failure() {
        for (outcome, status) in [
            (Outcome::Exited, 0),
            (Outcome::TimedOut, 124),
            (Outcome::Interrupted, 130),
            (Outcome::Failed, 125),
        ] {
            let mut report = report(outcome);
            assert_eq!(report.status(), status, "{outcome:?}");
            report.container_removed = false;
            assert_eq!(report.status(), 125, "cleanup failed: {outcome:?}");
        }
        let mut report = report(Outcome::Exited);
        for (code, status) in [
            (None, 125),
            (Some(-1), 125),
            (Some(7), 7),
            (Some(255), 255),
            (Some(256), 125),
        ] {
            report.exit_code = code;
            assert_eq!(report.status(), status, "guest exit code {code:?}");
        }
    }

    #[test]
    fn summary_preserves_format_and_escapes_guest_text() {
        let mut report = report(Outcome::Exited);
        report.stdout = "hello\n\u{1b}[31m".into();
        report.stderr = "problem\r".into();
        report.warnings.push("warning\n".into());
        let mut output = Vec::new();
        report.write_summary(&mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.starts_with(concat!(
            "--\n",
            "Outcome: Exited (exit code: 0)\n",
            "Stdout (escaped): \"hello\\n\\u{1b}[31m\"\n",
            "Stderr (escaped): \"problem\\r\"\n",
            "---\n",
            "Network: disabled\n",
        )));
        let sections = [
            "Stdout (escaped)",
            "Stderr (escaped)",
            "Syscall metrics",
            "First 10 file accesses",
            "DNS queries",
            "IP connection attempts",
            "Intermediate file activity",
            "Final filesystem changes",
        ];
        let positions: Vec<_> = sections
            .iter()
            .map(|section| output.find(section).unwrap())
            .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(output.contains("None observed."));
        assert!(output.ends_with("Warning: \"warning\\n\"\n"));
        assert!(!output.contains('\u{1b}'));
    }

    #[test]
    fn summary_shows_transient_files_before_empty_final_changes() {
        let mut report = report(Outcome::Exited);
        report.trace = crate::parser::parse(concat!(
            "1 openat(AT_FDCWD</work>, \"file.tmp\", O_WRONLY|O_CREAT, 0666) = 3</work/file.tmp>\n",
            "1 unlinkat(AT_FDCWD</work>, \"file.tmp\", 0) = 0\n",
        ));
        let mut output = Vec::new();
        report.write_summary(&mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains(concat!(
            "Intermediate file activity (distinct observed paths):\n",
            "  Files created (estimate): 1\n",
            "  Files written: 0\n",
            "  Files deleted: 1\n",
        )));
        assert!(
            output.find("Intermediate file activity").unwrap()
                < output.find("Final filesystem changes (0 paths").unwrap()
        );
    }

    #[test]
    fn summary_shows_empty_streams_and_unavailable_exit_code() {
        let mut report = report(Outcome::Failed);
        report.exit_code = None;
        let mut output = Vec::new();
        report.write_summary(&mut output).unwrap();
        assert!(String::from_utf8(output).unwrap().starts_with(concat!(
            "--\n",
            "Outcome: Failed (exit code: unknown)\n",
            "Stdout (escaped): \"\"\n",
            "Stderr (escaped): \"\"\n",
            "---\n",
        )));
    }

    #[test]
    fn summary_returns_output_errors() {
        let report = report(Outcome::Exited);
        let mut buffer = [0; 8];
        let error = report.write_summary(&mut buffer[..]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn summary_bounds_lists_and_stream_previews() {
        let mut report = report(Outcome::Exited);
        report.filesystem_changes = (0..101)
            .map(|index| FileChange {
                path: format!("/work/{index}"),
                kind: "added".into(),
            })
            .collect();
        report.trace = crate::parser::parse(&"1 write(1, \"x\", 1) = 1\n".repeat(101));
        report.stdout = "x".repeat(PREVIEW_LIMIT + 1);
        let mut output = Vec::new();
        report.write_summary(&mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("  added ").count(), SUMMARY_ITEM_LIMIT);
        assert!(output.contains("Syscall metrics (all 101 parsed calls; 0 timed)"));
        assert!(!output.contains("time="));
        assert!(!output.contains("/work/100"));
        assert!(output.contains(&format!(
            "Stdout (escaped): {:?}",
            "x".repeat(PREVIEW_LIMIT)
        )));
    }

    #[test]
    fn ascii_table_aligns_numbers_and_escapes_cells() {
        let rows = [["a".into(), "2".into()], ["long".into(), "100".into()]];
        let mut output = Vec::new();
        write_table(&mut output, ["name", "n"], &rows, &[1]).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            concat!(
                "name | n  \n",
                "-----+----\n",
                "a    |   2\n",
                "long | 100\n",
            )
        );
        assert_eq!(table_cell("a|b\n\u{1b}é"), "a\\x7cb\\n\\u{1b}\\u{e9}");
        assert_eq!(table_cell(&"x".repeat(200)).len(), 99);
    }

    #[test]
    fn metrics_are_sorted_by_time_with_complete_error_counts() {
        let mut report = report(Outcome::Exited);
        report.trace = crate::parser::parse(concat!(
            "1 write(1, \"x\", 1) = 1 <0.25>\n",
            "1 open(\"a\", O_RDONLY) = -1 ENOENT (No such file) <0.75>\n",
            "1 open(\"b\", O_RDONLY) = -1 EACCES (Permission denied)\n",
        ));
        let mut output = Vec::new();
        report.write_syscalls(&mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        let rows: Vec<Vec<_>> = output
            .lines()
            .filter(|line| line.contains('|'))
            .skip(1)
            .map(|line| line.split('|').map(str::trim).collect())
            .collect();
        assert_eq!(
            rows[0],
            [
                "75.00",
                "0.750000",
                "2",
                "2",
                "EACCES(1), ENOENT(1)",
                "open"
            ]
        );
        assert_eq!(rows[1], ["25.00", "0.250000", "1", "0", "-", "write"]);
    }

    #[test]
    fn summary_renders_dns_questions_and_failed_connection_attempts() {
        let mut report = report(Outcome::Exited);
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        let mut escaped = String::new();
        for byte in query {
            write!(escaped, "\\x{byte:02x}").unwrap();
        }
        report.trace = crate::parser::parse(&format!(
            concat!(
                "1 12:00:00.123456 sendto(3<UDP:[123]>, \"{}\", {}, 0, {{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr(\"8.8.8.8\")}}, 16) = {} <0.001>\n",
                "1 12:00:00.234567 connect(4<TCP:[124]>, {{sa_family=AF_INET6, sin6_port=htons(443), inet_pton(AF_INET6, \"2001:db8::1\", &sin6_addr)}}, 28) = -1 ENETUNREACH (Network is unreachable) <0.002>\n",
            ),
            escaped,
            query.len(),
            query.len()
        ));
        let mut output = Vec::new();
        report.write_network(&mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("DNS queries (1 observed"), "{output}");
        assert!(output.contains("example.com"));
        assert!(output.contains("8.8.8.8"));
        assert!(output.contains("IP connection attempts (1 observed"));
        assert!(output.contains("2001:db8::1"));
        assert!(output.contains("failure"));
        assert!(output.contains("ENETUNREACH"));
        assert!(output.is_ascii());
    }

    #[test]
    fn summary_shows_only_ten_file_accesses() {
        let mut report = report(Outcome::Exited);
        let mut trace = String::new();
        for index in 0..12 {
            writeln!(
                trace,
                "1 12:00:00.123456 open(\"/file{index}\", O_RDONLY) = 3</file{index}>"
            )
            .unwrap();
        }
        report.trace = crate::parser::parse(&trace);
        let mut output = Vec::new();
        report.write_file_accesses(&mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("12 observed paths"));
        assert!(output.contains("/file9"));
        assert!(!output.contains("/file10"));
        assert!(!output.contains("/file11"));
        assert!(output.contains("12:00:00.123456"));
    }

    #[test]
    fn preview_preserves_utf8_boundaries() {
        let text = "€".repeat(2000);
        assert_eq!(preview(&text).len(), 4095);
    }
}

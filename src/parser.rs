use std::{collections::HashMap, str::Lines};

use serde::Serialize;

use crate::parser_grammar::{self, Record, RecordKind};

/// Bounds retained actions while allowing accounting to continue through the full trace.
const MAX_ACTIONS: usize = 10_000;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Category {
    Filesystem,
    Io,
    Network,
    Process,
    Other,
}

#[derive(Debug, Serialize)]
pub(super) struct Action {
    pub(super) pid: Option<u32>,
    pub(super) timestamp: Option<String>,
    pub(super) duration_seconds: Option<f64>,
    pub(super) category: Category,
    pub(super) syscall: String,
    pub(super) arguments: String,
    pub(super) result: String,
    pub(super) success: Option<bool>,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct Trace {
    pub(super) actions: Vec<Action>,
    pub(super) activity: crate::activity::Activity,
    pub(super) network: crate::network::NetworkSummary,
    pub(super) unparsed_lines: usize,
    // Starts overwritten or still pending at EOF; not a syscall failure count.
    pub(super) unfinished_calls: usize,
    pub(super) actions_truncated: bool,
}

#[derive(Debug)]
struct PendingCall<'a> {
    timestamp: Option<&'a str>,
    prefix: &'a str,
}

/// Assembles split calls by tracee and retains actions in completion order.
#[derive(Debug)]
pub(super) struct Parser<'a> {
    lines: Lines<'a>,
    // One split call per tracee (PID/TID); None groups records without a PID prefix.
    pending: HashMap<Option<u32>, PendingCall<'a>>,
    // Accumulated actions in completion order, plus parse and truncation accounting.
    trace: Trace,
}

impl<'a> Parser<'a> {
    pub(super) fn new(data: &'a str) -> Self {
        Self {
            lines: data.lines(),
            pending: HashMap::new(),
            trace: Trace::default(),
        }
    }

    pub(super) fn parse(mut self) -> Trace {
        while let Some(line) = self.lines.next() {
            match parser_grammar::parse_record(line) {
                Some(record) => self.assemble_record(record),
                None => self.trace.unparsed_lines += 1,
            }
        }

        self.trace.unfinished_calls += self.pending.len();
        self.trace
    }

    fn assemble_record(&mut self, record: Record<'a>) {
        let Record {
            pid,
            timestamp,
            kind,
        } = record;

        match kind {
            RecordKind::Ignored => {}
            RecordKind::Complete(body) => self.record_action(pid, timestamp, body),
            RecordKind::Unfinished(prefix) => {
                let previous = self.pending.insert(pid, PendingCall { timestamp, prefix });
                if previous.is_some() {
                    self.trace.unfinished_calls += 1;
                }
            }
            RecordKind::Resumed { syscall, suffix } => self.resume_call(pid, syscall, suffix),
        }
    }

    fn resume_call(&mut self, pid: Option<u32>, syscall: &str, suffix: &str) {
        let Some(pending) = self.pending.remove(&pid) else {
            self.trace.unparsed_lines += 1;
            return;
        };

        // A mismatched resumption consumes the start, just like a malformed completion.
        let started_syscall = pending.prefix.split_once('(').map(|(name, _)| name);
        if started_syscall != Some(syscall) {
            self.trace.unparsed_lines += 1;
            return;
        }

        let joined = format!("{}{suffix}", pending.prefix);
        self.record_action(pid, pending.timestamp, &joined);
    }

    fn record_action(&mut self, pid: Option<u32>, timestamp: Option<&str>, body: &str) {
        match parser_grammar::parse_action(pid, timestamp, body) {
            Some(action) => {
                self.trace.activity.observe(&action);
                self.trace.network.observe(&action);
                if self.trace.actions.len() < MAX_ACTIONS {
                    self.trace.actions.push(action);
                } else {
                    self.trace.actions_truncated = true;
                }
            }
            None => self.trace.unparsed_lines += 1,
        }
    }
}

/// Parses a trace, counting malformed records without stopping at the first error.
pub(super) fn parse(text: &str) -> Trace {
    Parser::new(text).parse()
}

impl Category {
    pub(super) fn from_syscall(syscall: &str) -> Self {
        match syscall {
            "write" | "writev" | "pwrite64" => Category::Io,
            "socket" | "socketpair" | "connect" | "accept" | "accept4" | "bind" | "listen"
            | "sendto" | "sendmsg" | "sendmmsg" | "recvfrom" | "recvmsg" | "recvmmsg"
            | "shutdown" | "getsockname" | "getpeername" | "getsockopt" | "setsockopt" => {
                Category::Network
            }
            "execve" | "execveat" | "fork" | "vfork" | "clone" | "clone3" | "wait4" | "waitid"
            | "exit" | "exit_group" | "kill" | "tgkill" | "tkill" => Category::Process,
            "open" | "openat" | "openat2" | "creat" | "stat" | "lstat" | "fstat" | "stat64"
            | "lstat64" | "fstat64" | "newfstatat" | "fstatat64" | "statx" | "access"
            | "faccessat" | "faccessat2" | "readlink" | "readlinkat" | "chdir" | "fchdir"
            | "getcwd" | "rename" | "renameat" | "renameat2" | "unlink" | "unlinkat" | "mkdir"
            | "mkdirat" | "rmdir" | "link" | "linkat" | "symlink" | "symlinkat" | "truncate"
            | "truncate64" | "ftruncate" | "chmod" | "fchmod" | "fchmodat" | "fchmodat2"
            | "chown" | "lchown" | "fchown" | "fchownat" | "utime" | "utimes" | "futimesat"
            | "utimensat" | "mknod" | "mknodat" | "statfs" | "statfs64" | "mount" | "umount2"
            | "getxattr" | "lgetxattr" | "setxattr" | "lsetxattr" | "listxattr" | "llistxattr"
            | "removexattr" | "lremovexattr" => Category::Filesystem,
            _ => Category::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_timestamp_precision_and_pid_variants() {
        for timestamp in [
            "00:00:00",
            "16:27:25.0",
            "16:27:25.072149",
            "23:59:60.123456789",
        ] {
            for (prefix, pid) in [("", None), ("12 ", Some(12)), ("[pid 12] ", Some(12))] {
                let text = format!(
                    "{prefix}{timestamp}\topenat(AT_FDCWD, \"/tmp/file\", O_RDONLY) = 3\r\n"
                );
                let trace = parse(&text);
                assert_eq!(trace.unparsed_lines, 0, "{text}");
                assert_eq!(trace.actions.len(), 1);
                assert_eq!(trace.actions[0].pid, pid);
                assert_eq!(trace.actions[0].timestamp.as_deref(), Some(timestamp));
                assert!(trace.actions[0].arguments.contains("/tmp/file"));
            }
        }
    }

    #[test]
    fn rejects_invalid_timestamps_without_consuming_the_next_line() {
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
            let trace = parse(&format!("{line}\n12:00:00.000001 exit_group(0) = ?"));
            assert_eq!(trace.unparsed_lines, 1, "{timestamp}");
            assert_eq!(trace.actions.len(), 1);
            assert_eq!(
                trace.actions[0].timestamp.as_deref(),
                Some("12:00:00.000001")
            );
        }
    }

    #[test]
    fn fractional_resumed_calls_keep_the_start_timestamp_and_completion_order() {
        let trace = parse(concat!(
            "[pid 12] 23:59:59.999999 wait4(13,  <unfinished ...>\r\n",
            "13 00:00:00.000001 exit_group(0) = ?\r\n",
            "00:00:00.000002 --- SIGCHLD {si_signo=SIGCHLD} ---\r\n",
            "13 00:00:00.000003 +++ exited with 0 +++\r\n",
            "[pid 12] 00:00:01.000001 <... wait4 resumed>NULL, 0, NULL) = 13 <1.000002>",
        ));
        assert_eq!(trace.unparsed_lines, 0);
        assert_eq!(trace.unfinished_calls, 0);
        assert_eq!(trace.actions.len(), 2);
        assert_eq!(trace.actions[0].pid, Some(13));
        assert_eq!(trace.actions[1].pid, Some(12));
        assert_eq!(
            trace.actions[1].timestamp.as_deref(),
            Some("23:59:59.999999")
        );
        assert_eq!(trace.actions[1].arguments, "13, NULL, 0, NULL");
        assert_eq!(trace.actions[1].duration_seconds, Some(1.000002));
    }

    #[test]
    fn preserves_pending_call_accounting_for_malformed_records() {
        let trace = parse(concat!(
            "1 openat( <unfinished ...>\n",
            "1 close( <unfinished ...>\n",
            "1 <... malformed\n",
            "1 <... openat resumed>) = 0\n",
            "1 <... close resumed>) = 0\n",
            "2 read( <unfinished ...>\n",
            "write(1,  <unfinished ...>\n",
            "<... write resumed>\"hello\", 5) = 5\n",
        ));
        assert_eq!(trace.unparsed_lines, 3);
        assert_eq!(trace.unfinished_calls, 2);
        assert_eq!(trace.actions.len(), 1);
        assert_eq!(trace.actions[0].syscall, "write");
        assert_eq!(trace.actions[0].pid, None);
    }

    #[test]
    fn does_not_report_truncation_for_malformed_records_at_the_limit() {
        let mut text = "close(3) = 0\n".repeat(MAX_ACTIONS);
        text.push_str(concat!(
            "garbage\n",
            "1 close( <unfinished ...>\n",
            "1 <... close resumed>3) = invalid\n",
            "+++ exited with 0 +++\n",
        ));
        let trace = parse(&text);
        assert_eq!(trace.actions.len(), MAX_ACTIONS);
        assert!(!trace.actions_truncated);
        assert_eq!(trace.unparsed_lines, 2);
        assert_eq!(trace.unfinished_calls, 0);
    }

    #[test]
    fn empty_input_and_ignored_lines_have_no_accounting_effects() {
        for text in [
            "",
            "\n \n\t\r\n",
            "+++ exited with 0 +++\n--- SIGCHLD {} ---\n",
        ] {
            let trace = parse(text);
            assert!(trace.actions.is_empty(), "input {text:?}");
            assert_eq!(trace.unparsed_lines, 0, "input {text:?}");
            assert_eq!(trace.unfinished_calls, 0, "input {text:?}");
            assert!(!trace.actions_truncated, "input {text:?}");
        }
    }

    #[test]
    fn keeps_counting_records_after_the_action_limit() {
        let mut text = "unlink(\"/tmp/file\") = 0\n".repeat(MAX_ACTIONS);
        text.push_str(concat!(
            "1 12:00:00.000001 close( <unfinished ...>\n",
            "1 12:00:00.000002 <... close resumed>3) = 0\n",
            "garbage\n",
            "2 read( <unfinished ...>\n",
        ));
        let trace = parse(&text);
        assert_eq!(trace.actions.len(), MAX_ACTIONS);
        assert!(trace.actions_truncated);
        assert_eq!(trace.unparsed_lines, 1);
        assert_eq!(trace.unfinished_calls, 1);
    }

    #[test]
    fn preserves_arguments_and_distinguishes_failures() {
        let trace = parse(concat!(
            "12 openat(AT_FDCWD</work>, \"a\\\"b\", O_WRONLY|O_CREAT, 0666) = 3</work/a\"b>\n",
            "12 connect(3<TCP:[123]>, {sa_family=AF_INET, sin_port=htons(80)}, 16) = -1 ENETUNREACH (Network is unreachable)\n",
            "12 exit_group(7) = ?\n",
        ));
        assert_eq!(trace.actions.len(), 3);
        assert_eq!(trace.actions[0].success, Some(true));
        assert!(trace.actions[0].arguments.contains("O_WRONLY|O_CREAT"));
        assert_eq!(trace.actions[1].category, Category::Network);
        assert_eq!(trace.actions[1].success, Some(false));
        assert_eq!(trace.actions[2].success, None);
    }

    #[test]
    fn parses_timestamps_and_durations_without_changing_results() {
        let trace = parse(concat!(
            "12 14:17:54 openat(AT_FDCWD, \"/tmp/file\", O_RDONLY) = 3</tmp/file> <0.000042>\n",
            "[pid 12] 14:17:55 connect(3, {}, 16) = -1 ENETUNREACH (Network is unreachable) <0.001234>\n",
            "14:17:56 exit_group(0) = ?\n",
            "12 14:17:56 +++ exited with 0 +++\n",
            "14:17:56 --- SIGCHLD {si_signo=SIGCHLD} ---\n",
        ));
        assert_eq!(trace.unparsed_lines, 0);
        assert_eq!(trace.actions.len(), 3);
        assert_eq!(trace.actions[0].timestamp.as_deref(), Some("14:17:54"));
        assert_eq!(trace.actions[0].duration_seconds, Some(0.000042));
        assert_eq!(trace.actions[0].result, "3</tmp/file>");
        assert_eq!(trace.actions[1].success, Some(false));
        assert_eq!(trace.actions[1].duration_seconds, Some(0.001234));
        assert_eq!(trace.actions[2].pid, None);
        assert_eq!(trace.actions[2].timestamp.as_deref(), Some("14:17:56"));
        assert_eq!(trace.actions[2].duration_seconds, None);
    }

    #[test]
    fn timed_resumed_calls_keep_the_start_timestamp() {
        let trace = parse(concat!(
            "12 23:59:59 wait4(13,  <unfinished ...>\n",
            "13 00:00:00 exit_group(0) = ?\n",
            "12 00:00:01 <... wait4 resumed>NULL, 0, NULL) = 13 <2.000123>\n",
        ));
        assert_eq!(trace.unparsed_lines, 0);
        assert_eq!(trace.unfinished_calls, 0);
        assert_eq!(trace.actions.len(), 2);
        assert_eq!(trace.actions[1].timestamp.as_deref(), Some("23:59:59"));
        assert_eq!(trace.actions[1].duration_seconds, Some(2.000123));
        assert_eq!(trace.actions[1].arguments, "13, NULL, 0, NULL");
        assert_eq!(trace.actions[1].result, "13");
    }

    #[test]
    fn untimed_records_have_no_timing_and_preserve_descriptor_results() {
        let trace = parse("openat(AT_FDCWD, \"/tmp/a b\", O_RDONLY) = 3</tmp/a b>\n");
        assert_eq!(trace.actions[0].timestamp, None);
        assert_eq!(trace.actions[0].duration_seconds, None);
        assert_eq!(trace.actions[0].result, "3</tmp/a b>");
    }

    #[test]
    fn counts_unsupported_result_separators_in_resumed_calls() {
        let trace = parse(concat!(
            "12 12:00:00 openat(AT_FDCWD, \"/work/a) = b\", O_RDONLY <unfinished ...>\n",
            "12 12:00:01 <... openat resumed>) = 3</work/a) = b> <1.0>\n",
        ));
        assert_eq!(trace.unparsed_lines, 1);
        assert_eq!(trace.unfinished_calls, 0);
        assert!(trace.actions.is_empty());
    }

    #[test]
    fn accepts_strace_column_alignment() {
        let trace = parse("10 exit_group(7)                       = ?\n");
        assert_eq!(trace.actions.len(), 1);
        assert_eq!(trace.actions[0].syscall, "exit_group");
        assert_eq!(trace.unparsed_lines, 0);
    }

    #[test]
    fn joins_interleaved_calls_by_pid() {
        let trace = parse(concat!(
            "[pid 12] clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>\n",
            "13 execve(\"/bin/true\", [\"true\"], 0x123) = 0\n",
            "[pid 12] <... clone resumed>) = 13\n",
        ));
        assert_eq!(trace.actions.len(), 2);
        assert_eq!(trace.actions[1].pid, Some(12));
        assert_eq!(
            trace.actions[1].arguments,
            "child_stack=NULL, flags=SIGCHLD"
        );
        assert_eq!(trace.unfinished_calls, 0);
    }

    #[test]
    fn discloses_missing_and_malformed_records() {
        let trace = parse(concat!(
            "1 openat( <unfinished ...>\n",
            "2 <... connect resumed>) = 0\n",
            "garbage\n",
            "+++ exited with 0 +++\n",
            "--- SIGCHLD {si_signo=SIGCHLD} ---\n",
        ));
        assert_eq!(trace.unparsed_lines, 2);
        assert_eq!(trace.unfinished_calls, 1);
        assert!(trace.actions.is_empty());
    }

    #[test]
    fn aggregates_syscalls_after_the_retained_action_limit() {
        let mut text = "write(1, \"x\", 1) = 1 <0.125>\n".repeat(MAX_ACTIONS);
        text.push_str("open(\"/late-file\", O_RDONLY) = -1 ENOENT (No such file) <0.5>\n");
        let trace = parse(&text);
        assert!(trace.actions_truncated);
        assert_eq!(trace.activity.syscalls["write"].calls, MAX_ACTIONS as u64);
        assert_eq!(trace.activity.syscalls["open"].errors, 1);
        assert_eq!(trace.activity.file_accesses[0].filepath, "/late-file");
    }

    #[test]
    fn accepts_unprefixed_records_and_limits_actions() {
        let trace = parse(&"unlink(\"/tmp/file\") = 0\n".repeat(MAX_ACTIONS + 1));
        assert_eq!(trace.actions.len(), MAX_ACTIONS);
        assert!(trace.actions_truncated);
        assert_eq!(trace.actions[0].pid, None);
    }
}

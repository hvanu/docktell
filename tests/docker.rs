use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

use serde_json::Value;
use tempfile::tempdir;

fn analyze(options: &[&str], command: &[&str], stdin: &[u8]) -> (i32, Value) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("report.json");
    let mut child = Command::new(env!("CARGO_BIN_EXE_docktell"))
        .args(["run", "--report"])
        .arg(&path)
        .args(options)
        .arg("--")
        .args(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let output = child.wait_with_output().unwrap();
    let report: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(
        report.get("error").is_none(),
        "{report}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(report["container_removed"], true, "{report}");
    assert_eq!(
        report["trace"]["unparsed_lines"], 0,
        "{}",
        report["raw_trace"]
    );
    (output.status.code().unwrap(), report)
}

fn calls(report: &Value, syscall: &str) -> bool {
    report["trace"]["actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["syscall"] == syscall)
}

#[test]
#[ignore = "requires a Linux Docker daemon and docktell-analysis:0.1"]
fn observes_transient_files_children_and_exit_status() {
    let (status, report) = analyze(
        &[],
        &[
            "sh",
            "-c",
            "echo transient > temporary; rm temporary; echo kept > kept; mv kept renamed; /bin/true; exit 7",
        ],
        b"",
    );
    assert_eq!(status, 7);
    assert_eq!(report["outcome"], "exited");
    assert!(calls(&report, "execve"));
    assert!(calls(&report, "unlinkat"));
    let actions = report["trace"]["actions"].as_array().unwrap();
    assert!(actions.iter().all(|action| action["timestamp"].is_string()));
    assert!(actions.iter().any(|action| {
        action["duration_seconds"]
            .as_f64()
            .is_some_and(|duration| duration >= 0.0)
    }));
    let changes = report["filesystem_changes"].as_array().unwrap();
    assert!(
        changes
            .iter()
            .any(|c| c["path"] == "/work/renamed" && c["kind"] == "added")
    );
    assert!(!changes.iter().any(|c| c["path"] == "/work/temporary"));
    assert!(
        !changes
            .iter()
            .any(|c| c["path"].as_str().unwrap().starts_with("/usr")),
        "{changes:?}"
    );
}

#[test]
#[ignore = "requires a Linux Docker daemon and docktell-analysis:0.1"]
fn runs_python_scripts() {
    let (status, report) = analyze(
        &[],
        &["python3", "-"],
        b"from pathlib import Path\nPath('/work/python.txt').write_text('hello')\nprint('python works')\n",
    );
    assert_eq!(status, 0);
    assert_eq!(report["stdout"], "python works\n");
    assert!(
        report["filesystem_changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["path"] == "/work/python.txt" && c["kind"] == "added")
    );
}

#[test]
#[ignore = "requires a Linux Docker daemon and docktell-analysis:0.1"]
fn forwards_piped_script_and_copies_local_file() {
    let (status, report) = analyze(
        &[],
        &["sh", "-s"],
        b"printf piped; echo sample > /work/piped\n",
    );
    assert_eq!(status, 0);
    assert_eq!(report["stdout"], "piped");
    let dir = tempdir().unwrap();
    let sample = dir.path().join("sample.sh");
    fs::write(&sample, "printf '%s' \"$1\"\n").unwrap();
    let (status, report) = analyze(
        &["--file", sample.to_str().unwrap()],
        &["sh", "/sample/sample.sh", "literal $HOME; value"],
        b"",
    );
    assert_eq!(status, 0);
    assert_eq!(report["stdout"], "literal $HOME; value");
    assert!(
        !report["filesystem_changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["path"].as_str().unwrap().starts_with("/sample"))
    );
}

#[test]
#[ignore = "requires a Linux Docker daemon and docktell-analysis:0.1"]
fn enforces_nonroot_capabilities_and_no_host_socket() {
    let (status, report) = analyze(
        &[],
        &[
            "sh",
            "-c",
            "id -u; grep -E '^(CapEff|NoNewPrivs|Seccomp):' /proc/self/status; test ! -S /var/run/docker.sock; test ! -w /etc/passwd",
        ],
        b"",
    );
    assert_eq!(status, 0);
    let output = report["stdout"].as_str().unwrap();
    assert!(output.contains("65532\n"));
    assert!(output.contains("CapEff:\t0000000000000000"));
    assert!(output.contains("NoNewPrivs:\t1"));
    assert!(output.contains("Seccomp:\t2"));
}

#[test]
#[ignore = "requires a Linux Docker daemon and docktell-analysis:0.1"]
fn toggles_network_and_records_loopback_connection_attempts() {
    for enabled in [false, true] {
        let options = if enabled { vec!["--network"] } else { vec![] };
        let (_, report) = analyze(
            &options,
            &[
                "sh",
                "-c",
                "cat /proc/net/route; curl --noproxy '*' --connect-timeout 1 http://127.0.0.1:9",
            ],
            b"",
        );
        assert_eq!(report["network_enabled"], enabled);
        assert_eq!(report["stdout"].as_str().unwrap().contains("eth0"), enabled);
        assert!(calls(&report, "connect"));
        assert!(
            report["trace"]["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["category"] == "network"
                    && a["arguments"].as_str().unwrap().contains("127.0.0.1"))
        );
    }
}

#[test]
#[ignore = "requires a Linux Docker daemon and docktell-analysis:0.1"]
fn deadline_stops_descendants_and_retains_evidence() {
    let (status, report) = analyze(
        &["--timeout", "2"],
        &["sh", "-c", "echo started > /work/started; sleep 60 & wait"],
        b"",
    );
    assert_eq!(status, 124);
    assert_eq!(report["outcome"], "timed_out");
    assert!(
        report["filesystem_changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["path"] == "/work/started")
    );
}

#[test]
#[ignore = "requires a Linux Docker daemon and docktell-analysis:0.1"]
fn interruption_cleans_up_the_container() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("report.json");
    let mut child = Command::new(env!("CARGO_BIN_EXE_docktell"))
        .args(["run", "--report"])
        .arg(&path)
        .args(["--", "sleep", "60"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    loop {
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "container not created: {line}"
        );
        if line.contains("Analysis container:") {
            break;
        }
        line.clear();
    }
    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(child.wait().unwrap().code(), Some(130));
    let report: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(report["outcome"], "interrupted");
    assert_eq!(report["container_removed"], true);
}

#[test]
#[ignore = "requires a Linux Docker daemon and docktell-analysis:0.1"]
fn bounds_guest_output() {
    let (status, report) = analyze(&[], &["head", "-c", "1100000", "/dev/zero"], b"");
    assert_eq!(status, 0);
    assert_eq!(report["output_truncated"], true);
    assert_eq!(report["stdout"].as_str().unwrap().len(), 1024 * 1024);
}

#[test]
#[ignore = "requires a Linux Docker daemon and docktell-analysis:0.1"]
fn missing_trace_is_not_reported_as_success() {
    let (status, report) = analyze(&[], &["rm", "/trace/events.log"], b"");
    assert_eq!(status, 125);
    assert_eq!(report["outcome"], "failed");
    assert!(
        report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("Trace collection failed"))
    );
}

#[test]
#[ignore = "requires a Linux Docker daemon and docktell-analysis:0.1"]
fn closed_stdout_preserves_report_and_returns_analyzer_failure() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("report.json");
    let mut child = Command::new(env!("CARGO_BIN_EXE_docktell"))
        .args(["run", "--report"])
        .arg(&path)
        .args(["--", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(125));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("write terminal summary"), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
    let report: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(report["container_removed"], true, "{report}");
    assert_eq!(report["outcome"], "exited", "{report}");
    assert_eq!(report["exit_code"], 0, "{report}");
}

#[test]
fn refuses_to_overwrite_reports() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("report.json");
    fs::write(&path, "existing evidence").unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_docktell"))
        .args(["run", "--report"])
        .arg(&path)
        .args(["--", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(125));
    assert_eq!(
        fs::read_to_string(Path::new(&path)).unwrap(),
        "existing evidence"
    );
}

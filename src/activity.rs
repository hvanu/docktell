//! Aggregates every parsed call while retaining only the first ten file accesses.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;

use crate::{
    parser::Action,
    trace_text::{arguments, quoted_bytes, return_value},
};

const FILE_ACCESS_LIMIT: usize = 10;
const PROCESS_LIMIT: usize = 10_000;

#[derive(Debug, Default, Serialize)]
pub(crate) struct SyscallMetrics {
    pub calls: u64,
    pub errors: u64,
    pub seconds: f64,
    pub timed_calls: u64,
    pub error_returns: BTreeMap<String, u64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct FileAccess {
    pub timestamp: Option<String>,
    pub pid: Option<u32>,
    pub executable: Option<String>,
    pub syscall: String,
    pub filepath: String,
    pub ret_int: Option<i64>,
    pub ret_str: String,
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct FileTotals {
    pub created_estimate: usize,
    pub written: usize,
    pub deleted: usize,
}

#[derive(Debug, Default, Serialize)]
pub(crate) struct Activity {
    pub syscalls: BTreeMap<String, SyscallMetrics>,
    pub file_accesses: Vec<FileAccess>,
    pub file_access_count: u64,
    pub file_totals: FileTotals,
    pub attribution_truncated: bool,
    #[serde(skip)]
    executables: HashMap<Option<u32>, String>,
    #[serde(skip)]
    created_paths: HashSet<String>,
    #[serde(skip)]
    written_paths: HashSet<String>,
    #[serde(skip)]
    deleted_paths: HashSet<String>,
}

impl Activity {
    pub(crate) fn observe(&mut self, action: &Action) {
        let metrics = self.syscalls.entry(action.syscall.clone()).or_default();
        metrics.calls += 1;
        if let Some(duration) = action.duration_seconds {
            metrics.seconds += duration;
            metrics.timed_calls += 1;
        }
        let (ret_int, ret_str) = return_value(&action.result);
        if action.success == Some(false) {
            metrics.errors += 1;
            let errno = ret_str.split_whitespace().next().unwrap_or("unknown");
            *metrics.error_returns.entry(errno.to_owned()).or_default() += 1;
        }

        let args = arguments(&action.arguments);
        let paths = file_paths(&action.syscall, &args);
        self.observe_file_totals(action, &args, ret_int);
        if matches!(action.syscall.as_str(), "execve" | "execveat") && action.success == Some(true)
        {
            self.executables.remove(&action.pid);
            if let Some(path) = paths.first() {
                self.remember_executable(action.pid, path.clone());
            }
        }
        if matches!(
            action.syscall.as_str(),
            "clone" | "clone3" | "fork" | "vfork"
        ) && let Some(child) = ret_int
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0)
            && let Some(executable) = self.executables.get(&action.pid).cloned()
        {
            // A child's own exec may complete before the parent's clone resumes.
            if !self.executables.contains_key(&Some(child)) {
                self.remember_executable(Some(child), executable);
            }
        }
        for path in paths {
            self.file_access_count += 1;
            if self.file_accesses.len() < FILE_ACCESS_LIMIT {
                self.file_accesses.push(FileAccess {
                    timestamp: action.timestamp.clone(),
                    pid: action.pid,
                    executable: self.executables.get(&action.pid).cloned(),
                    syscall: action.syscall.clone(),
                    filepath: path,
                    ret_int,
                    ret_str: ret_str.to_owned(),
                });
            }
        }
        if matches!(action.syscall.as_str(), "exit" | "exit_group") {
            self.executables.remove(&action.pid);
        }
    }

    fn remember_executable(&mut self, pid: Option<u32>, executable: String) {
        if self.executables.len() < PROCESS_LIMIT || self.executables.contains_key(&pid) {
            self.executables.insert(pid, executable);
        } else {
            self.attribution_truncated = true;
        }
    }

    fn observe_file_totals(&mut self, action: &Action, args: &[&str], ret: Option<i64>) {
        if action.success != Some(true) || !ret.is_some_and(|value| value >= 0) {
            return;
        }
        let syscall = action.syscall.as_str();
        match syscall {
            "open" | "openat" | "openat2" | "creat" => {
                let path_index = usize::from(matches!(syscall, "openat" | "openat2"));
                let flags = match syscall {
                    "creat" => "O_CREAT|O_TRUNC",
                    "openat2" => args
                        .get(2)
                        .and_then(|arg| arg.strip_prefix("{flags="))
                        .and_then(|arg| arg.split([',', '}']).next())
                        .unwrap_or(""),
                    _ => args.get(path_index + 1).copied().unwrap_or(""),
                };
                let has_flag = |flag| flags.split('|').any(|value| value.trim() == flag);
                // O_TMPFILE names a directory, not the anonymous file it creates.
                let path = if has_flag("O_TMPFILE") {
                    descriptor_path(&action.result)
                } else {
                    descriptor_path(&action.result).or_else(|| file_path(syscall, args, path_index))
                };
                if let Some(path) = path {
                    if has_flag("O_CREAT") || has_flag("O_TMPFILE") {
                        self.created_paths.insert(path.clone());
                    }
                    if has_flag("O_TRUNC") {
                        self.written_paths.insert(path);
                    }
                }
            }
            "link" | "linkat" | "symlink" | "symlinkat" | "mknod" | "mknodat" => {
                let index = match syscall {
                    "linkat" => 3,
                    "symlinkat" => 2,
                    "mknod" => 0,
                    _ => 1,
                };
                if let Some(path) = file_path(syscall, args, index) {
                    self.created_paths.insert(path);
                }
            }
            "unlink" | "unlinkat" => {
                if syscall == "unlinkat"
                    && args.get(2).is_some_and(|flags| {
                        flags.split('|').any(|flag| flag.trim() == "AT_REMOVEDIR")
                    })
                {
                    return;
                }
                if let Some(path) = file_path(syscall, args, usize::from(syscall == "unlinkat")) {
                    self.deleted_paths.insert(path);
                }
            }
            "truncate" | "truncate64" => {
                if let Some(path) = file_path(syscall, args, 0) {
                    self.written_paths.insert(path);
                }
            }
            "ftruncate" | "ftruncate64" | "write" | "writev" | "pwrite64" | "pwritev"
            | "pwritev2" | "sendfile" | "sendfile64" | "copy_file_range" | "splice" => {
                if ret == Some(0) && !matches!(syscall, "ftruncate" | "ftruncate64") {
                    return;
                }
                let index = if matches!(syscall, "copy_file_range" | "splice") {
                    2
                } else {
                    0
                };
                if let Some(path) = args.get(index).and_then(|arg| descriptor_path(arg)) {
                    self.written_paths.insert(path);
                }
            }
            _ => {}
        }
        self.file_totals.created_estimate = self.created_paths.len();
        self.file_totals.written = self.written_paths.len();
        self.file_totals.deleted = self.deleted_paths.len();
    }
}

fn file_paths(syscall: &str, args: &[&str]) -> Vec<String> {
    let indices: &[usize] = match syscall {
        "rename" | "link" => &[0, 1],
        "renameat" | "renameat2" | "linkat" => &[1, 3],
        "symlinkat" => &[2],
        "symlink" | "openat" | "openat2" | "newfstatat" | "fstatat64" | "statx" | "faccessat"
        | "faccessat2" | "readlinkat" | "unlinkat" | "mkdirat" | "fchmodat" | "fchmodat2"
        | "fchownat" | "utimensat" | "futimesat" | "mknodat" | "execveat" => &[1],
        "open" | "creat" | "stat" | "lstat" | "stat64" | "lstat64" | "access" | "readlink"
        | "chdir" | "unlink" | "mkdir" | "rmdir" | "truncate" | "truncate64" | "chmod"
        | "chown" | "lchown" | "utime" | "utimes" | "mknod" | "statfs" | "statfs64"
        | "getxattr" | "lgetxattr" | "setxattr" | "lsetxattr" | "listxattr" | "llistxattr"
        | "removexattr" | "lremovexattr" | "umount2" | "execve" => &[0],
        "fstat" | "fstat64" | "fchmod" | "fchown" | "ftruncate" | "ftruncate64" | "fchdir"
        | "fstatfs" | "fstatfs64" | "fgetxattr" | "fsetxattr" | "flistxattr" | "fremovexattr"
        | "getdents" | "getdents64" | "read" | "readv" | "pread64" | "preadv" | "preadv2"
        | "write" | "writev" | "pwrite64" | "pwritev" | "pwritev2" => {
            return args
                .first()
                .and_then(|arg| descriptor_path(arg))
                .into_iter()
                .collect();
        }
        _ => return Vec::new(),
    };
    indices
        .iter()
        .filter_map(|&index| file_path(syscall, args, index))
        .collect()
}

fn file_path(syscall: &str, args: &[&str], index: usize) -> Option<String> {
    let argument = args.get(index)?;
    let (bytes, suffix) = quoted_bytes(argument)?;
    if suffix.trim_start().starts_with("...") {
        return None;
    }
    let path = String::from_utf8_lossy(&bytes).into_owned();
    if path.is_empty() {
        return index
            .checked_sub(1)
            .and_then(|fd| args.get(fd))
            .and_then(|fd| descriptor_path(fd));
    }
    // Preserve relative paths unless a dirfd annotation supplies their actual base.
    if !path.starts_with('/')
        && index > 0
        && syscall.contains("at")
        && let Some(base) = descriptor_path(args[index - 1])
    {
        return Some(format!("{}/{path}", base.trim_end_matches('/')));
    }
    Some(path)
}

fn descriptor_path(argument: &str) -> Option<String> {
    let (_, path) = argument.split_once('<')?;
    let path = path.strip_suffix('>')?;
    path.starts_with('/').then(|| path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observe(text: &str) -> Activity {
        let mut activity = Activity::default();
        for action in crate::parser::parse(text).actions {
            activity.observe(&action);
        }
        activity
    }

    #[test]
    fn counts_calls_errors_and_available_durations() {
        let activity = observe(concat!(
            "1 openat(AT_FDCWD, \"a\", O_RDONLY) = -1 ENOENT (No such file) <0.25>\n",
            "1 openat(AT_FDCWD, \"b\", O_RDONLY) = 3 <0.75>\n",
            "1 openat(AT_FDCWD, \"c\", O_RDONLY) = -1 EACCES (Permission denied)\n",
        ));
        let metrics = &activity.syscalls["openat"];
        assert_eq!(metrics.calls, 3);
        assert_eq!(metrics.errors, 2);
        assert_eq!(metrics.timed_calls, 2);
        assert!((metrics.seconds - 1.0).abs() < f64::EPSILON);
        assert_eq!(metrics.error_returns["ENOENT"], 1);
        assert_eq!(metrics.error_returns["EACCES"], 1);
    }

    #[test]
    fn counts_distinct_transient_paths_not_operations() {
        let activity = observe(concat!(
            "1 openat(AT_FDCWD</work>, \"file.tmp\", O_WRONLY|O_CREAT, 0666) = 3</work/file.tmp>\n",
            "1 write(3</work/file.tmp>, \"a\", 1) = 1\n",
            "1 write(3</work/file.tmp>, \"b\", 1) = 1\n",
            "1 unlinkat(AT_FDCWD</work>, \"file.tmp\", 0) = 0\n",
            "2 openat(AT_FDCWD</work>, \"file.tmp\", O_WRONLY|O_CREAT, 0666) = 3</work/file.tmp>\n",
            "2 unlink(\"/work/file.tmp\") = 0\n",
        ));
        assert_eq!(activity.file_totals.created_estimate, 1);
        assert_eq!(activity.file_totals.written, 1);
        assert_eq!(activity.file_totals.deleted, 1);
        let json = serde_json::to_value(&activity).unwrap();
        assert_eq!(json["file_totals"]["created_estimate"], 1);
        assert!(json.get("created_paths").is_none());
    }

    #[test]
    fn ignores_failed_operations_empty_writes_pipes_sockets_and_directories() {
        let activity = observe(concat!(
            "1 open(\"/work/failed\", O_CREAT|O_WRONLY, 0666) = -1 EACCES (Permission denied)\n",
            "1 open(\"/work/existing\", O_WRONLY) = 3</work/existing>\n",
            "1 write(3</work/existing>, \"\", 0) = 0\n",
            "1 write(3</work/existing>, \"a\", 1) = -1 EBADF (Bad file descriptor)\n",
            "1 write(1<pipe:[123]>, \"a\", 1) = 1\n",
            "1 write(4<TCP:[127.0.0.1:42->127.0.0.1:80]>, \"a\", 1) = 1\n",
            "1 write(5, \"a\", 1) = 1\n",
            "1 unlink(\"/work/missing\") = -1 ENOENT (No such file)\n",
            "1 mkdir(\"/work/dir\", 0777) = 0\n",
            "1 unlinkat(AT_FDCWD</work>, \"dir\", AT_REMOVEDIR) = 0\n",
            "1 openat(AT_FDCWD</work>, \".\", O_RDWR|O_TMPFILE, 0600) = 3\n",
        ));
        assert_eq!(activity.file_totals.created_estimate, 0);
        assert_eq!(activity.file_totals.written, 0);
        assert_eq!(activity.file_totals.deleted, 0);
    }

    #[test]
    fn counts_creation_variants_truncation_and_transfer_destinations() {
        let activity = observe(concat!(
            "1 creat(\"/work/a\", 0600) = 3</work/a>\n",
            "1 openat2(AT_FDCWD</work>, \"b\", {flags=O_WRONLY|O_CREAT|O_TRUNC, mode=0600, resolve=0}, 24) = 4</work/b>\n",
            "1 pwritev2(4</work/b>, [{iov_base=\"a\", iov_len=1}], 1, 0, 0) = 1\n",
            "1 linkat(AT_FDCWD</work>, \"a\", 5</work>, \"link\", 0) = 0\n",
            "1 symlinkat(\"a\", 5</work>, \"symlink\") = 0\n",
            "1 truncate(\"/work/c\", 0) = 0\n",
            "1 ftruncate(6</work/d>, 0) = 0\n",
            "1 copy_file_range(3</work/a>, NULL, 7</work/e>, NULL, 1, 0) = 1\n",
            "1 sendfile(8</work/f>, 3</work/a>, NULL, 1) = 1\n",
            "1 splice(3</work/a>, NULL, 9</work/g>, NULL, 1, 0) = 1\n",
        ));
        assert_eq!(activity.file_totals.created_estimate, 4);
        assert_eq!(activity.file_totals.written, 7);
        assert_eq!(activity.file_totals.deleted, 0);
    }

    #[test]
    fn file_totals_cover_calls_beyond_retained_actions() {
        let mut text = "1 write(3</work/a>, \"x\", 1) = 1\n".repeat(10_001);
        text.push_str(concat!(
            "1 openat(AT_FDCWD</work>, \"b\", O_WRONLY|O_CREAT, 0666) = 4</work/b>\n",
            "1 write(4</work/b>, \"x\", 1) = 1\n",
            "1 unlinkat(AT_FDCWD</work>, \"b\", 0) = 0\n",
        ));
        let trace = crate::parser::parse(&text);
        assert!(trace.actions_truncated);
        assert_eq!(trace.activity.file_totals.created_estimate, 1);
        assert_eq!(trace.activity.file_totals.written, 2);
        assert_eq!(trace.activity.file_totals.deleted, 1);
    }

    #[test]
    fn attributes_children_and_only_successful_execs() {
        let activity = observe(concat!(
            "1 execve(\"/bin/sh\", [], NULL) = 0\n",
            "1 clone(child_stack=NULL, flags=SIGCHLD) = 2\n",
            "2 openat(AT_FDCWD</work>, \"a\", O_RDONLY) = 3</work/a>\n",
            "2 execve(\"/missing\", [], NULL) = -1 ENOENT (No such file)\n",
            "2 execve(\"/bin/cat\", [], NULL) = 0\n",
            "2 write(3</work/a>, \"x\", 1) = 1\n",
        ));
        let files = &activity.file_accesses;
        assert_eq!(files[1].filepath, "/work/a");
        assert_eq!(files[1].executable.as_deref(), Some("/bin/sh"));
        assert_eq!(files[1].ret_int, Some(3));
        assert_eq!(files[1].ret_str, "</work/a>");
        assert_eq!(files[2].executable.as_deref(), Some("/bin/sh"));
        assert_eq!(files[4].executable.as_deref(), Some("/bin/cat"));
    }

    #[test]
    fn resolves_multiple_paths_and_descriptor_accesses() {
        let activity = observe(concat!(
            "1 renameat(3</old>, \"a\", 4</new>, \"b\") = 0\n",
            "1 getdents64(4</new>, [], 1024) = 0\n",
            "1 write(5<TCP:[127.0.0.1:42->127.0.0.1:80]>, \"x\", 1) = 1\n",
        ));
        let paths: Vec<_> = activity
            .file_accesses
            .iter()
            .map(|file| file.filepath.as_str())
            .collect();
        assert_eq!(paths, ["/old/a", "/new/b", "/new"]);
        assert_eq!(activity.file_access_count, 3);
    }

    #[test]
    fn unknown_successful_exec_does_not_keep_old_attribution() {
        let activity = observe(concat!(
            "1 execve(\"/bin/sh\", [], NULL) = 0\n",
            "1 execve(\"/truncated\"..., [], NULL) = 0\n",
            "1 open(\"file\", O_RDONLY) = 3\n",
        ));
        assert!(activity.file_accesses[1].executable.is_none());
    }

    #[test]
    fn preserves_unknown_attribution_and_bounds_files() {
        let activity = observe(&"1 open(\"file\", O_RDONLY) = 3\n".repeat(12));
        assert_eq!(activity.file_accesses.len(), 10);
        assert_eq!(activity.file_access_count, 12);
        assert!(activity.file_accesses[0].executable.is_none());
    }
}

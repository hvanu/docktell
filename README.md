# Docktell

Run a Linux command, script, or binary in a disposable Docker container and inspect its observed behavior. 

## Usage

```
 ./docktell run  --network -- uv tool install ruff
 ```

```
Running docktell with command 'uv tool install ruff'
Analysis container: b9df701357e42b8e1872e17093fa06209b532e8da4734567bf6d46c92c5f0f2c
--
Outcome: Exited (exit code: 153)
Stdout (escaped): ""
Stderr (escaped): "Resolved 1 package in 287ms\nDownloading ruff (9.8MiB)\n"
---
Network: enabled (bridge)


Syscall metrics (all 2936 parsed calls; 2927 timed):
Time is summed syscall duration, not CPU time.
% time | seconds  | calls | errors | error_ret_string         | syscall          
-------+----------+-------+--------+--------------------------+------------------
 76.67 | 1.425414 |   171 |     19 | EAGAIN(18), ETIMEDOUT(1) | futex            
 13.54 | 0.251655 |   298 |      0 | -                        | epoll_pwait      
  5.96 | 0.110758 |    10 |      0 | -                        | ppoll            
  0.80 | 0.014912 |   441 |      0 | -                        | recvfrom         
  0.63 | 0.011681 |   172 |      1 | EAGAIN(1)                | read             
  0.36 | 0.006742 |   292 |     58 | ENOENT(58)               | newfstatat       
  0.26 | 0.004755 |   173 |     25 | ENOENT(25)               | openat           
  0.21 | 0.003927 |    79 |      1 | EFBIG(1)                 | write            
  0.16 | 0.002935 |   118 |      0 | -                        | mmap             
  0.15 | 0.002855 |   169 |      0 | -                        | close            
  0.14 | 0.002522 |    38 |     12 | EEXIST(1), ENOENT(11)    | mkdirat          
  0.12 | 0.002216 |    10 |      0 | -                        | clone            
  0.11 | 0.002025 |   144 |      0 | -                        | fstat            
  0.09 | 0.001686 |    69 |      0 | -                        | munmap           
  0.08 | 0.001569 |    97 |      0 | -                        | fcntl            
  0.08 | 0.001541 |   111 |      2 | ESPIPE(2)                | lseek            
  0.08 | 0.001421 |    84 |     78 | ENOTTY(78)               | ioctl            
  0.08 | 0.001414 |    36 |      0 | -                        | writev           
  0.07 | 0.001231 |     4 |      0 | -                        | execve           
  0.06 | 0.001198 |    86 |      0 | -                        | rt_sigaction     
  0.04 | 0.000819 |    43 |      0 | -                        | getdents64       
  0.03 | 0.000596 |    36 |      0 | -                        | rt_sigprocmask   
  0.03 | 0.000498 |    18 |      0 | -                        | setsockopt       
  0.03 | 0.000472 |    27 |      0 | -                        | mprotect         
  0.02 | 0.000341 |    22 |      0 | -                        | brk              
  0.02 | 0.000293 |    19 |      0 | -                        | sigaltstack      
  0.01 | 0.000264 |    12 |      3 | ENOENT(3)                | unlinkat         
  0.01 | 0.000262 |     6 |      0 | -                        | sendto           
  0.01 | 0.000245 |     9 |      1 | EINVAL(1)                | madvise          
  0.01 | 0.000211 |    12 |      7 | EINVAL(5), ENOENT(2)     | readlinkat       
  0.01 | 0.000205 |     3 |      3 | EINPROGRESS(3)           | connect          
  0.01 | 0.000205 |     9 |      3 | EAGAIN(3)                | recvmsg          
  0.01 | 0.000179 |     9 |      0 | -                        | getrandom        
  0.01 | 0.000168 |     7 |      0 | -                        | epoll_ctl        
  0.01 | 0.000160 |     6 |      0 | -                        | socket           
  0.01 | 0.000141 |     4 |      0 | -                        | symlinkat               
  0.00 | 0.000091 |     3 |      0 | -                        | renameat         
  0.00 | 0.000087 |     3 |      0 | -                        | getpeername      
  0.00 | 0.000085 |     3 |      0 | -                        | getsockname      
  0.00 | 0.000085 |     4 |      0 | -                        | prctl            
  0.00 | 0.000083 |     3 |      0 | -                        | getsockopt       
  0.00 | 0.000065 |     2 |      0 | -                        | shutdown         
  0.00 | 0.000064 |     3 |      0 | -                        | renameat2        
  0.00 | 0.000063 |     3 |      0 | -                        | wait4                                
  0.00 | 0.000051 |     3 |      0 | -                        | fchmod           
  0.00 | 0.000051 |     3 |      0 | -                        | flock            
  0.00 | 0.000047 |     2 |      0 | -                        | prlimit64        
  0.00 | 0.000037 |     2 |      1 | ENOENT(1)                | faccessat        
     - |        - |     3 |      0 | -                        | exit             
     - |        - |     3 |      0 | -                        | exit_group       

First 10 file accesses (922 observed paths; completion order):
Executable paths follow successful execs and inherited processes; '-' means unknown.
timestamp       | pid | executable        | syscall    | filepath                                    | ret_int | ret_str                               
----------------+-----+-------------------+------------+---------------------------------------------+---------+----------------------------------------------
14:48:33.060032 |  10 | /usr/local/bin/uv | execve     | /usr/local/bin/uv                           |       0 | -                               
14:48:33.064392 |  10 | /usr/local/bin/uv | readlinkat | /etc/_rjem_malloc.conf                      |      -1 | ENOENT (No such file or directory)           
14:48:33.065625 |  10 | /usr/local/bin/uv | openat     | /proc/sys/vm/overcommit_memory              |       3 | </proc/sys/vm/overcommit_memory>             
14:48:33.065684 |  10 | /usr/local/bin/uv | read       | /proc/sys/vm/overcommit_memory              |       1 | -                               
14:48:33.065761 |  10 | /usr/local/bin/uv | openat     | /sys/kernel/mm/transparent_hugepage/enabled |       3 | </sys/kernel/mm/transparent_hugepage/enabled>
14:48:33.066089 |  10 | /usr/local/bin/uv | read       | /sys/kernel/mm/transparent_hugepage/enabled |      23 | -                               
14:48:33.069404 |  10 | /usr/local/bin/uv | readlinkat | /proc/self/exe                              |      17 | -                               
14:48:33.087274 |  11 | /usr/local/bin/uv | newfstatat | /work/.cache/uv                             |      -1 | ENOENT (No such file or directory)           
14:48:33.087798 |  11 | /usr/local/bin/uv | openat     | /proc/self/cgroup                           |       9 | </proc/10/cgroup>                            
14:48:33.087940 |  11 | /usr/local/bin/uv | fstat      | /proc/10/cgroup                             |       0 | -                               

DNS queries (6 observed; first 100 shown):
Plaintext port-53 questions only; encrypted, truncated, or unavailable payloads are not inferred.
timestamp       | pid | query                  | type | server          | transport | status
----------------+-----+------------------------+------+-----------------+-----------+-------
14:48:33.222849 |  12 | pypi.org               | A    | 192.168.65.7:53 | udp       | sent  
14:48:33.222977 |  12 | pypi.org               | AAAA | 192.168.65.7:53 | udp       | sent  
14:48:33.434108 |  12 | files.pythonhosted.org | A    | 192.168.65.7:53 | udp       | sent  
14:48:33.434207 |  12 | files.pythonhosted.org | AAAA | 192.168.65.7:53 | udp       | sent  
14:48:33.510481 |  12 | files.pythonhosted.org | A    | 192.168.65.7:53 | udp       | sent  
14:48:33.510569 |  12 | files.pythonhosted.org | AAAA | 192.168.65.7:53 | udp       | sent  

IP connection attempts (3 observed; first 100 shown):
timestamp       | pid | ip              | port | syscall | status  | result                                    
----------------+-----+-----------------+------+---------+---------+-------------------------------------------
14:48:33.249032 |  11 | 151.101.0.223   |  443 | connect | pending | -1 EINPROGRESS (Operation now in progress)
14:48:33.460557 |  11 | 151.101.128.223 |  443 | connect | pending | -1 EINPROGRESS (Operation now in progress)
14:48:33.524889 |  11 | 151.101.128.223 |  443 | connect | pending | -1 EINPROGRESS (Operation now in progress)

Intermediate file activity (distinct observed paths):
  Files created (estimate): 38
  Files written: 29
  Files deleted: 6

Final filesystem changes (56 paths; first 100 shown):
  modified "/work"
  added "/work/.cache"
  added "/work/.cache/uv"
  added "/work/.cache/uv/.gitignore"
  added "/work/.cache/uv/.lock"
  added "/work/.cache/uv/.tmpPew93V"
  added "/work/.cache/uv/.tmpPew93V/ruff"
  added "/work/.cache/uv/.tmpPew93V/ruff-0.17.6.data"
  added "/work/.cache/uv/.tmpPew93V/ruff-0.17.6.data/scripts"
  added "/work/.cache/uv/.tmpPew93V/ruff-0.17.6.data/scripts/ruff"
  added "/work/.cache/uv/.tmpPew93V/ruff/__init__.py"
  [...]
  added "/work/.cache/uv/wheels-v7/pypi/ruff/0.17.6-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.msgpack"
  added "/work/.local"
  added "/work/.local/share"
  added "/work/.local/share/uv"
  added "/work/.local/share/uv/tools"
  added "/work/.local/share/uv/tools/ruff"
  [...]
  added "/work/.local/share/uv/tools/ruff/bin/python3.12"
  added "/work/.local/share/uv/tools/ruff/lib64"
  added "/work/.local/share/uv/tools/ruff/pyvenv.cfg"
```

## Details 

Docktell summarizes syscalls and filesystem changes, without installing inspected software on the host. It allows to debug and analyze any Linux command, script or binary and the specific interactions in a container environment in a ergonomic way (e.g. seccomp, OOM, glibc/musl, missing files/dependencies, etc).

### Architecture

The CLI calls the Docker Engine API directly over a local Unix socket (using Bollard). It creates a fresh Linux container from the analysis image and runs the command under `strace`. The container runs as a non-root user with resource limits, and networking disabled by default; host directories are not mounted.

After execution, Docktell ensures the container has stopped and collects its trace. It parses the trace on the host into syscall metrics, (intermediate) file activity, DNS queries, and connection attempts, then produces a terminal summary and JSON report.

**A note on isolation.** 
For untrusted samples, use runsc or ideally a dedicated, disposable Linux VM with no sensitive workloads, credentials, or network access to production systems. The tracer and sample share a container and UID; it is possible to detect whether a tracer is attached.

## Build

Requires Rust 1.88 or later, a Unix host, and a running Linux Docker daemon. The daemon must support memory/swap limits, CPU quotas, PID limits, and seccomp. Modern Docker's default seccomp profile permits tracing a child process; if your profile blocks tracing, Docktell reports failure rather than disabling the profile or adding `SYS_PTRACE`.

```bash
docker build -t docktell-analysis:0.1 .
cargo build --release
./docktell --help
```

## Run

Arguments after `--` are passed to the guest. 

```bash
# Networking is disabled by default.
./docktell run -- sh -c 'echo hello > ./example.txt; cat ./example.txt'

# Enable ordinary bridge networking explicitly.
./docktell run --network -- curl https://example.com

# Copy a regular local file; no host directories are mounted.
./docktell run --file ./sample.sh -- sh /sample/sample.sh

# Pipe a script into the guest shell
cat sample.sh | ./docktell run -- sh -s

# Set an execution deadline
./docktell run --timeout 10 

# Custom docker socket
./docktell run --docker-host unix:///run/user/1000/docker.sock -- true
```





# Linux execution rules

All four rules are experimental and audit only, with no response actions.

## LNX-EXEC-0001

[LNX-EXEC-0001](LNX-EXEC-0001.yaml) (T1059.004) reports a shell that starts
with both stdin and stdout on IPv4 or IPv6 sockets, TCP or UDP. It is the
example of [RULES.md](../../../docs/architecture/RULES.md) section 14 with
neutral wording: the match shows neither who connected, nor the direction,
nor that a command arrived.

- The shell is recognized by process name. A renamed copy is missed, and
  another program with a shell's name matches.
- Only `net_socket` counts. Local IPC (`unix_socket`), a socket whose
  family the sensor could not tell (`socket`) and unread streams do not
  match. A shell already running when the agent starts is missed.
- One stream on a socket is not enough; stderr is ignored. A shell that
  relays through pipes or a terminal is missed.

## LNX-EXEC-0008

[LNX-EXEC-0008](LNX-EXEC-0008.yaml) (T1059) reports an exec whose program
file is anywhere below `/dev/shm`. Only the executable path counts, never
an argument: a script there run through its `#!` line or by an interpreter
has the interpreter as its executable and does not match. A missing path
does not match; a path cut after `/dev/shm/` does. The path is the one in
the process's own mount namespace.

## LNX-EXEC-0009

[LNX-EXEC-0009](LNX-EXEC-0009.yaml) reports the first execution of an
executable path that this host has not run since the agent started to record
paths. Category `anomaly`, low severity, low confidence. It is a hint for a
review, not a sign of malware, and names no ATT&CK technique.

- Nothing is reported in the first 24 hours, the learning period. Whatever
  runs in it, wanted or not, becomes part of the baseline.
- Each path is reported once, also across restarts. A replaced file at a known
  path is not new; a known file at a new path is.
- A script counts as its interpreter. Execs in known containers, of deleted
  files and of processes that end before they can be read are not reported.
- Expect alerts after updates and in build directories. Without a readable
  store, or once it is full, the rule never matches. Details:
  [RULES.md](../../../docs/architecture/RULES.md) 4.5.

## LNX-EXEC-0004

[LNX-EXEC-0004](LNX-EXEC-0004.yaml) (T1059.004) reports a Bash invocation,
not a successful script read, command execution or malware verdict. It is
experimental, with low severity and confidence and no response actions.

- The exec snapshot must identify `/usr/bin/bash`. Neither `comm` nor
  caller-supplied `argv[0]` establishes the executable path. A missing or
  truncated path, including a missed enrichment, does not match.
- Complete argv only: `bash`, `/bin/bash` or `/usr/bin/bash` followed by
  one `/dev/shm/<directory>/<name>.sh` argument. The anchored command line
  allows just one space. A separate argument must start with `/dev/shm/`,
  so that space cannot be inside a single argument.
- Both names start with an ASCII letter, digit or underscore and allow
  dots and hyphens thereafter. Options, deeper paths, traversal, whitespace
  in names and additional arguments are outside this rule's scope.

The path is lexical. An exec event cannot confirm that the directory is
private or even that the path exists. Temporary build and maintenance jobs
can match. The [guest scenario](../../../tests/scenarios/README.md) uses a
private directory and an empty FIFO instead of a regular script.

# Linux execution rules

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

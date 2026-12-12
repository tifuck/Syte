# antimalware (working name)

Real-time, behavior-based malware detection and response for Linux, with an
optional self-hosted server that collects alerts from many machines.

> **Status: planning.** No code yet. Plan: [docs/PLAN.md](docs/PLAN.md).
> Progress: [docs/progress/TRACKER.md](docs/progress/TRACKER.md).

## Goals

- Watch processes, files, network activity, logins and kernel changes in real time.
- Detect malicious behavior while it happens, not only known-bad files.
- Stop confirmed threats: kill, quarantine, block, isolate.
- Run headless on servers (daemon + CLI). A GUI is optional.
- Report from many hosts to one self-hosted server.
- Stay light: kernel-side filtering, bounded memory, measured overhead.

## Platforms

Linux first, including headless server distributions. macOS and Windows later.
See [docs/PLAN.md](docs/PLAN.md#4-platforms).

## Repository layout

See the map in [AGENTS.md](AGENTS.md#3-repository-map).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). AI agents start at [AGENTS.md](AGENTS.md).

## License

Not chosen yet. Tracked in
[docs/progress/OPEN-QUESTIONS.md](docs/progress/OPEN-QUESTIONS.md).

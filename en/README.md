**English** · [Français](../fr/README.md)

# C Offensive Security Journey

## Learn C from scratch

You can write your first line of C today. The first programs run locally on Windows, Linux or macOS.

| Step | What you will do | How to tell it worked |
|---|---|---|
| **[1. First program](start-here.md)** | Create a file, compile it and fix an error | Your own message appears on two lines. |
| [2. Movie ticket office](practice.md) | Use variables, a condition, a loop and a function | Two tickets cost €16 and three cost €18. |
| [3. Three exercises](exercises.md) | Write a calculator, solve FizzBuzz and reverse a string | All three comparisons match, including edge cases. |
| [4. Self-assessment](../01-c-fundamentals/CHECKPOINT.md) | Change the pricing rule without help | Your program passes the new cases. |

You can read the [computing background in French](../00-prerequisites/README.md) alongside the lessons. Both languages use the same six C examples in the [introductory module](../01-c-fundamentals/README.md). The [inventory](../content/curriculum.json) separately tracks 216 topics, currently labeled `Draft`.

[Choose a path](paths.md) · [Lab safety](safety/lab-safety.md) · [Methodology](../docs/LEARNING_METHODOLOGY.md)

> Educational use only. Run security labs only on systems you own or are explicitly authorized to test, inside an isolated environment.

## Four curriculum paths

1. **12-week beginner core:** progress from computing prerequisites to an integrated project through sections `00` to `07`, with assembly section `03` before Windows internals.
2. **Windows depth:** study sections `04` and `05`, followed by selected references from `10`.
3. **Linux or macOS specialization:** choose section `08` or `09` after memory and assembly in sections `02` and `03`.
4. **Advanced reference:** use section `10` as optional material outside the 12-week promise.

<details>
<summary>Historical roadmap and repository map</summary>

## 12-week core roadmap

The following historical, aspirational roadmap preserves the original direction from `printf()` to a functional C2 beacon and professional-level offensive tooling over a proposed 12-week core. It is not a guaranteed outcome: units that have not passed readiness review remain visible as `Draft`, and their audited status describes current maturity.

| Phase | Week | Focus | Deliverable |
|-------|------|-------|-------------|
| 0 | Before week 1 | Binary, CPU, memory, operating systems | Machine-model foundations |
| 1 | 1 | C basics: variables, conditions, loops, functions | Calculator |
| 1 | 2 | Pointers, memory, `malloc` and `free` | XOR buffer |
| 1 | 3 | Structures and binary files | Binary parser |
| 1 | 4 | First WinAPI calls: `MessageBox`, handles | WinAPI introduction |
| 2 | 5 | Processes, threads, enumeration | Process lister |
| 2 | 6 | `VirtualAlloc`, `VirtualProtect`, RWX memory | Local shellcode runner |
| 2 | 7 | Dynamic libraries and API resolution | API resolver |
| 3 | 8 | Winsock and TCP client/server concepts | TCP reverse shell |
| 3 | 9 | WinHTTP, requests, and response parsing | HTTP callback |
| 4 | 10 | Architecture, sleep, check-in | Beacon skeleton |
| 4 | 11 | Commands: `whoami`, `ls`, `cat`, `cd` | Beacon with five commands |
| 4 | 12 | Obfuscation concepts, compilation, testing | Final beacon |

The Linux, macOS, and advanced-reference sections remain available after the core and are not included in the 12-week estimate.

## Repository map

```text
C-Full-Offensive-Course/
├── README.md                     Bilingual language chooser
├── fr/README.md                  French course home
├── en/README.md                  English course home
├── 00-prerequisites/             Binary, CPU, memory, operating systems
├── 01-c-fundamentals/            C variables, pointers, and functions
├── 02-memory-pointers/           Stack, heap, and memory behavior
├── 03-asm-x64/                   x64 assembly and calling conventions
├── 04-windows-fundamentals/      WinAPI, processes, threads, memory
├── 05-windows-advanced/          Advanced Windows security topics
├── 06-network/                   TCP, HTTP, Winsock, WinHTTP
├── 07-beacon-dev/                Beacon architecture, commands, final lab
├── 08-linux/                     Syscalls, ELF, eBPF, containers
├── 09-macos/                     Mach-O, TCC, dylibs, ARM64
├── 10-advanced/                  Hypervisors, firmware, hardware, AI security
├── content/curriculum.json       Audited 216-unit inventory
└── docs/LEARNING_METHODOLOGY.md  Full learning methodology
```

Each historical module can contain a README, checkpoints, lessons, exercises, solutions, and advanced topics. The language portals point to those same shared files.

## Methodology

See [LEARNING_METHODOLOGY.md](../docs/LEARNING_METHODOLOGY.md) for the learning cycle, practice rules, and skill-validation approach.

## Curriculum coverage

| Section | Scope |
|---------|-------|
| `00-prerequisites` | Binary, CPU, memory, operating systems |
| `01-c-fundamentals` | Variables, types, pointers, functions |
| `02-memory-pointers` | Stack, heap, allocation, memory errors |
| `03-asm-x64` | Registers, calling conventions, inline assembly |
| `04-windows-fundamentals` | WinAPI, processes, threads, memory, internals |
| `05-windows-advanced` | Advanced Windows security research topics |
| `06-network` | TCP, HTTP, Winsock, WinHTTP |
| `07-beacon-dev` | Beacon architecture, commands, obfuscation |
| `08-linux` | Syscalls, ELF, eBPF, containers |
| `09-macos` | Mach-O, TCC, SIP, dylibs, ARM64 |
| `10-advanced` | Hypervisors, firmware, hardware, AI security |

</details>

## Safety and authorization

This course is for education and authorized security research only. Use disposable, isolated lab systems; never run a security exercise against a system without the owner's explicit permission. Read the canonical [MIT license](../LICENSE) and the separate [legal and ethical warning](../DISCLAIMER.md).

## Contribute

[Contribution guide](../CONTRIBUTING.md) · [Report a course issue](https://github.com/Roadmvn/C-Full-Offensive-Course/issues/new/choose) · [Propose a change](https://github.com/Roadmvn/C-Full-Offensive-Course/pulls) · [Support](../SUPPORT.md) · [Security](../SECURITY.md)

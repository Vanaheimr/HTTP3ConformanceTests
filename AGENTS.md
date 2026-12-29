# Working on HTTP3ConformanceTests

This repository tests a QUIC, TLS 1.3 and HTTP/3 stack written from scratch in
C#, and holds a sample client and server that run it. The stack itself is not
here. It is in the submodule `libs/Hermod`. Use English for code, comments,
documentation and commit messages.

## Find the right file

| Area | Where |
| --- | --- |
| QUIC transport, TLS 1.3 and ECH | `libs/Hermod/Hermod/QUIC/`, described in its [README](libs/Hermod/Hermod/QUIC/README.md) |
| HTTP/3, QPACK and WebTransport | `libs/Hermod/Hermod/HTTP3/`, described in its [README](libs/Hermod/Hermod/HTTP3/README.md) |
| The stack's own tests | `libs/Hermod/HermodTests/QUIC/` and `libs/Hermod/HermodTests/HTTP3/` |
| Sample client and demo server | `samples/H3Get/`, `samples/H3Server/` |
| Harnesses against the running demo server | `tests/h3semantics/` (msquic as the client), `tests/h3attack/` (hostile datagrams) |
| Our client against public servers | `tests/h3interop/` |
| Throughput and latency | `tests/h3bench/` |
| Browsers against the demo server | `tools/browser-interop.ps1` |
| What each harness checks and has found | [tests/README.md](tests/README.md) |
| Checks by hand with curl, browsers and others | [INTEROP.md](INTEROP.md) |
| What is supported, and how | [README.md](README.md) |
| Status, history and open items | [PLAN.md](PLAN.md) |

## Build and test

You need the .NET 11 SDK and bash. On Windows, Git Bash will do. On Linux
`h3semantics` also needs libmsquic.

```sh
git submodule update --init
dotnet build HTTP3ConformanceTests.slnx -c Release
dotnet test libs/Hermod/HermodTests -c Release --no-build --filter "FullyQualifiedName~Hermod.Tests.QUIC"
dotnet test libs/Hermod/HermodTests -c Release --no-build --filter "FullyQualifiedName~Hermod.Tests.HTTP3"
tests/run-tests.sh --no-build --require-all    # the gate: starts the demo server, runs both harnesses
```

- `--require-all` counts a harness that was skipped as a failure. Without it, a
  machine without msquic looks green.
- The gate uses UDP port 4433, so run one at a time or pass `--port`.
- `--no-build` takes whatever was built last. After a change, build first, and
  look for `0 errors`: after a failed build it tests the old DLL. Programs under
  `bin/Release/net10.0/` are left over from an older SDK.
- `h3interop` and `H3Get` with a public host use the network. They are not part
  of the gate. The nightly runs `h3interop`.
- Run `pwsh tools/browser-interop.ps1 -Browser chrome` (or `edge`) after a change
  to WebTransport, to the TLS handshake or to the demo server.
- CI builds and runs the two test suites and the gate on Windows and on Debian.

## Rules to keep

- **Fix the stack in Hermod, not here.** A defect found here becomes a branch
  and a pull request in [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod),
  with a regression test beside the fix. Do not work around it in a sample or a
  harness.
- **One pull request per subject, always against `master`.** Hermod's CI runs
  for no other base. Branches are named `quic/…`, `http3/…` or `tests/…`.
- **The RFC decides**, not what the stack does today and not what another
  implementation does. Name the section in the comment and in the check.
- **Know what would make a test red.** Switch the protection off, see the test
  fail, and say so in the commit message.
- **Both ends of the in-process tests are our own code.** They share one reading
  of the RFCs. What a foreign peer would notice needs one: msquic, curl, a
  browser or a public server.
- **Check what went over the wire**, not only what the API reports. A flag such
  as "0-RTT accepted" does not show that a 0-RTT packet was sent.
- **No new package.** The stack uses the BCL, and BouncyCastle for the curves
  .NET lacks. Kestrel, `System.Net.Quic` and `HttpClient` appear in harnesses
  only, as the foreign side.
- **Runner scripts are bash**, with LF line endings, and run on Windows and Linux.
- **Do not commit `libs/Hermod` by accident.** While it is on a branch of its
  own, `git add -A` records a commit nobody else has. Add files by name.
- **The pin only moves to a commit on Hermod's `master`.** The documentation
  here changes together with it.

## Style

Follow the code around you. Warnings are errors here. In Hermod's `QUIC` and
`HTTP3` folders, comments give the reason and the RFC section. Where behaviour
changed, they say what it was until when. Keep each file's line endings and byte
order mark.

## Prepare the change

- For a change in Hermod, run both test suites in full, then the gate from here.
- After moving a submodule, build the solution first: Hermod's own tests do not
  notice when a sample no longer compiles. Then count the tests again at exactly
  that commit, and update the figures in README.md, PLAN.md and tests/README.md,
  and in the two READMEs in Hermod.
- Commit messages say what changed, why, and what was measured.
- State which checks you ran and which you left out.

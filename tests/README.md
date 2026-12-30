# Tests

Interop and attack harnesses for the from-scratch HTTP/3 stack. Every harness drives the demo host
(`samples/H3Server`) as a **separate process over real UDP**, and the two gated ones do it with a
client nobody here wrote.

## Running everything

```bash
tests/run-tests.sh
```

One runner, in bash, on every platform — including Windows, under the Git Bash
that ships with Git for Windows. The PowerShell twin was removed on 2026-09-23;
the header of that script says why.

The runner builds the demo host and the harnesses, starts the host on `:4433`, drives one process
per harness and prints a pass/fail summary. Flags: `-n`/`--no-build` (assume a current Release
build), `--filter <substr>`, `--port <n>`, and `--require-all`, which counts a SKIP as a failure.

Both harnesses run on both CI legs. On Linux `h3semantics` needs libmsquic, which Debian does not
ship; the Debian 13 container installs it from packages.microsoft.com. Until 2026-10-29 it did
not, so `h3semantics` reported SKIP there, and every msquic check, the upload guard for Hermod#129
included, ran on Windows alone. A SKIP counts as a pass, so that leg stayed green the whole time.
CI therefore runs with `--require-all`: a container in which libmsquic stops loading now fails.

Current status: **42/42 checks pass**, and `ci.yml` runs this on every push. It started at 37/38:
see [What this found](#what-this-found).

The in-process unit and integration tests — RFC 9000/9001/9002/9114/9204 vectors, the TLS 1.3 key
schedule, QPACK, the frame state machine, "evil" raw-QUIC peers, a seeded lossy link — live with the
stack in Hermod (`HermodTests/HTTP3/`, 550 tests) and are what `ci.yml` gates on. They are far more
thorough than anything here. What they cannot be is *independent*: both ends of every one of them
is our own code, sharing one reading of the RFCs and one set of bugs.

That is the gap this directory fills, and why the findings below came from it rather than from the
490.

## The harnesses

| Harness | Kind | Client side | Covers |
|---|---|---|---|
| `h3semantics` | demo-driven, gated | .NET `HttpClient` over **msquic** | RFC 9114 semantics: status/headers/trailers, 300 KB download byte-exact, request bodies from 16 B to 300 KB, `MAX_FIELD_SECTION_SIZE`, connection reuse, 16 concurrent streams, long-lived connections, large uploads on fresh connections, a path cut mid-response so that only the server's own timers can act (29 checks) |
| `h3attack` | demo-driven, gated | hand-built UDP datagrams | noise, undersized Initials (§14.1), version negotiation + GREASE (§6.1/§6.3), stateless reset sizing (§10.3.3), the 3× amplification limit (§8.1), a 128-source flood, a cancellation storm (13 checks) |
| `h3bench` | benchmark, not gated | .NET `HttpClient` over **msquic** | throughput up and down, latency percentiles, concurrency scaling — no verdict, just numbers |
| `h3interop` | live network, gated nightly at 6/8 | our own client, outbound | the client interop matrix against 8 public HTTP/3 servers — see [INTEROP.md](../INTEROP.md) |

**Why msquic.** `h3semantics` deliberately has no `ProjectReference` to Hermod. Its client is
Microsoft's QUIC stack, reached through .NET's own `HttpClient`, so every check it passes is two
independent implementations agreeing on RFC 9114 — and it puts a fourth foreign client on our
server, next to the two `curl` builds and Chromium. On a machine without QUIC support it reports
SKIP (exit code 2) rather than a green 0/0, and under `--require-all`, as CI runs it, that SKIP
fails the run.

**Why raw UDP.** `h3attack` has no `ProjectReference` either, though its HTTP/2 counterpart does.
Borrowing our own packet builders to attack our own server would test the server against the code
that produced its input. Everything it sends is hand-built bytes.

Both gated harnesses end every scenario by checking that the server *still serves a normal request*.
A hardening check that only proves "no reply came back" would pass just as happily against a server
that had crashed.

## What this found

**`h3semantics`: a connection stalled after exactly 100 requests.** ✅ Fixed.

Each HTTP/3 request takes a fresh bidirectional QUIC stream, and stream IDs are never reused. The
transport parameter `initial_max_streams_bidi` grants the first 100; after that the peer needs more
credit via `MAX_STREAMS` as earlier streams complete (RFC 9000 §4.6, §19.11). Hermod *parsed*
`MAX_STREAMS` and logged it to qlog, but `new MaxStreamsFrame(...)` appeared nowhere outside the
parser — it was never sent. So request 101 on any connection waited for credit that never arrived
and died at the idle timeout: the transport parameter was not an opening grant but the lifetime
budget of the connection. A browser tab reaches that on one page.

It went unnoticed because nothing had ever run 100 requests over a single HTTP/3 connection — the
in-process suite works in tens, and `curl`, Chrome and Edge each open a connection per run. Fixed in
[Hermod#20](https://github.com/Vanaheimr/Hermod/pull/20) with six tests of its own; the check here
stays as the regression guard, because it is the one that noticed.

**`h3bench` (not gated): large uploads were slow and eventually fatal.** ✅ Fixed.

300 000 bytes down took ~11 ms; the same 300 000 bytes up took ~130 ms on a good run and ~830 ms
on a bad one, after which the connection was lost to the idle timeout mid-upload — one measured run
died at 40 of 50. Receiving large request bodies stalled somewhere that sending them did not.

The somewhere was the acknowledgment cadence. `DelayedAcknowledgments` defaulted to true, so the
server held acknowledgments back per RFC 9000 §13.2.2 whether or not the peer had ever asked for
that — and a slow-start sender lives from the acknowledgment of every small flight, so any flight
whose tail sat out `max_ack_delay` stalled its congestion window. The held acks also fed the
uploader's RTT estimator samples of 10–30 ms on a 0.5 ms path, from which msquic sized its
flow-control grants: 6 KB slices every 2.3 ms. A second bug surfaced while measuring the first:
the §13.2.1 out-of-order check compared arrivals against the largest ack-*eliciting* packet rather
than the largest *received* one, so the ack-only tail of every request/response turn manufactured
a phantom hole that forced an immediate ACK — quietly defeating both delayed acknowledgments and
any cadence a peer requested.

Fixed in Hermod 87a561d5, *"Acknowledge promptly by default, and delay only when the peer asks"*:
the data sender is the one that knows what cadence its loss recovery can afford, which is the
ack-frequency draft's control model, so a receiver only delays when ACK_FREQUENCY tells it to.
Measured at pin 22768a4a: 47–66 ms per 300 000-byte round trip across three fresh runs, 150/150
uploads, no degradation. That last part was luck, as the next finding shows. The two findings
above went through two weeks of in-process tests without a ripple: both ends were ours, on moving
fake clocks. The first foreign stack to drive this server put a number on each of them within an
afternoon.

**`h3bench`, then `h3semantics`: the first large upload of a fresh connection dies.** ✅ Fixed.

About one fresh connection in five whose first request was a 300 KB POST never got an answer. The
upload completed, the server acknowledged every byte, and then both sides were silent until the
idle timeout ended the connection. GET-first connections never did this, and neither did uploads
of 140 KB or less.

The cause sat in QUIC's stream reassembly. `StreamReceiveBuffer` keyed fragments by their start
offset and let a later arrival replace an earlier one on the same key, whatever its length. A
fresh connection's first large upload bursts through slow start and loses datagrams even on
loopback, and msquic retransmits lost bytes in frames cut differently from the originals; RFC 9000
§13.3 allows exactly that. When a shorter frame landed on an offset a longer one already held, the
longer one's tail was gone. Both copies had been acknowledged, so the client never sent those bytes
again. The stream waited at the hole for good: the qlog showed every byte received, while the
stream's read position stood 80–120 KB short of its FIN and the HTTP/3 layer never saw the request
end. Reported as [Hermod#129](https://github.com/Vanaheimr/Hermod/issues/129) and fixed in
[Hermod#159](https://github.com/Vanaheimr/Hermod/pull/159): of two fragments at one offset the
longer is kept, since the bytes at an offset never change (§2.2). With a fresh connection per
trial, the stall rate went from about 1 in 5 (4/24 on Hermod master) to 0/78.

The first write-up of this finding was wrong, and it is worth saying how. It called the stall a
regression between pins 22768a4a and d2d608d2, because h3bench had been clean at the one and
failed at the other. But h3bench puts exactly one upload-first connection into each run, so the
clean pin rested on three trials, and at this rate three come out clean 42 % of the time. A
reproducer with twenty fresh connections per revision stalled 4/20 at 22768a4a. The defect is as
old as Hermod's QUIC stack, and the 111-commit bisect it seemed to call for would have chased
noise.

The gate missed it for three weeks because `h3semantics` sent its 300 KB POST on a warm
connection. It now also opens sixteen fresh connections, each uploading 300 000 bytes as its
first request. That catches a return of the defect in about 97 runs out of 100, and it fails 12/16
against Hermod master without #159.

**`h3bench` (not gated): throughput fell as concurrency rose.** 🔶 Mostly fixed.

~35 MiB/s with one `GET /big` in flight, ~10 MiB/s with 32, on loopback, where more streams have no
propagation delay or loss to hide behind. The first two explanations were wrong, and the
measurements that ruled them out are the useful part:

- *The client.* Kestrel, Microsoft's server on msquic, served the same 300 000 bytes to the same
  HttpClient at 140–190 MiB/s with 32 in flight. The client was not the limit.
- *Congestion control reacting to loss.* The server's own packet counters showed no loss at all.
- *Bufferbloat.* The congestion window had grown to ~4.7 MB, and the server's smoothed RTT sat at
  110 ms on a 0.5 ms path. Capping the window at 256 KiB brought the RTT down to 14 ms but left the
  throughput nearly where it was. Real, but a side effect.

Timing the demo host's loop settled it. At 32 in flight it was ~90 % busy, and processing one
incoming datagram cost 7.7 times as much as at one in flight. A CPU sample put ~40 % of the server
thread into acknowledgment processing. Each ACK walked every packet number of its ranges and
copied the whole sent-packet map for loss detection, roughly 2 200 steps per ACK with 2 000
packets in flight against ~120 with one request. The server fell behind its own ACKs, its RTT
estimate rose to its own queueing delay, and the client's flow-control credit arrived late in the
same queue. Fixed in [Hermod#165](https://github.com/Vanaheimr/Hermod/pull/165): an ACK now walks
what it acknowledges and loss detection stops at the largest acknowledged packet. Throughput at 32
in flight doubled, and the ladder now falls ~38 % instead of ~70 %.

What it left was a gap to Kestrel of four to five times, and slow start growing the window by
every acknowledged byte even when the window was not used. RFC 9002 §7.8 says it SHOULD NOT; that
is where the 4.7 MB came from. Fixed in [Hermod#166](https://github.com/Vanaheimr/Hermod/pull/166):
an acknowledgment no longer grows the window when the last send pass left both window and pacing
budget for another packet. Pacing alone does not count as unused, §7.8 says, so a paced bulk
transfer still grows it. With one request in flight the server's window now averages ~1.1 MB
against ~4.8 MB, and a sender of small requests keeps the window it had after the handshake.

Throughput did not move, and neither did the queue under full load. At 32 in flight the window
*is* used, so it may grow, and on loopback, with no loss, nothing ends slow start: the server's RTT
still sits near 60 ms.

Ending slow start on rising delay (HyStart++, RFC 9406) looked like the lever for that, and was
tried in [Hermod#171](https://github.com/Vanaheimr/Hermod/pull/171). At first it cost loopback a
quarter. At 32 in flight, with the demo host built both ways and runs interleaved:

| | throughput | server sRTT p50 | window p50 | sender at its window |
|---|---|---|---|---|
| plain slow start | ~18 MiB/s | 118–133 ms | ~4.4 MB | 16–17 % of the time |
| HyStart++ | ~13 MiB/s | 55–101 ms | ~1.2 MB | 53–74 % of the time |

The machine was busy that day, so the absolute numbers are high. The comparison holds.

On a simulated bottleneck with a clean RTT, HyStart++ halves the queue at unchanged throughput.
Loopback was different: most of the RTT under load was the two endpoints' CPU, not a queue the
window builds. Rising delay then said nothing about the window, and the window HyStart++ left
was too small for the RTT it sat behind. The gap to Kestrel was the same CPU from the other side,
which made it the lever for both, and the profile below took a third of it off.

Measured again after that, the trade had turned, and #171 is merged (Hermod 4ac13e3b). Same
setup, four runs each:

| | throughput | server sRTT p50 | sRTT p90 | window p50 |
|---|---|---|---|---|
| plain slow start | ~18 MiB/s | ~70 ms | ~195 ms | ~5.7 MB |
| HyStart++ | ~26 MiB/s | ~47 ms | ~90 ms | ~1.4 MB |

Over 1, 4, 16 and 32 in flight it is level with one request and ahead from four on: 27 against
21, 36 against 25, and 31 against 27 MiB/s, medians of five runs. This probe measures without
a warm-up on a shared machine, so its figures sit below h3bench's.

On fresh connections that upload first, it reads the busy client's acknowledgment delay as
rising delay, because RFC 9406 uses the raw RTT sample. 122 of 300 entered conservative slow
start, almost all while the sender was application-limited. Every one of them resumed slow start
at the next fast sample.

Measuring it also turned up an older stall: about 1 in 1 000 fresh connections got no answer to
its first 300 KB upload within 5 s, with HyStart++ and without (1/1000 each). It was the demo
host losing datagrams to its own receive timeout, see the timers finding below.

**Profiling the demo host: where the server's CPU went.** 🔶 A third less.

Under load the demo host's one thread was CPU-bound, at 50–75 ms of CPU per MiB served with 32
responses in flight. The sampled profile (`dotnet-trace`, the load running for the whole trace):

| share of the thread | what | fixed in |
|---|---|---|
| 34 % | `SendTo`, one system call per datagram | [Hermod#176](https://github.com/Vanaheimr/Hermod/pull/176): UDP segmentation on Windows too (USO); the demo host sends through it now |
| 22 % | waiting for the GC | open |
| 19 % | building and encrypting packets | |
| ~10 % | building ACK frames by walking every packet number held | [Hermod#175](https://github.com/Vanaheimr/Hermod/pull/175): ranges; an ACK costs what it reports |
| ~6 % | importing the header-protection key, once per packet each way | [Hermod#174](https://github.com/Vanaheimr/Hermod/pull/174) |

Each fix was measured on its own, as server CPU per MiB in interleaved A/B runs, which suffer
less from a shared machine than throughput does. Separately they saved ~21 %, ~14 % and ~11 %.
Together, at 32 in flight, CPU per MiB fell from 45.9 to 29.6 ms (−36 %) and throughput rose
from 28 to 42 MiB/s (+48 %), medians of four runs each.

The USO change turned up a race in the Linux path that was already there. The segment size is a
socket option, and `Http3Server`'s parallel workers share one socket. One worker could clear it
under another's batch, which then left as one oversized datagram. Hermod#176 locks the socket
for a pass. Its test fails without the lock 9 times in 10 on Windows and 6 times in 6 on Linux.

The GC share was not addressed. An allocation trace puts it on arrays that live exactly one
round trip: a datagram per packet, and a copy per STREAM frame kept for retransmission. They
outlive the youngest generation, which is the worst case for a generational collector. Fixing
that means pooling them across the send path and the hosts' API.

**Measured from outside: memory grew with every response on a connection.** ✅ Fixed on the
server.

400 `GET /big` on one connection took the demo host from 11 MB to 323 MB, ~80 MB per hundred,
and nothing came back after the client had gone. A stream's send buffer grew to 512 KB for a
300 KB response and kept its array, and the connection keeps its streams.
[Hermod#177](https://github.com/Vanaheimr/Hermod/pull/177) releases the array once the FIN is
out, and takes it from a pool. Its test holds forty such responses on one live server connection:
21 581 KiB retained before, ~400 KiB after. Hermod's HTTP/3 *client* holds ~1.1 MB per 300 KB
response the same way. That is the same pattern on the receive side, and still open.

**`h3semantics`: the demo host's timers ran only on silence.** ✅ Fixed.

The demo host ran its connections' timers only when `ReceiveFrom` timed out after a full second
without a datagram, from any client. These were the probe timeout, loss detection, the idle
timeout, the end of closing/draining, and handler tasks finishing in the background. Every
harness kept the server talking, so nothing noticed. The new check takes the client away instead.
A UDP relay forwards a `GET /big` until 40 datagrams of the response are through, then drops
everything in both directions for 1.5 s. Whatever the server sends in that time, it sends on its
own timer. The first 50 ms do not count, because the server may still be answering what reached
it just before the cut.

Against the old loop, a quiet server's first datagram came after 1 083 ms. While a second client
kept the server busy, it sent nothing in the whole 1.5 s, because a talking neighbour means the
receive never times out. That second case is the one that pins the fix: a shorter receive
timeout alone would pass the first check and still fail the second.

The timers now run every 5 ms: on a quiet socket when the wait for a datagram runs out, and
through a clock comparison after each datagram under load. The server now probes after 50–140 ms
in both cases. At first the wait was a 5 ms receive timeout, because polling the socket before
each receive costs a system call per datagram: ~6 % more server CPU on the same 64 responses.
The next finding is why it polls now. An interleaved A/B of the concurrency ladder showed no
throughput difference between the old loop and the new one. The idle server costs 0.16 % of one
core.

**The 5 ms receive timeout lost datagrams.** ✅ Fixed. About 1 in 1 000 fresh connections never
answered its first 300 KB upload, so `h3semantics`, with sixteen of them, went red about once in
60 runs. The upload was not the problem. Per-connection qlogs showed the client's first Initials
never reaching the server: the first one it received carried packet number 3, sent 7 s in, after
the client's 5 s timeout. Server logs with timestamps showed the loop running and the socket
quiet in that time. A UDP relay in front showed the client sending them. On a busy machine, about
1 in 110 new connections lost its first Initial, a second of delay, and 1 in 360 its first three,
the stall. On a quiet one, 4 000 trials showed no stall and at most one lost Initial, so load
decides how often it happens.

The timeout itself was the cause. For a blocking receive that times out, Windows says the socket
is "in an indeterminate state and should be closed" (SO_RCVTIMEO). The loop kept using it, 200
times a second. The measurement shows what the documentation leaves open: a datagram arriving as
the receive gives up can be lost. Why the losses cluster on one client's retransmissions, rather
than spreading evenly, was not measured. Run interleaved with qlog on a loaded machine, 1 800
connections each:

| the loop waits with | first Initial lost | no response within 5 s |
|---|---|---|
| a 5 ms receive timeout | 16 | 5 |
| `Poll`, then a receive without timeout | 0 | 0 |

A receive kept outstanding across ticks, as `Http3Server` does, lost nothing either, but cost no
less CPU than `Poll`. The loop now waits with `Poll`. That is the system call per datagram the timer
fix had avoided, measured again here at 6–8 % more server CPU. It is the price of not losing any.

Before this finding, the timers ran every 5 ms through the receive timeout. That had replaced a
1 s timeout, which raced 200 times less often, so the same defect stayed near invisible.

Hermod's own `Http3Server` has the milder form of the same pattern, found by reading the code,
not by measurement. It runs its timers only when no datagram arrives within its 20 ms tick, and
otherwise touches only connections that just received something. So a silent connection's
probe timeout waits for as long as another connection keeps it busy. No harness here runs
against it. It is listed in PLAN.md.

**`h3semantics`: most handshakes with msquic were never complete.** ✅ Fixed.

All checks were green, and still most connections from msquic were never complete at the server. It
showed on 2026-12-29, when a change to 0-RTT made the server hold a `POST` until the handshake is
complete: nearly all of them hung, 15 of the 16 on fresh connections. The qlog had no Finished from the
client, and no HANDSHAKE_DONE from us.

msquic sends 1-RTT packets while it still checks the server's certificate. Our server had the keys,
processed them and acknowledged them. RFC 9001 §5.7 forbids both before the handshake is complete,
and an acknowledged 1-RTT packet tells the client that it is (§4.1.2): msquic dropped its Handshake
keys, and the Finished with them. Nothing depended on it, so nothing failed. What did depend on it
was not tested: with a client certificate required, a client that sent neither one nor a Finished had
its requests handled. Fixed in [Hermod#568](https://github.com/Vanaheimr/Hermod/pull/568): such packets wait for the Finished. No check here
looks at the handshake itself; the regression tests are in Hermod.

## Benchmarks (h3bench)

```bash
dotnet run --project samples/H3Server -- 4433
```
```bash
dotnet run --project tests/h3bench --configuration Release
```

Everything else in this repository has a number behind it — 1121 in-process tests, 42/42 harness checks,
8 foreign stacks, Chrome and Edge 8/8. Performance had none, which made "readable rather than fast"
an assumption rather than a finding. Loopback measures our packet handling, framing and crypto, not
a network, and the msquic client's cost sits inside every figure: comparing two runs of this file is
meaningful, comparing it to a datacentre benchmark is not.

Baseline on a 16-core Windows 11 machine, .NET 10.0.403, measured 2026-10-29 at Hermod pin
fc17a49f, which adds the profiling fixes (Hermod#174–#177) and the demo host's batched sends.
Median of five runs. Two runs were disturbed in one phase each and are kept in: one in the
download, one in the latency phase (p50 33 ms). HyStart++ (Hermod#171) came after this baseline;
its effect is the A/B above.

| Measurement | Result | earlier on 2026-10-29, pin cc9bdd2a | 2026-10-04, pin 22768a4a |
|---|---|---|---|
| `GET /big` (300 000 B), sequential | ~64 MiB/s, ~4.5 ms/request | ~37 MiB/s, ~7.7 ms | ~30 MiB/s, ~9.5 ms |
| `POST /echo` (300 000 B, echoed) | 12–40 ms/round trip, median ~22 ms | 53–68 ms, one run 102 ms | 47–66 ms |
| `GET /` latency, 90 requests | p50 0.37 ms · p90 0.47 ms · p99 8.5 ms | p50 0.31 · p90 0.38 · p99 7.8 | p50 0.35 · p90 0.43 · p99 7.7 |
| `GET /` sustained | ~2 140 requests/s | ~2 475 | ~2 250 |
| `GET /big`, 1 → 32 in flight | ~63 → ~54 MiB/s | ~45 → ~28 | ~35 → ~10 |

Bulk transfer gained the most, which is what the profile was about. The small-request latency
came out slightly worse than this morning. It is one request and one datagram each way, which
neither batching nor ACK ranges touch, and the quietest runs of the same code half an hour earlier
measured p50 0.32 ms and ~2 530 requests/s. So it reads as the machine, not the change, but it is
recorded as measured. The oldest column's upload range was luck as much as measurement: those
runs did not happen to draw a connection that hit Hermod#129.

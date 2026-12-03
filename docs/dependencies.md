# Dependency decisions

The experimental `agentswapper-windows-security` workspace crate pins the
already-locked Microsoft `windows-sys 0.61.2` bindings and enables security,
authorization, threading and filesystem APIs, including the documented
user-mode `NtCreateFile` binding exposed in its WDK module. No third-party package is added
and the Windows core now links this boundary for registry, configuration and
profile-directory access. Native integration tests and focused independent
reviews passed at `9002a4f`; actual volume-root compatibility and vendor-created
files remain unqualified. Unlike the earlier console
wrappers, this is a deliberately owned, narrowly scoped unsafe boundary; see
the [API invariants and qualification gates](windows-acl.md). The policy/parser
uses only safe Rust. It does not adopt `windows-acl` or `windows-permissions`.
Its explicit Windows CI identity fixture enables the bindings' local-account
APIs as development dependencies only, plus already-locked `getrandom 0.4.3`
and `zeroize` for in-memory fixture passwords. No new external package is added;
these test capabilities are absent from the core/CLI dependency path.

The Unix native-launch path enables the existing `rustix` termios feature to
save and restore foreground terminal attributes after an observed child exit.
This uses an already locked dependency and adds no new package. It does not
restore a terminal after supervisor termination or establish descendant custody.

The CLI also enables rustix's existing `event` feature for a zero-timeout,
borrowed-descriptor `poll` around interactive event reads. Review covered
`PollFd` borrowing, timeout conversion and returned HUP/ERR/NVAL flags. It reads
no input bytes and ignores an interrupted probe so the caller's signal guard
can decide termination. This closes a reproduced non-controlling-PTY hang:
crossterm's bounded TTY poll can repeatedly return empty after its peer closes.
The check is shared by dashboard and hidden entry and adds no package.

Windows native launch uses the already-locked `winapi-util 0.1.11` safe console
mode APIs and standard-library owned handle clones. Review covered its
GetConsoleMode/SetConsoleMode wrappers; no raw handle construction or unsafe
code is added to the application. Capture includes inherited console streams
and attached console input/output devices; detached processes can have none.
Restoration attempts every captured buffer and verifies each mode by readback.
Only the known no-console absence/invalid-handle cases are ignored during device
open; other failures refuse launch. The normal child-exit path and optional Job
path share restoration, with the latter restoring after local Job quiescence.
This adds Windows binding features for constants used by production checks and
the disposable-console example, with no new package or audit exception. Actual
console/ConPTY evidence and provider qualification are separate gates.
The CLI now consumes the same console snapshot for a dashboard phase: it enables
VT output explicitly on every entry and restores the original modes after
leaving the alternate screen. Source review found that crossterm caches its
first ANSI-support result; mode restoration therefore requires re-enabling VT
on later entries. Its Windows raw-mode helper also toggles three bits rather
than saving every original input flag, so the owned snapshot preserves the full
input mode independently. Final cursor output happens before that restoration.

Hidden Windows passphrase entry uses the same owned snapshot and restores it
directly, avoiding a transient change to crossterm's fixed input mask. Its
queued-input discard uses **winsafe 0.0.29**, pinned with only `kernel` enabled.
This adds one MIT package with no dependencies or build script. Source review
covered `HSTD::GetStdHandle`, `CloseHandleGuard::leak`, the handle representation,
the `FlushConsoleInputBuffer` FFI signature and BOOL/error conversion. The
standard handle belongs to the process: the close guard is disarmed immediately
before flushing, so cleanup cannot close stdin. No raw handle construction or
unsafe application code is introduced. Unused winsafe APIs are outside this
review's scope; dependency-policy checks still apply to the complete package.

[Microsoft documents](https://learn.microsoft.com/en-us/windows/console/flushconsoleinputbuffer)
that flushing discards queued events and can disrupt input state. This use is
restricted to leaving a hidden secret prompt, where retaining unread secret
keystrokes is undesirable; it is never used for dashboard input or pipe input.
Flush failure still attempts exact mode restoration and reports failure before
cryptography or plaintext output. It cannot remove input arriving after the
flush or protect a console shared with another reader. The ConPTY regression
preloads cancellation and a fictional secret into the actual console queue
before launching the CLI, then peeks for leftovers after observed exit.

Windows core tests also use winsafe's reviewed `DeleteFile` wrapper to observe
sidecar deletion with an owned handle. It converts the fixture path to a temporary
UTF-16 string, calls `DeleteFileW` synchronously and maps BOOL failure through
`GetLastError`. This is a development dependency only for core; it adds no second
package. Validation succeeded after this deletion on the tested runner despite
the retained handle; that result does not establish an access-denied state.
The fixture now records the observed outcome and name existence explicitly.

The Windows ConPTY test uses Python's standard ctypes interface to the
[documented pseudoconsole startup and teardown APIs](https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session).
Review covers structure layouts, non-inherited communication handles, attribute
list initialization/destruction, owned process-handle cleanup, bounded output,
and separate input/output workers that keep draining during teardown. This is
test code, not a runtime FFI addition to the Rust application. Its Rust coordinator
uses the already-locked `ctrlc` as a Windows development dependency so Ctrl-C can
reach a fixture agent without killing the observer. It adds no package or audit
exception. Fake executables receive a minimal fixture environment and isolated
homes; no real provider, login or network listener is used.

The workspace and all dependency versions are locked. Own code is Apache-2.0;
dependencies retain their original licenses. `cargo deny --locked check` checks
advisories, licenses, dependency versions, and sources. Never globally disable
an advisory category to pass CI. Accepted exceptions need a specific rationale.

## Handover encryption

The manual handover feature pins `age = 0.11.3`, with optional CLI helpers,
plugins, SSH identities, and asynchronous support disabled. It uses the standard
age-v1 passphrase format, through the library's authenticated streaming API.
The application does not implement its own encryption construction. Encryption
and decryption work factors are bounded explicitly.

Age 0.12.1 was evaluated. Its unconditional HPKE/P-256 dependency graph pulls in
`crypto-bigint 0.5.5`, affected by timing variability in constant-time operations.
That dependency is absent from the selected 0.11.3 graph. No exception for this
vulnerability is present. Re-evaluate upgrading when a suitable dependency graph
passes the audit. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0387.html).

Two narrowly scoped unmaintained-package notices are accepted in `deny.toml`:

- `RUSTSEC-2026-0374`: `basic-toml`, reached through `i18n-config` while compiling
  age's translation macros. It parses checked-in crate build metadata rather
  than imported handover files. [Advisory](https://rustsec.org/advisories/RUSTSEC-2026-0374.html).
- `RUSTSEC-2026-0173`: `proc-macro-error2`, used by the same translation macro
  chain during compilation. It does not process runtime handover input. The
  compiler is pinned; future Rust upgrades must address its compatibility warning.
  [Advisory](https://rustsec.org/advisories/RUSTSEC-2026-0173.html).

`deny.toml` also accepts one cryptographic advisory, `RUSTSEC-2026-0620`, because
it does not reach this project's use of the affected crate:

- `curve25519-dalek 4.1.3` is reached only through `age 0.11.3` ->
  `x25519-dalek 2.0.1`, which exercises X25519 x-only scalar multiplication. The
  advisory states that x-only multiplication is unaffected; the fault is in the
  Edwards and Ristretto scalar multiplication of the AVX-512 backend.
- No Edwards or Ristretto consumer exists: `ed25519-dalek` is absent from the
  locked graph, and `deny.toml` now refuses it outright so a future dependency
  cannot introduce one silently under this exception.
- On `4.0.0-4.1.3` that backend needs a nightly compiler plus runtime AVX-512
  selection. `rust-toolchain.toml` pins stable 1.98.0 and every CI job installs
  it, so the affected code path is not compiled.
- No fixed `4.x` release exists. The patched `curve25519-dalek 5.1.0` arrives only
  with `x25519-dalek 3`, which `age 0.13.0` requires; that age release also pulls
  the HPKE/P-256 graph and with it `crypto-bigint 0.5.5` from
  `RUSTSEC-2026-0387`, which is worse and is why 0.12.1 was rejected above.

Remove the exception when an age release reaches `curve25519-dalek 5.1.0` without
reintroducing `RUSTSEC-2026-0387`; revisit it if anything adds an Edwards or
Ristretto operation, or if the workspace adopts a nightly compiler.

These are maintenance exceptions for the two macros and a non-reachable
cryptographic backend; none of them accepts an affected operation on this
project's inputs.
Wrapper restrictions in `deny.toml` reject a new direct or runtime dependency
path to these packages; only the reviewed translation-macro chain is allowed.
Remove them when the translation dependency chain is maintained without adding
an affected runtime dependency. Re-check the actual graph with `cargo tree`
before changing the rationale. Do not infer audit cleanliness merely from a
package's age, version number, or continued compilation.

## Linux terminal verification

The Linux-only development dependency `signal-hook = 0.3.18` (MIT OR Apache-2.0)
was already present through the terminal library. The guardian terminal fixture
uses its safe `flag::register` API with default features disabled. Source review
of that path confirmed the registered action only stores an atomic boolean;
filesystem and terminal operations happen in the fixture's ordinary loop.
The fixture observes SIGWINCH and leaves inherited ignored signals intact.
No new package, runtime core dependency or advisory exception was introduced.

## Linux descriptor hygiene

The experimental Linux shim pins `fuxix = 0.8.0` (MIT) for its safe
`cloexec_from` wrapper. The package has no build script and depends only on
`libc`, which was already in the lockfile. Review of the pinned source covered
the Linux `close_range(CLOSE_RANGE_CLOEXEC)` call, its `/proc/self/fd` fallback,
descriptor flag preservation and error conversion. The fallback enumerates
descriptors and therefore relies on a trustworthy procfs and a single-threaded
shim; neither this review nor the local exec test qualifies a hostile mount
namespace or concurrent descriptor creation. Errors refuse target exec.
The shim role is entered before normal CLI initialization; the core and
actual-guardian tests do not yet prove all production embedding or race cases.
The normal locked dependency audit and hosted integration remain required.
The locked dependency audit passed with this graph at `2414290` in
[CI run 40836137547](https://github.com/shahzadlone/agent-swapper/actions/runs/40836137547/job/123321241350).
That does not substitute for the pending delegated integration and race tests.

## Terminal signal restoration

The CLI directly pins the already-transitive `signal-hook = 0.3.18` on Unix.
Dashboard and hidden handover entry register atomic flags for INT, TERM and HUP.
The terminal workflow restores settings before the safe `emulate_default_handler` API
re-raises the original signal. Source review covered that API's default-handler
reset, unblocking and re-raise path, including its abort fallback if delivery
fails. No other workflow thread installs handlers for these signals. Registration
guards remove their actions on startup failure and exit. I/O does not run in
the signal callback. Dashboard handlers are removed before native launch;
foreground launch and login share their own interrupt handler with the shell
commands. This adds no package or advisory exception.

### Bounded terminal input

The CLI pins crossterm 0.29.0 and selects its `use-dev-tty` event backend on
Unix. The default Mio backend's inner TTY read loop ignores zero-byte reads
and non-retryable read errors; it can remain inside `poll` after terminal loss
without returning to our signal check. Repeated provider-free PTY shutdown
tests reproduced that hang locally. The selected backend breaks its inner
loop on a zero-byte read and retains the outer poll deadline.

Raw dashboard and hidden-passphrase input also use `VMIN=0, VTIME=1`, so an
incomplete UTF-8 or escape sequence reaches that deadline without needing a
second byte. Crossterm caches the original terminal settings before this
adjustment and restores them before shell/agent input resumes. This is not
a timeout on a user's thinking time or a completed key sequence: later bytes
still complete pending input. PTY tests exercise partial-input interruption,
repeated terminal loss and a successful encrypted pack whose Unicode password
character arrives across several read deadlines.

This feature adds locked `filedescriptor 0.8.3` (MIT) on Unix. Its published
manifest has no build script and depends on already-locked libc, thiserror 1,
and Windows bindings. Source review covered the Unix poll conversion and the
macOS select implementation's descriptor bounds; only short application poll
timeouts reach this path. It adds no network, cryptography or credential logic.
The locked advisory/license/source audit passes locally with existing duplicate
version warnings and no new exception. Hosted Linux/macOS terminal checks and
the rebuilt candidate gates remain required.

The dashboard also wraps its terminal writer during destruction. Active writes
retain their original errors; only the terminal destructor's final cursor
output is best-effort. Ratatui 0.30.2 otherwise reports a failed cursor write
with `eprintln!`, which can panic when stderr is disconnected too. Repeated
both-stream PTY loss reproduced that exit-101 path locally. Independent raw-mode
and alternate-screen restoration still run; this does not suppress launch errors
or let a failed render continue.

Interactive handover retains the handlers through cryptography and publication;
unregistering immediately after a prompt would remove the actions while that
command is still running. Pipe-based secret input retains its existing signal
behavior. The CLI also enables the existing `rustix` dependency's termios feature
for safe `tcflush(IFlush)`: unread input is discarded before restoring echo.
No new runtime package is introduced.

## Windows custody verification

The experimental Windows supervision backend and its custody examples use
exact Windows-target dependencies `process-wrap 10.0.1` and `win32job 2.0.3`,
both MIT OR Apache-2.0, plus the Microsoft Windows bindings. Native launch uses it only with the explicit experimental Windows containment
option. Only std, Job Object, and creation-flag support is enabled in
process-wrap; Tokio and tracing are disabled. The two libraries currently use
different Windows binding versions, both recorded and audited in Cargo.lock.

Source review found that process-wrap's std Job wrapper alone lacks
kill-on-close and an adequate empty-Job wait. The verification example supplies
separate root ownership and membership checks. The reusable backend instead
creates a private kill-on-close Job for each run, without assigning the
supervisor itself. Its `spawn_with` callback runs after `pre_spawn` adds
CREATE_SUSPENDED and before `wrap_child` resumes the target. It assigns the
owned process handle and invokes durable admission before returning the child.
Only the known JobObject wrapper is installed; arbitrary creation flags are
not accepted. Inner-Job termination and outer-Job membership queries avoid the
completion-port wait. `into_inner` is never called (it leaks the Job handle).

Source inspection confirmed that win32job creates an unnamed Job with null
security attributes (non-inherited handle). Its fixed membership buffer returns
query errors on overflow; those errors fail closed. A successful query's returned
PID list is the observation used here. Targeted termination uses process-wrap's
nested Job; before resume both Jobs contain exactly the suspended initial child,
so descendants inherit both. The outer Job provides kill-on-close independently.
Neither library's presence nor a clean advisory scan proves these invariants;
[backend fixtures](custody.md) must exercise them on Windows. Some internal
process-wrap failure cleanup uses an unbounded native wait; the wrapper's own
normal stop polling and admission-guard waits are bounded. Without the optional
process-lifetime root Job, a crash before the first assignment can leak a
suspended process. The CLI now installs that root for the explicit Windows
containment option; its new crash-window fixture awaits hosted validation.
No new advisory or licensing exception was added.

## Linux activation credential decoding

The separate `tools/linux-manager-evaluation` workspace pins `nix = 0.31.3`
(MIT, only `socket` enabled) for `SO_PEERCRED`, and `unix-ancillary = 0.6.1`
(MIT, default features disabled) for credential-bearing packet receive. Root
workspace runtime dependencies are unchanged; the later journal integration
adds this client only as a Linux development dependency. The original isolated
checkpoint added three locked packages to its evaluation graph: nix,
unix-ancillary and nix's build-time cfg_aliases; their other dependencies were
already locked.

This avoids the credential PID representation in rustix 1.1.6, which embeds a
nonzero integer even though the kernel can supply PID zero. See
[rustix issue 1698](https://github.com/bytecodealliance/rustix/issues/1698).
The evaluation tool no longer uses rustix `UCred` or `socket_peercred`.
The root guardian's rights receiver keeps credential reception disabled. Its
EOF check temporarily enables `SO_PASSCRED` with zero ancillary capacity, so
the kernel marks every queued packet truncated and discards its controls;
no credentials enter the Rust decoder. The prior socket option is restored
before subsequent protocol reads, including on errors and `WouldBlock`.

Source inspection covered nix's integer-only `UnixCredentials`, peer-credential
sockopt wrapper, and unix-ancillary's low-level receive, checked byte parser,
integer credential representation, descriptor ownership and Linux CLOEXEC path.
The published unix-ancillary archive was verified against SHA-256
`5b8acd22a6c7aa27eb5b947514b22601274a86d56fe671ec1e15960e536d6d6d`.
Only fresh kernel receive output is converted to owned descriptors; unread
rights close on drop, and Linux receive uses atomic `MSG_CMSG_CLOEXEC`.
Version 0.6.1 also closes unexposed `SCM_PIDFD` descriptors. The observer enables
only `SO_PASSCRED`; it does not obtain an authoritative sender pidfd or assert
that every possible control-message type is exposed by the library.

The socket must be nonblocking and packet receive has an absolute deadline.
Tests cover kernel PID-zero credentials, payload/control truncation and release
of rejected transferred capabilities. The locked license/advisory/source audit
passes without a new exception. A focused Opus review of the supplied replacement
source completed without a must-fix decoder finding under the stated 64-bit
Linux model. Its hardening follow-up reduces the receive capacity to exactly
one credentials message, so additional controls trigger truncation even when
the library would otherwise silently discard their type. The nix struct getter's
initialization and size check were also inspected directly. Unused dependency
APIs and complete production qualification remain outside this review's scope.

The Rust activation fixture also pins the already-reviewed `fuxix = 0.8.0`
for the same single-threaded CLOEXEC operation used by the core shim above.
It adds that package only to the evaluation workspace and enables rustix's
existing `time` feature for a shared Linux monotonic timestamp. The already
locked tempfile package is now a direct development dependency because the
fixture compiles the core's shared transport regression tests. No root runtime
dependency changes or new policy exceptions are introduced.

## Licensing and distribution

BSD-3-Clause is allowed for the RustCrypto/Dalek dependencies. The existing
MPL-2.0 exception is limited to unmodified `option-ext 0.2.0`, used by the
platform-directory helper. Preserve its license and source availability when
packaging binaries. Preserve applicable notices from every dependency; passing
cargo-deny does not itself generate a distribution's notice bundle. Provider
artwork notices remain in `assets/brand/THIRD_PARTY_NOTICES.txt`.

Upstream implementation code has not been copied into the Rust application.
The research clones and model-review transcripts are excluded from the repository.

The evaluation client is also a Linux-only development dependency of core for
real lease/journal integration tests. Service/writer roles remain binary-only.
The root and nested lockfiles retain the same reviewed zbus, Tokio, zruntime,
rustix, nix, unix-ancillary and fuxix versions; the CI dependency-boundary check
rejects drift or evaluation dependencies in the normal/build graph. This adds
no async runtime or manager client to the shipped CLI.

The separate `exec_event` example enables pinned nix 0.31.3's `ptrace` and
`signal` features as development dependencies only. No crate version or
production dependency changes. Source inspection covers the `traceme`,
`setoptions`, `cont`, `detach` wrappers and typed child wait decoding; the spike
uses no memory/register operations or externally supplied PID. The containing
example retains `unsafe_code = forbid`. This limited review does not qualify
ptrace-based production launch or provider compatibility.


The read-only Linux manager extraction introduces the local
`agentswapper-linux-manager` workspace crate. It uses the already pinned zbus
6.2.0, Tokio 1.54.1, nix 0.31.3, rustix 1.1.6 and serde, plus the shared runtime.
Both lockfiles retain their existing registry versions. Its only implemented
consumer is the qualification client; it is absent from core/CLI normal build
graphs and from the helper runtime's dependencies. The boundary check also refuses
application, encryption, database and fixture-only transport dependencies in the
new manager crate. Production integration still needs a separate policy/launch
consumer and its own package and platform evidence.

The Linux origin candidate reuses pinned libc 0.2.191 and rustix 1.1.6, adding
Rustix's `thread` feature for safe current-TID and capability queries. Registry
versions are unchanged. A small module owns the fixed namespace-query ioctls and
credential queries not exposed by Rustix; unsafe code is denied elsewhere in
the crate and each native operation documents its ownership and safety contract.
It does not expose namespace/credential mutation or arbitrary ioctl calls and is
used before installation selection and manager prerequisites. The managed
launcher remains disabled. See [namespace origin](linux-origin.md)
for the primary kernel contracts, review and pending native qualification.

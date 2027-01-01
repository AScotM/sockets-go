# sockets-go

Linux socket diagnostics and observability in Go.

Version: **4.0.0**  
License: **GNU GPL v3**

The original application reported aggregate socket accounting. Version 4 is a
complete reconstruction: aggregate counters, per-socket inventory, state
analysis, queue inspection, process ownership, cgroup attribution, filtering,
JSON snapshots and watch-mode change detection.

It is a read-only terminal utility with no external Go dependencies, shell
commands, traffic capture, DNS lookups, network probes or socket modifications.

## Requirements

- Linux with procfs
- Go 1.27 (the module's target version)
- cgroup v2 for optional cgroup and systemd unit-path attribution

Btrfs, XFS and other filesystem types do not affect procfs socket collection.

## Build

```bash
go version
go build -o sockets-go .
./sockets-go --version
./sockets-go
```

Or:

```bash
make
./sockets-go --summary-only
```

Because version 4 is organized into several readable Go source files, use
`go run .` instead of `go run main.go`.

## Socket accounting

```bash
./sockets-go --summary-only
```

Reads `/proc/net/sockstat` and `/proc/net/sockstat6` and preserves all named
counter groups and keys, including future kernel-specific counters. Known TCP
and UDP memory-page counters are converted using the actual system page size;
fragment memory is already in bytes. Counter values that cannot be parsed are
omitted and reported as a partial source, never silently replaced with zero.

Some kernel counters are global or have different accounting scopes; aggregate
sockstat values need not equal sums of individual socket table rows.

## Socket inventory

```bash
./sockets-go --protocol tcp
./sockets-go --protocol tcp --listen
./sockets-go --protocol udp --sort rx --details
./sockets-go --protocol unix --all --details
./sockets-go --family ipv6 --all
```

Reads these tables, where available:

| Source in /proc/net | Meaning |
| --- | --- |
| tcp, tcp6 | IPv4/IPv6 TCP |
| udp, udp6 | IPv4/IPv6 UDP |
| udplite, udplite6 | IPv4/IPv6 UDP-Lite |
| raw, raw6 | IPv4/IPv6 raw IP |
| unix | UNIX domain sockets (including abstract paths) |

IPv4 and IPv6 addresses are decoded from native-endian 32-bit words. Port
fields are parsed directly as hexadecimal values. The inventory includes state,
local and remote endpoints, inode, socket UID where available, transmit and
receive queue fields, TCP timers and retransmit fields, UDP drop counters if
present in the table, and UNIX socket types, flags and paths.

For non-listening internet sockets the queue values are byte-valued kernel
accounting fields, which are not necessarily application payload bytes.
Listening TCP socket queue fields have backlog semantics (receive queue is the
pending accept backlog), so they are labeled separately and excluded from
byte-queue aggregates. UNIX table rows have no internet queue or UID columns.
Raw socket port fields represent protocol-related numeric values, not transport
ports; the local/remote-port filters therefore exclude raw sockets.

State labels are allocated according to the socket protocol. For example,
TCP 0A is LISTEN, UDP 07 is UNCONN, and UNIX listening sockets are identified
by the accept-connection flag. Unknown state/type codes remain visible.

## Filtering and sorting

```bash
./sockets-go --protocol tcp4 --local-port 80
./sockets-go --protocol tcp --state ESTABLISHED,CLOSE_WAIT
./sockets-go --remote 192.0.2.0/24 --sort rx --all
./sockets-go --local 127.0.0.1 --uid 1000
./sockets-go --family ipv6 --remote 2001:db8::/32
```

Protocol selectors are comma-separated. A protocol name such as `tcp` matches
both address families; `tcp4` or `tcp6` selects one. Supported selectors:
all, tcp, tcp4, tcp6, udp, udp4, udp6, udplite, udplite4, udplite6, raw,
raw4, raw6, unix.

Different filter types are combined with AND; comma-separated protocol/state
values are combined with OR. IP filters accept a single address or CIDR
prefix; IPv4-mapped IPv6 addresses can match IPv4 filters. The UID filter is
the socket's UID, not necessarily the UID of an owning process. UNIX sockets
are excluded when an internet-only address, port or socket UID filter is used.

The aggregate accounting and source status are always shown. Table summaries
show all discovered records and the per-state/queue totals for selected
records. Inventory output is limited to 40 rows by default; use `--all` for
a full inventory. The selected rows are sorted deterministically.

## Process ownership

```bash
./sockets-go --owners --listen --details
./sockets-go --pid 1234 --all --details
./sockets-go --owners --sort owners
```

The optional ownership scan maps socket inodes to links under
`/proc/<pid>/fd`. Each owning process includes its PID, process command name,
real UID, matching descriptor numbers, unified cgroup path and nearest
.service or .scope component (where visible).

A socket may be shared by multiple processes or duplicated file descriptors.
All visible matches are returned rather than selecting one arbitrary owner.
The owner scan is opt-in because it adds procfs I/O and depends on access
permissions. A UID, PID or cgroup may be unavailable because of kernel
restrictions, SELinux, PID namespace visibility, short-lived processes or
permissions. Unresolved sockets are **not** necessarily ownerless; TCP
TIME_WAIT entries and other inode-zero rows may have no process descriptor.
Coverage counters report skipped processes, skipped FD links and unmatched
nonzero inodes.

Run as an ordinary user first. Where policy permits, root can resolve more
owners:

```bash
sudo ./sockets-go --owners --listen --details
```

The tool does not alter SELinux policy, namespaces, process settings or system
configuration. Systemd attribution is a cgroup-path hint, not a D-Bus query.
Ownership is a best-effort snapshot: procfs is not atomic, and descriptor
reuse and process exit can occur during the scan.

## Network namespaces

By default, the tool reads the current network namespace through /proc/net.

```bash
./sockets-go --netns-pid 1234 --summary-only
sudo ./sockets-go --netns-pid 1234 --owners --details --all
```

With a positive PID, the collector reads the network tables via
`/proc/<pid>/net` without executing setns or modifying the namespace.
The target process start time and, when readable, namespace link are checked
before and after collection. In watch mode an observed target identity or
namespace change stops the run instead of mixing snapshots. Owner scanning
uses visible process FDs under the configured proc root to resolve matching
inodes; a process can own sockets opened in another namespace. This can be
useful for containers, provided the target PID and socket tables are visible.

The tool does not discover remote VMs or inspect another machine automatically.
Run it inside each VM or against an appropriate local container namespace.
Permissions still apply to the selected PID.

## Watch mode

```bash
./sockets-go --watch 2s
./sockets-go --watch 1s --count 10 --protocol tcp --sort rx
./sockets-go --watch 2s --count 5 --json --all > snapshots.jsonl
```

Each iteration collects a fresh snapshot and waits for the specified interval.
Ctrl+C and SIGTERM stop continuous collection gracefully between reads.
The next snapshot includes a best-effort comparison with the previous one:
observed appearances, disappearances, and state changes.

Comparison uses all socket rows, before inventory filtering and row limits.
It compares only tables that were read completely in both snapshots; partial
or unavailable tables are excluded rather than yielding invented
disappearances. Identity is based on table, inode and endpoint/path. Inode
reuse, inode-zero sockets and short-lived activity limit precision.
This is sampled change detection, not a lossless kernel event trace.

## JSON output

```bash
./sockets-go --json --pretty
./sockets-go --json --all --owners
./sockets-go --json --summary-only
```

JSON mode emits one JSON object per snapshot, suitable for JSON Lines
processing. `--pretty` is available only for a single snapshot. Each object
contains version, collection time, namespace information, system page size,
socket accounting, source coverage, summaries, optional ownership coverage,
optional changes and the inventory array. Fields unavailable in a socket
record are omitted; a successfully read zero is retained.

`--summary-only` leaves the inventory array empty and reports how many selected
rows were omitted. Diagnostics and errors go to standard error. No command
line arguments are collected; socket paths and process command names may still
contain user-specific data, so review JSON before sharing.

## CLI options

| Option | Description |
| --- | --- |
| --version | Print version |
| --help | Show options |
| --protocol LIST | Comma-separated protocol selectors |
| --family FAMILY | all, ipv4, ipv6, unix |
| --state LIST | Comma-separated state selectors |
| --listen | Listening TCP/UNIX sockets |
| --uid UID | Internet socket UID |
| --local IP/CIDR | Local address filter |
| --remote IP/CIDR | Remote address filter |
| --local-port PORT | TCP/UDP/UDPLite local port |
| --remote-port PORT | TCP/UDP/UDPLite remote port |
| --owners | Resolve visible socket owners |
| --pid PID | Filter by owning PID; enables owner scan |
| --netns-pid PID | Collect target process network tables |
| --sort FIELD | protocol, local, remote, state, tx, rx, inode, owners |
| --limit N | Inventory row limit, default 40 |
| --all | Show all selected rows |
| --summary-only | Hide inventory |
| --details | Extended socket and owner information |
| --watch DURATION | Repeat, e.g. 2s (minimum 50ms) |
| --count N | Stop after N snapshots |
| --json | JSON Lines output |
| --pretty | Indented single JSON snapshot |
| --strict | Fail on malformed or unreadable sources; missing optional tables remain allowed |
| --proc-root PATH | Alternate procfs root, useful for offline fixtures |
| --sockstat-path PATH | Override aggregate IPv4 source |
| --sockstat6-path PATH | Override aggregate IPv6 source |

Exit status 0 indicates successful collection, 1 indicates a collection/output
error, and 2 indicates invalid flags. Missing optional sources are not fatal
when useful data remain available; their status is always included.
Sockstat path overrides are retained from older releases. The old --log-level
flag is removed; source coverage and structured diagnostics replace it.
The JSON schema is new in this version.

## Technical limitations

- Individual tables and process descriptors are read sequentially; this is
  not an atomic kernel snapshot.
- The utility reads procfs rather than Netlink inet_diag or eBPF. It does not
  provide per-packet data, RTT, congestion window or connection duration.
- The optional procfs fixture root is intended for data from the same
  endianness and page size as the inspecting host.
- Missing and partially parsed sources are explicitly identified. Malformed
  rows are skipped, with bounded diagnostic details. An empty table with its
  normal header is valid.
- No active connection, port scan, DNS resolution or outbound request is made
  by the program.

## Tests

```bash
make fmt
make check
make test
```

Equivalent:

```bash
gofmt -w *.go
go vet ./...
go test -v ./...
go test -race ./...
```

Tests cover address decoding (IPv4/IPv6 and endianness), socket states, UNIX
paths, queue and memory semantics, invalid rows, source status, filters,
inventory limits, ownership across multiple processes and descriptors,
namespace selection, watch JSON, and a live loopback listener.

**Build verification note:** the release workspace did not have a Go compiler
or gofmt, so the supplied code and fixture/test structure were reviewed
statically, but compilation and test execution were not possible there.
Run the commands above on Fedora with Go 1.27 before publishing.

## Project structure

```text
sockets-go/
├── main.go
├── model.go
├── parser.go
├── collector.go
├── analysis.go
├── output.go
├── parser_test.go
├── collector_test.go
├── analysis_test.go
├── go.mod
├── Makefile
├── README.md
├── CHANGELOG.md
└── LICENSE
```

## License

GNU General Public License, version 3. See LICENSE.

# tat: Traffic Analysis Tool

Open a packet capture and see what happened on the network: who talked to whom, what was downloaded, which names were looked up, and what looks suspicious. Everything runs on your machine, offline, from one file.

by JM (ket_chup)

```sh
tat capture.pcap
```

That one command reads the capture and opens a dashboard in your browser.

---

## Two tools, one codebase

| | **tat** | **tat-ai** |
|---|---|---|
| What it is | The traffic analyzer | tat plus a small built-in language model |
| Detections, search, report, dashboard | Yes | Yes |
| Finds names and requests that are unlike the rest | No | Yes |
| Search by meaning ("software update") | No | Yes |
| Binary size | Small | About 25 MB larger (the model is inside) |
| Needs internet | Never | Never |

Both read the same cases, so you can start with tat and open the same capture later with tat-ai.

### tat

A fast, offline packet analyzer for pcap and pcapng files. It turns a capture into tables (hosts, conversations, DNS, HTTP, TLS), runs built-in detections, and gives you three ways to look at the results: the terminal, an offline HTML report, and a live dashboard.

### tat-ai

The same tool with a language model compiled in. The model reads the text in the traffic (DNS names, web requests, user agents, TLS server names) and points out what does not fit with the rest of the capture. It also lets you search by meaning instead of exact words.

---

## Quick start

```sh
tat capture.pcap                 # open the dashboard for a capture
tat                              # menu: pick a saved case and what to do with it
tat findings capture.pcap        # detections in the terminal, most serious first
tat report capture.pcap          # one HTML file you can share or archive
```

In the dashboard, start with **Look here first** on the Overview. It lists the detections, most serious first. Click one to see the traffic behind it.

Colors are kept simple: **red** marks something worth a look, **yellow** is what you selected or searched for, **blue** is ordinary traffic.

---

## What tat can do

**Read captures**
- pcap and pcapng, including multiple interfaces and any timestamp precision.
- Ethernet, VLAN, Linux cooked capture, macOS loopback, raw IP, IPv4, IPv6, TCP, UDP, ICMP, ARP and DNS.
- Large files stream through: packet bytes are not copied, tat remembers where each packet sits in the original file.

**Understand the traffic**
- **Hosts**: every address, traffic sent and received, MAC addresses.
- **Flows**: every conversation, who started it, bytes each way, and how it ended (closed, refused, no answer, reset).
- **DNS**: every query and answer, including failed lookups.
- **HTTP**: each request paired with its response: method, host, path, status, user agent, file type, size and sha256 of the body. The file type is read from the file itself, not from what the server claims.
- **TLS**: the server name the client asked for, TLS version, cipher, certificate details (TLS 1.2 and older), and the JA3, JA3S and JA4 fingerprints that identify client software.
- HTTP and TLS are recognised by their content, so they are found on any port.

**Detect** (`tat rules` lists every rule and its threshold)

| Severity | Detections |
|---|---|
| High | Port scans, host sweeps, DNS tunnels, executables downloaded over plain HTTP |
| Medium | Beaconing (regular check-ins), DGA-style failed lookups, clear-text logins (HTTP Basic, FTP, Telnet, POP3, IMAP), large uploads to the internet, ports used by malware and remote access, self-signed or expired certificates, one IP with two MAC addresses (ARP spoofing) |
| Low | Old TLS versions, long connections, uncommon ports, HTTP to bare IP addresses, scripted HTTP clients (curl, Python, PowerShell) |
| Info | Packet loss |

Every finding explains why it may matter and what else it could be, and links to the exact traffic behind it, with a filter you can paste into Wireshark.

**Search**
- Type any text in a table, or use the filter language: `flow.bytes > 1MB and flow.sport == 443`, `http.kind == pe`, `tls.self_signed == true`.
- Typos get a suggestion: `flow.byte` gives "did you mean flow.bytes?".
- `tat fields` lists every field and what it means.

**Keep and share evidence**
- `tat report`: one self-contained HTML file. No server, no internet, nothing loads from outside.
- `tat export`: save matching traffic as a new capture for Wireshark.
- `tat carve`: save files that were sent over HTTP, with a manifest of their sha256 hashes.
- `tat note` and `tat tag`: write notes on a host, flow or finding. Every change is logged.
- `tat diff`: compare two captures, for example a normal day against today.

---

## The model in tat-ai

**What it is.** all-MiniLM-L6-v2, a small sentence-embedding model (22 million parameters, Apache 2.0 license). It is not a chatbot and it does not generate text. It turns a piece of text into a list of numbers so that texts with similar meaning get similar numbers.

**How it is built in.** tat-ai runs the model with its own Go code (tokenizer, six transformer layers, pooling). There is no Python, no outside library and no download. The weights are stored compactly (8-bit, about 23 MB) inside the binary.

**What it does with your capture.** It takes every distinct DNS name, web request, user agent and TLS server name, and:

1. **Scores how unusual each one is.** Each item is compared with its five closest neighbours of the same kind. An item that resembles nothing else gets a high score. The least typical tenth of each kind is marked **unusual**.
2. **Groups items with similar meaning**, so hundreds of names collapse into a handful of groups.
3. **Searches by meaning.** `tat-ai ai search capture.pcap "software update"` finds update servers and download paths even when the words differ.

**What it is not.** Unusual does not mean malicious. A random-looking tracking domain and a real tunnel can both stand out. The model points you at what to read; it does not decide. Every result links to its traffic so you can check it yourself.

**How it is checked.** The Go code is tested against an independent implementation, and against the original model in the sentence-transformers library: the test requires the same tokens and nearly identical results (see "Optional accuracy check" below).

**Speed.** The analysis runs once when a capture is read, and the results are saved with the case. It uses all CPU cores. Up to 3,000 items per kind are analysed. On large captures this step can take tens of seconds.

---

## Use cases

**Incident response.** A host is suspected of compromise. Open its capture, read Look here first, follow the beacon or the executable download to the exact packets, carve the file, export the conversation for Wireshark, and write notes as you go.

**Threat hunting.** Rules catch what someone thought of in advance. tat-ai's unusual list catches the odd one out: a strange subdomain, a user agent seen once, a server name unlike any other.

**Baselining and change detection.** `tat diff baseline.pcap today.pcap` lists new hosts, new services, new DNS names, new TLS fingerprints and new findings.

**CTFs and labs.** Get the shape of an unknown capture in seconds: who talked, which files moved, where the credentials went in clear text.

**Teaching.** The dashboard explains every column, every finding says why it matters, and every row gives the matching Wireshark filter, so students learn both tools at once.

**Reporting.** Hand a single HTML file to someone who does not use the command line. It works offline and shows the same tables and findings.

---

## Commands

`<case>` is a capture file (read on first use), a case folder, or a case ID.

```sh
# start
tat capture.pcap                        # dashboard
tat                                     # menu
tat gui                                 # dashboard with every saved case

# look
tat summary  <case>                     # overview in the terminal
tat findings <case> [--severity medium] # detections
tat hosts | flows | ports | dns | http | tls | packets <case>
tat show     <case> <frame>             # one packet, decoded, with hex dump
tat pivot    <case> ip 10.0.0.5         # everything about one host
tat search   <case> 'http.kind == pe'   # filter any table

# share and keep
tat report   <case> -o case.html
tat export   <case> 'flow.sport == 4444' -o shell.pcap
tat carve    <case> --kind exe
tat note     <case> host:10.0.0.5 "first infected machine"
tat tag      <case> host:10.0.0.5 infected
tat diff     <baseline> <new>

# tat-ai only
tat-ai ai        <case>                 # unusual items per kind
tat-ai ai search <case> "login page"    # search by meaning

# reference
tat fields                              # filter fields and meanings
tat rules                               # detections and thresholds
tat cases                               # saved cases
```

Listing commands accept `--filter`, `--from` and `--to` (for example `14:02` or `+30s`), `--sort`, `--limit` or `--all`, `--json`, `--csv`, and `--ws` (adds a Wireshark filter per row).

---

## Report and dashboard

| | Report (`tat report`) | Dashboard (`tat gui`) |
|---|---|---|
| Form | One HTML file | Local web page served by tat |
| Works offline | Yes | Yes |
| Size limits | Top rows only, to stay small | Everything |
| Filter language | Text search | Full filter language |
| Packet bytes, notes, export, file download | No | Yes |
| Search by meaning (tat-ai) | No | Yes |

Both have: Overview with Look here first, a timeline you can drag to pick a time range, a network map, and tabs for findings, hosts, flows, ports, DNS, HTTP, TLS and packets (plus AI in tat-ai).

---

## Install and build

Needs Go 1.22 or newer. macOS and Linux, Apple silicon and Intel.

```sh
go mod tidy
go build -o tat ./cmd/tat
```

**tat-ai** (once, on a machine with internet):

```sh
go run ./tools/getmodel                 # downloads the model once and converts it
go build -tags ai -o tat-ai ./cmd/tat   # the model is now inside the binary
```

The resulting binary runs anywhere of the same system type without internet. Build for other systems:

```sh
CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -tags ai -o tat-ai-linux-amd64 ./cmd/tat
CGO_ENABLED=0 GOOS=linux  GOARCH=arm64 go build -tags ai -o tat-ai-linux-arm64 ./cmd/tat
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -tags ai -o tat-ai-mac-intel  ./cmd/tat
```

Drop `-tags ai` for plain tat. On macOS, a binary received over the internet may be blocked the first time; allow it with `xattr -d com.apple.quarantine tat-ai`.

**Release builds** (both tools, all four systems, checked for private data):

```sh
tools/release.sh
```

Nothing is committed or pushed. It stops if captures, reports, carved files or other local output would go into the source archive, builds with `-trimpath -buildvcs=false -ldflags "-s -w"` so your home folder, user name, repo path and git details are not inside the binaries, checks every binary and the source archive for those strings, and writes `dist/` with the binaries, `tat-source.tar.gz` (files git tracks or would track, never ignored ones, no git history) and `SHA256SUMS`.

**Optional accuracy check of the model** (compares tat-ai with the original model):

```sh
python3 -m venv /tmp/st && /tmp/st/bin/pip install sentence-transformers
/tmp/st/bin/python tools/getmodel/reference.py
rm -rf /tmp/st
go test -tags ai ./internal/ai -run Reference -v
```

---

## Safety and privacy

- **No network.** tat never connects anywhere. Reports load nothing from outside.
- **Your capture is untouched.** It is opened read-only. Each case is named by the capture's sha256.
- **Dashboard is local.** It listens on 127.0.0.1 only, needs a one-time token from the address tat prints, and refuses requests from other sites.
- **Passwords are not stored.** For HTTP Basic logins only the user name is kept.
- **Carved files are never opened.** They are saved with private permissions and never overwrite existing files. Treat them as possible malware.
- Cases live in `~/.tat/cases` (set `TAT_HOME` to move them). Reports and exports are written readable only by you.

---

## Limits

- HTTP/2 and HTTP/3 content is not parsed (their TLS handshakes are).
- TLS 1.3 encrypts certificates, so certificate details exist only for TLS 1.2 and older.
- QUIC appears as UDP traffic.
- Detection thresholds are fixed; there is no configuration file or allowlist yet.
- Findings and unusual items are leads for a person to check, not verdicts.

---

## Testing

```sh
go test ./...                     # all tests, using generated captures with known answers
go run ./tools/gen -o samples     # sample captures, including threats.pcap with one example of most detections
```

Parsers are fuzzed, the database layer is checked against real SQLite, and the dashboard and report are tested in a browser.

---

## License

tat is MIT licensed. The built-in model (all-MiniLM-L6-v2) is Apache 2.0. JA4 follows the BSD-licensed FoxIO specification. The original scripts are kept in `legacy/`.

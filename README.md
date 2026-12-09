# WireRemora

**English** | [한국어](README.ko.md)

A single-binary CLI tool for real-time packet capture and `.pcap` / `.pcapng` analysis in your web browser (`localhost:<port>`).

## Features

- **Direct Local File & Stream Input**: Open multi-GB `.pcap` / `.pcapng` files directly from local disk (CLI arg or OS native file picker, with zero browser upload overhead), stream live PCAP via `stdin`, or capture live from local network interfaces
- **Hybrid Dissection Engine**: Built-in pure-Go fast parser (Ethernet, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS, HTTP, TLS, WebSocket, SSH, Syslog) + on-demand `tshark` deep dissection
- **Session & Flow Visualization**: Color-coded sessions, TCP lifecycle & anomaly detection (retransmissions, RST, HTTP/DNS errors), Client ↔ Server sequence timeline, Follow Stream, and pop-out session tabs
- **Analysis Workflow Tools**: Display filter autocomplete & history, packet markers (`M`) & notes (saved in `.pcapng` comments compatible with Wireshark), full-text/regex/hex payload search with history, traffic analytics, and Light/Dark themes (English & Korean UI)

## Prerequisites

### Build Requirements
- **Go** 1.26+
- **Node.js** 18+ (with `npm`)
- **make**

### Optional Runtime Tools (Recommended)
- **Live Capture**: One of `dumpcap`, `tshark`, or `tcpdump` (macOS includes `tcpdump` by default)
- **Deep Protocol Dissection**: `tshark` (e.g., `brew install wireshark`)

## Installation

### 1. Build & Install from Source (Recommended)

```bash
make install
```

- Installs to `~/.local/bin/wireremora` by default (ensure `~/.local/bin` is in your `$PATH`).
- Override the installation directory with `INSTALL_DIR`:

```bash
make install INSTALL_DIR=/opt/homebrew/bin
# or
sudo make install INSTALL_DIR=/usr/local/bin
```

### 2. Remote Install without Cloning (`go install`)

```bash
go install github.com/premisan/wireremora/cmd/wireremora@latest
```

- Ensure `$(go env GOPATH)/bin` is in your `$PATH`.
- Note: For remote `go install` to bundle the web UI, the built frontend assets (`internal/webui/dist`) must be included in the target commit or release tag.

## Usage

```bash
# Start web UI (opens http://127.0.0.1:8088 automatically)
wireremora

# Open and analyze a saved PCAP / PCAPNG file
wireremora capture.pcapng

# Live capture on a specific interface and port
wireremora -i en0 -p 9090

# Live capture with a BPF filter (use sudo if interface permissions are required)
sudo wireremora -i en0 -f "tcp port 443 or udp port 53"

# Stream live packets from tcpdump via stdin
tcpdump -i en0 -U -w - | wireremora -
```

## Uninstall

### Installed via `make install`

```bash
make uninstall
# If installed to a custom directory:
# make uninstall INSTALL_DIR=/opt/homebrew/bin
```

### Direct Removal

```bash
rm -f "$(which wireremora)"
```

## License

[MIT](LICENSE)

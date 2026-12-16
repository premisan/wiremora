# Wiremora

**English** | [한국어](README.ko.md)

A single-binary CLI tool for real-time packet capture and `.pcap` / `.pcapng` analysis in your web browser (`localhost:<port>`).

<p align="center">
  <img alt="Wiremora Packet Analyzer" src="docs/screenshots/packets-dark.png" width="100%">
</p>

## Features

- **Direct Local File & Stream Input**: Open multi-GB `.pcap` / `.pcapng` files directly from local disk (CLI arg or OS native file picker, with zero browser upload overhead), stream live PCAP via `stdin`, or capture live from local network interfaces
- **Hybrid Dissection Engine**: Built-in pure-Go fast parser (Ethernet, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS, HTTP, TLS, WebSocket, SSH, Syslog) + on-demand `tshark` deep dissection
- **Session & Flow Visualization**: Color-coded sessions, TCP lifecycle & anomaly detection (retransmissions, RST, HTTP/DNS errors), Client ↔ Server sequence timeline, Follow Stream, and pop-out session tabs
- **Analysis Workflow Tools**: Display filter autocomplete & history, packet markers (`M`) & notes (saved in `.pcapng` comments compatible with Wireshark), full-text/regex/hex payload search with history, traffic analytics, and Light/Dark themes (English & Korean UI)

## Screenshots

| Network Topology | Session Sequence Timeline |
| :---: | :---: |
| ![Network Topology](docs/screenshots/topology-dark.png) | ![Session Sequence Timeline](docs/screenshots/sessions-dark.png) |
| **Traffic Analytics** | **Light Theme** |
| ![Traffic Analytics](docs/screenshots/analytics-dark.png) | ![Light Theme](docs/screenshots/packets-light.png) |

## Prerequisites

### Build Requirements (Only needed when building from source)
- **Go** 1.26+
- **Node.js** 18+ (with `npm`)
- **make** & Xcode Command Line Tools (on macOS, required for `make` and CGo-based native file dialogs)

### Optional Runtime Tools (Recommended)
- **Live Capture**: One of `dumpcap`, `tshark`, or `tcpdump` (macOS includes `tcpdump` by default)
- **Deep Protocol Dissection**: `tshark` (included with Wireshark CLI tools)

### Installing on macOS (Homebrew)

```bash
# Xcode Command Line Tools (provides make and CGo compiler)
xcode-select --install

# Required build tools (Go, Node.js / npm)
brew install go node

# Optional (recommended): tshark & dumpcap for deep dissection and live capture
brew install wireshark
```

## Installation

### 1. Pre-built Binary from GitHub Releases (Recommended)

**Install the latest version automatically (macOS / Linux):**

```bash
TAG=$(curl -fsSL https://api.github.com/repos/premisan/wiremora/releases/latest | grep '"tag_name":' | cut -d'"' -f4)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
mkdir -p ~/.local/bin
curl -fsSL "https://github.com/premisan/wiremora/releases/download/${TAG}/wiremora_${TAG}_${OS}_${ARCH}.tar.gz" | tar -xz -C ~/.local/bin wiremora
```

- Installs to `~/.local/bin/wiremora` (ensure `~/.local/bin` is in your `$PATH`, or extract to `/opt/homebrew/bin` / `/usr/local/bin`).
- **Manual download (macOS / Linux / Windows)**: Download the archive for your platform (`darwin_arm64`, `darwin_amd64`, `linux_amd64`, `linux_arm64`, `windows_amd64`) from [GitHub Releases](https://github.com/premisan/wiremora/releases/latest) and extract `wiremora`.
- **macOS note**: If downloaded via a web browser and blocked by Gatekeeper, run `xattr -d com.apple.quarantine ./wiremora` (not needed when installed with `curl` above).

### 2. Build & Install from Source

```bash
make install
```

- Installs to `~/.local/bin/wiremora` by default (ensure `~/.local/bin` is in your `$PATH`).
- Override the installation directory with `INSTALL_DIR`:

```bash
make install INSTALL_DIR=/opt/homebrew/bin
# or
sudo make install INSTALL_DIR=/usr/local/bin
```

### 3. Remote Install without Cloning (`go install`)

```bash
go install github.com/premisan/wiremora/cmd/wiremora@latest
```

- Ensure `$(go env GOPATH)/bin` is in your `$PATH`.
- Note: For remote `go install` to bundle the web UI, the built frontend assets (`internal/webui/dist`) must be included in the target commit or release tag.

## Usage

```bash
# Start web UI (opens http://127.0.0.1:19488 automatically)
wiremora

# Open and analyze a saved PCAP / PCAPNG file
wiremora capture.pcapng

# Live capture on a specific interface and port
wiremora -i en0 -p 9090

# Live capture with a BPF filter (use sudo if interface permissions are required)
sudo wiremora -i en0 -f "tcp port 443 or udp port 53"

# Stream live packets from tcpdump via stdin
tcpdump -i en0 -U -w - | wiremora -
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
rm -f "$(which wiremora)"
```

## License

[MIT](LICENSE)

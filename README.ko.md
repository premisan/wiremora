# Wiremora

[English](README.md) | **한국어**

웹 브라우저(`localhost:<port>`)에서 실시간 패킷 캡처와 `.pcap` / `.pcapng` 분석을 수행하는 단일 바이너리 CLI 도구입니다.

<p align="center">
  <img alt="Wiremora 패킷 분석 화면" src="docs/screenshots/packets-dark.png" width="100%">
</p>

## 주요 기능

- **로컬 파일 직접 열기 & 스트림 입력**: 브라우저 업로드 없이 로컬 디스크에서 `.pcap`/`.pcapng` 대용량 파일을 직접 읽기(CLI 인자·OS 파일 선택 창), `stdin` 파이프 스트리밍, 네트워크 인터페이스 실시간 캡처 지원
- **하이브리드 분석 엔진**: 순수 Go 고속 파서(Ethernet, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS, HTTP, TLS, WebSocket, SSH, Syslog) + `tshark` 심층 디섹션 연동
- **세션 · 흐름도 시각화**: 세션별 컬러 구분, TCP 상태 추적 및 이상 탐지(재전송·RST·오류), Client ↔ Server 시퀀스 흐름도, Follow Stream, 세션 새 탭 열기
- **편의 분석 도구**: 디스플레이 필터 자동 완성·히스토리, 패킷 마커(단축키 `M`) 및 메모(`.pcapng` 저장 시 Wireshark 호환 코멘트 보존), 페이로드 전문 검색(텍스트·정규식·Hex)·검색 히스토리, 트래픽 통계, 다크/라이트 모드 및 한·영 UI 지원

## 스크린샷

| 네트워크 토폴로지 | 세션 시퀀스 흐름도 |
| :---: | :---: |
| ![네트워크 토폴로지](docs/screenshots/topology-dark.png) | ![세션 시퀀스 흐름도](docs/screenshots/sessions-dark.png) |
| **트래픽 통계** | **라이트 테마** |
| ![트래픽 통계](docs/screenshots/analytics-dark.png) | ![라이트 테마](docs/screenshots/packets-light.png) |

## 사전 요구사항

### 빌드 시 필수 (소스에서 직접 빌드할 때만 필요)
- **Go** 1.26+
- **Node.js** 18+ (`npm` 포함)
- **make** 및 Xcode Command Line Tools (macOS 기준, `make` 및 CGo 기반 네이티브 파일 선택 창 빌드에 필요)

### 실행 시 선택 (권장)
- **실시간 캡처**: `dumpcap`, `tshark`, `tcpdump` 중 하나 (macOS는 `tcpdump` 기본 내장)
- **심층 프로토콜 디섹션**: `tshark` (Wireshark CLI 도구에 포함)

### macOS 설치 방법 (Homebrew)

```bash
# Xcode Command Line Tools (make 및 CGo 컴파일러 포함)
xcode-select --install

# 빌드 필수 패키지 (Go, Node.js / npm)
brew install go node

# 실행 시 선택 (권장): 심층 디섹션 및 실시간 캡처용 tshark, dumpcap
brew install wireshark
```

## 설치

### 1. GitHub Releases 바이너리 설치 (권장)

**최신 버전(`latest`) 자동 설치 (macOS / Linux):**

```bash
TAG=$(curl -fsSL https://api.github.com/repos/premisan/wiremora/releases/latest | grep '"tag_name":' | cut -d'"' -f4)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
mkdir -p ~/.local/bin
curl -fsSL "https://github.com/premisan/wiremora/releases/download/${TAG}/wiremora_${TAG}_${OS}_${ARCH}.tar.gz" | tar -xz -C ~/.local/bin wiremora
```

- 기본 설치 경로는 `~/.local/bin/wiremora`입니다 (`~/.local/bin`이 `$PATH`에 포함되어 있어야 하며, 원하면 `/opt/homebrew/bin` 또는 `/usr/local/bin`으로 변경할 수 있습니다).
- **수동 다운로드 (macOS / Linux / Windows)**: [GitHub Releases](https://github.com/premisan/wiremora/releases/latest)에서 OS·아키텍처별 아카이브(`darwin_arm64`, `darwin_amd64`, `linux_amd64`, `linux_arm64`, `windows_amd64`)를 내려받아 압축을 해제한 뒤 실행하세요.
- **macOS 참고**: 웹 브라우저로 직접 내려받아 Gatekeeper 경고가 뜰 경우 `xattr -d com.apple.quarantine ./wiremora`로 해제하세요 (위 `curl` 명령어로 설치하면 별도 해제 없이 바로 실행됩니다).

### 2. 소스에서 빌드 및 설치

```bash
make install
```

- 기본 설치 경로는 `~/.local/bin/wiremora`입니다 (`~/.local/bin`이 `$PATH`에 포함되어 있어야 합니다).
- 다른 경로에 설치하려면 `INSTALL_DIR`을 지정하세요:

```bash
make install INSTALL_DIR=/opt/homebrew/bin
# 또는
sudo make install INSTALL_DIR=/usr/local/bin
```

### 3. 클론 없이 원격 설치 (`go install`)

```bash
go install github.com/premisan/wiremora/cmd/wiremora@latest
```

- `$(go env GOPATH)/bin`이 `$PATH`에 포함되어 있어야 합니다.
- 원격 `go install`로 웹 UI까지 함께 동작하려면 저장소(또는 릴리스 태그)에 프론트엔드 빌드 결과물(`internal/webui/dist`)이 포함되어 있어야 합니다.

## 사용법

```bash
# 웹 UI 실행 (http://127.0.0.1:19488 자동 오픈)
wiremora

# 저장된 PCAP / PCAPNG 파일 분석
wiremora capture.pcapng

# 특정 포트에서 실시간 인터페이스 캡처
wiremora -i en0 -p 9090

# BPF 필터와 함께 실시간 캡처 (권한 필요 시 sudo 사용)
sudo wiremora -i en0 -f "tcp port 443 or udp port 53"

# tcpdump 파이프로 실시간 스트리밍
tcpdump -i en0 -U -w - | wiremora -
```

## 삭제

### `make install`로 설치한 경우

```bash
make uninstall
# 별도 경로에 설치했다면:
# make uninstall INSTALL_DIR=/opt/homebrew/bin
```

### 경로와 무관하게 직접 삭제

```bash
rm -f "$(which wiremora)"
```

## 라이선스

[MIT](LICENSE)

# WireRemora

[English](README.md) | **한국어**

웹 브라우저(`localhost:<port>`)에서 실시간 패킷 캡처와 `.pcap` / `.pcapng` 분석을 수행하는 단일 바이너리 CLI 도구입니다.

## 주요 기능

- **로컬 파일 직접 열기 & 스트림 입력**: 브라우저 업로드 없이 로컬 디스크에서 `.pcap`/`.pcapng` 대용량 파일을 직접 읽기(CLI 인자·OS 파일 선택 창), `stdin` 파이프 스트리밍, 네트워크 인터페이스 실시간 캡처 지원
- **하이브리드 분석 엔진**: 순수 Go 고속 파서(Ethernet, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS, HTTP, TLS, WebSocket, SSH, Syslog) + `tshark` 심층 디섹션 연동
- **세션 · 흐름도 시각화**: 세션별 컬러 구분, TCP 상태 추적 및 이상 탐지(재전송·RST·오류), Client ↔ Server 시퀀스 흐름도, Follow Stream, 세션 새 탭 열기
- **편의 분석 도구**: 디스플레이 필터 자동 완성·히스토리, 패킷 마커(단축키 `M`) 및 메모(`.pcapng` 저장 시 Wireshark 호환 코멘트 보존), 페이로드 전문 검색(텍스트·정규식·Hex)·검색 히스토리, 트래픽 통계, 다크/라이트 모드 및 한·영 UI 지원

## 사전 요구사항

### 빌드 시 필수
- **Go** 1.26+
- **Node.js** 18+ (`npm` 포함)
- **make**

### 실행 시 선택 (권장)
- **실시간 캡처**: `dumpcap`, `tshark`, `tcpdump` 중 하나 (macOS는 `tcpdump` 기본 내장)
- **심층 프로토콜 디섹션**: `tshark` (`brew install wireshark` 등)

## 설치

### 1. 소스에서 전역 설치 (권장)

```bash
make install
```

- 기본 설치 경로는 `~/.local/bin/wireremora`입니다 (`~/.local/bin`이 `$PATH`에 포함되어 있어야 합니다).
- 다른 경로에 설치하려면 `INSTALL_DIR`을 지정하세요:

```bash
make install INSTALL_DIR=/opt/homebrew/bin
# 또는
sudo make install INSTALL_DIR=/usr/local/bin
```

### 2. 클론 없이 원격 설치 (`go install`)

```bash
go install github.com/premisan/wireremora/cmd/wireremora@latest
```

- `$(go env GOPATH)/bin`이 `$PATH`에 포함되어 있어야 합니다.
- 원격 `go install`로 웹 UI까지 함께 동작하려면 저장소(또는 릴리스 태그)에 프론트엔드 빌드 결과물(`internal/webui/dist`)이 포함되어 있어야 합니다.

## 사용법

```bash
# 웹 UI 실행 (http://127.0.0.1:8088 자동 오픈)
wireremora

# 저장된 PCAP / PCAPNG 파일 분석
wireremora capture.pcapng

# 특정 포트에서 실시간 인터페이스 캡처
wireremora -i en0 -p 9090

# BPF 필터와 함께 실시간 캡처 (권한 필요 시 sudo 사용)
sudo wireremora -i en0 -f "tcp port 443 or udp port 53"

# tcpdump 파이프로 실시간 스트리밍
tcpdump -i en0 -U -w - | wireremora -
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
rm -f "$(which wireremora)"
```

## 라이선스

[MIT](LICENSE)

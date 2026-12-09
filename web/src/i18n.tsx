import React, { createContext, useContext, useEffect, useState } from 'react';

export type Lang = 'en' | 'ko';

const LANG_STORAGE_KEY = 'wireremora.lang';

export function detectInitialLang(): Lang {
  try {
    const saved = localStorage.getItem(LANG_STORAGE_KEY);
    if (saved === 'en' || saved === 'ko') return saved;
  } catch {
    // ignore storage errors
  }
  if (typeof navigator !== 'undefined') {
    const langs = navigator.languages && navigator.languages.length > 0
      ? navigator.languages
      : [navigator.language || 'en'];
    for (const l of langs) {
      const lower = (l || '').toLowerCase();
      if (lower.startsWith('ko')) return 'ko';
      if (lower.startsWith('en')) return 'en';
    }
  }
  return 'en';
}

const en = {
  // Navigation & TopBar
  'nav.packets': 'Packets',
  'nav.sessions': 'Sessions & Flow',
  'nav.search': 'Message Search',
  'nav.analytics': 'Analytics & I/O',
  'topbar.connecting': 'Connecting...',
  'topbar.stopCapture': 'Stop live capture',
  'topbar.startCapture': 'Start live capture',
  'topbar.openFile': 'Open PCAP / PCAPNG file',
  'topbar.save': 'Save filtered packets (.pcapng / .pcap)',
  'topbar.saveFormatTitle': 'Select Save Format',
  'topbar.savePcapng': '.pcapng (Recommended)',
  'topbar.savePcapngDesc': 'Preserves markers & notes (Wireshark compatible)',
  'topbar.savePcap': '.pcap (Classic)',
  'topbar.savePcapDesc': 'Raw packets only (universal compatibility)',
  'topbar.clearBufferTitle': 'Clear buffer — clears packets while keeping live capture running',
  'topbar.closeFileTitle': 'Close file — closes the opened PCAP file without deleting from disk',
  'topbar.clearCaptureTitle': 'Clear capture — clears all captured packets and sessions in memory',
  'topbar.switchToLight': 'Switch to Light mode',
  'topbar.switchToDark': 'Switch to Dark mode',
  'topbar.switchLang': 'Switch language to 한국어',
  'topbar.truncatedBadge': 'LIMIT',
  'topbar.truncatedTitle': 'Reached packet limit ({max}). Restart with --max-packets 0 for unlimited.',

  // Local File Open
  'localFile.nativeUnsupported': 'OS native file picker is unavailable in this environment. Open via CLI: `wireremora <file.pcapng>`.',
  'localFile.indexingBanner': 'Reading & indexing local file directly from disk:',

  // Live Capture Modal
  'live.modalTitle': 'Live Network Packet Capture',
  'live.selectIface': 'Select Network Interface',
  'live.noIp': 'No IP',
  'live.bpfLabel': 'BPF Capture Filter (Optional)',
  'live.bpfPlaceholder': 'e.g. tcp port 80 or 443, host 192.168.1.1, udp port 53',
  'live.resetBeforeStart': 'Clear existing packets before starting capture',
  'live.lastError': 'Recent capture error: {err}',
  'live.permissionHint': 'On macOS, if ChmodBPF permissions are not set, you can run `sudo wireremora -i {iface}`.',
  'live.cancel': 'Cancel',
  'live.start': 'Start Capture',
  'live.ifaceFetchError': 'Failed to list network interfaces',
  'live.startError': 'Failed to start capture',

  // Toasts
  'toast.bufferCleared': 'Cleared packet buffer while keeping live capture running.',
  'toast.fileClosed': 'Closed the opened PCAP file.',
  'toast.captureCleared': 'Cleared all captured packets and sessions.',
  'toast.saved': 'Saved {name} ({format})',
  'toast.savedPcapng': 'PCAPNG · markers/notes preserved',
  'toast.savedPcap': 'Classic PCAP',
  'toast.saveFailed': 'Save failed: {err}',
  'toast.fileLoaded': 'Loaded {name} ({count} packets)',
  'toast.fileError': 'File error: {err}',
  'toast.filterClearedForJump': 'Cleared active filters to jump to Packet #{id}.',
  'toast.markFailed': 'Failed to update marker',
  'toast.unknownError': 'Unknown error',

  // FilterBar
  'filter.placeholder': 'Display Filter (Tab to complete / ↑ for history) — e.g. http && http.status >= 400 | marked | ip == ...',
  'filter.clear': 'Clear filter',
  'filter.historyTitle': 'Filter history ({count})',
  'filter.autocompleteHeader': 'Filter Autocomplete (Tab to insert · Enter to apply)',
  'filter.showHistory': 'History ({count})',
  'filter.recentFilters': 'Recent Display Filters',
  'filter.showAutocomplete': 'Autocomplete',
  'filter.clearAll': 'Clear All',
  'filter.noHistory': 'No saved filter history.',
  'filter.deleteHistory': 'Remove from history',
  'filter.apply': 'Apply',
  'filter.syntaxError': 'Filter syntax error: {err}',
  'filter.quickFilters': 'Quick:',
  'filter.anomaliesOnly': 'Anomalies',
  'filter.anomaliesTitle': 'Show only retransmissions, RST, HTTP 4xx/5xx, and DNS errors',
  'filter.markedOnly': 'Marked',
  'filter.markedTitle': 'Show only marked packets (press M to toggle mark)',
  'filter.prevMark': 'Prev Mark',
  'filter.nextMark': 'Next Mark',
  'filter.prevMarkTitle': 'Jump to previous marked packet',
  'filter.nextMarkTitle': 'Jump to next marked packet',
  'filter.pinnedSession': 'Session #S{id}',
  'filter.unpinSessionTitle': 'Click to clear session filter',

  // Filter autocomplete descriptions
  'fs.http': 'HTTP protocol packets',
  'fs.tls': 'TLS / HTTPS protocol packets',
  'fs.dns': 'DNS queries and responses',
  'fs.ws': 'WebSocket frames',
  'fs.tcp': 'TCP segments',
  'fs.udp': 'UDP datagrams',
  'fs.icmp': 'ICMP / Ping packets',
  'fs.arp': 'ARP requests and replies',
  'fs.marked': 'Packets with a marker/bookmark',
  'fs.anomaly': 'Anomalous packets (retrans, RST, HTTP/DNS errors)',
  'fs.retrans': 'TCP retransmission packets',
  'fs.ip': 'Match source or destination IP',
  'fs.ipSrc': 'Match source IP',
  'fs.ipDst': 'Match destination IP',
  'fs.port': 'Match source or destination port',
  'fs.tcpPort': 'Match TCP port',
  'fs.udpPort': 'Match UDP port',
  'fs.session': 'Packets in a specific session (#S)',
  'fs.state': 'Session state (ESTABLISHED, CLOSED, RESET...)',
  'fs.phase': 'Packet phase (HANDSHAKE, REQ, RES, RESET...)',
  'fs.httpStatus': 'HTTP response status code (e.g. 400, 500)',
  'fs.httpMethod': 'HTTP request method (GET, POST...)',
  'fs.httpUri': 'HTTP URI path substring match',
  'fs.httpHost': 'HTTP Host header substring match',
  'fs.dnsQry': 'DNS query domain substring match',
  'fs.tlsSni': 'TLS SNI hostname substring match',
  'fs.tcpSyn': 'TCP SYN flag set',
  'fs.tcpRst': 'TCP RST (reset) flag set',
  'fs.tcpFin': 'TCP FIN (close) flag set',
  'fs.len': 'Compare total frame length in bytes',
  'fs.payloadLen': 'Compare payload length in bytes',
  'fs.contains': 'Search string in packet info or payload',
  'fs.payloadContains': 'Search string in packet payload',
  'fs.infoContains': 'Search string in Info summary',
  'fs.and': 'Logical AND operator',
  'fs.or': 'Logical OR operator',
  'fs.andNot': 'Logical AND NOT operator',
  'fs.dynIp': 'Observed IP in capture',
  'fs.dynPort': 'Observed port in capture',
  'fs.dynState': 'Session state',
  'fs.dynPhase': 'Packet phase',
  'fs.dynHttpMethod': 'HTTP method',
  'fs.dynHttpStatus': 'HTTP status code',
  'fs.dynHost': 'Observed host / domain in capture',

  // PacketTable
  'table.emptyTitle': 'No packets to display',
  'table.emptyDesc': 'Open a local PCAP / PCAPNG file directly from disk, stream via stdin (e.g. tcpdump -U -w - | wireremora -), or start a live capture.',
  'table.startLiveBtn': 'Start Live Capture',
  'table.openFileBtn': 'Open Local File',
  'table.colMarkTitle': 'Packet Marker (Shortcut: M)',
  'table.markAdd': 'Mark packet (M)',
  'table.markRemove': 'Remove marker (M)',
  'table.markRemoveWithNote': 'Remove marker ({note})',
  'table.markNoteTitle': 'Marker note: {note}',
  'table.filterSessionTitle': 'Filter packets in Session #S{id}',
  'table.openFlowTitle': 'View session flow timeline',
  'table.followStreamTitle': 'Follow Stream (reassembled conversation)',

  // ProtocolTree
  'tree.title': 'Protocol Tree',
  'tree.packetTitle': 'Packet #{id} Protocol Tree',
  'tree.empty': 'Select a packet to inspect its dissected protocol layers.',
  'tree.markBtn': 'Mark',
  'tree.markedBtn': 'Marked',
  'tree.markToggleTitle': 'Toggle packet marker (Shortcut: M)',
  'tree.addNote': '+ Note',
  'tree.noteLabel': 'Note: {note}',
  'tree.editNoteTitle': 'Edit marker note',
  'tree.notePlaceholder': 'Enter marker note...',
  'tree.saveNoteTitle': 'Save note',
  'tree.tsharkOn': 'tshark Deep ON',
  'tree.tsharkOff': 'tshark Deep Dissect',
  'tree.tsharkTitle': 'Run local Wireshark tshark deep protocol dissection',
  'tree.tsharkErr': 'tshark deep dissection failed',

  // HexPayloadView
  'hex.emptyHeader': 'Message / Hex / Connectivity',
  'hex.empty': 'Select a packet to inspect decoded payload, raw Hex/ASCII, and session connectivity.',
  'hex.tabPayload': 'Message / Payload',
  'hex.tabHex': 'Hex + ASCII ({bytes}B)',
  'hex.tabConn': 'Connectivity',
  'hex.minimize': 'Minimize',
  'hex.minimizeTitle': 'Minimize bottom inspector pane',
  'hex.prevInSession': 'Previous packet in session (#{id})',
  'hex.nextInSession': 'Next packet in session (#{id})',
  'hex.copy': 'Copy',
  'hex.copied': 'Copied',
  'hex.noTextPayload': 'No human-readable text payload, or payload is encrypted (e.g. TLS).',
  'hex.viewHexBtn': 'View Hex + ASCII',
  'hex.sessionMeta': '{count} packets · Direction: {dir} · Phase: {phase}',
  'hex.viewFlow': 'Flow',
  'hex.followStream': 'Follow Stream',
  'hex.pairingLabel': 'Request · Response / Original Pairing',
  'hex.jumpToPair': 'Go to {label} (#{id})',
  'hex.noPair': 'No 1:1 request/response pair (use prev/next buttons above to step through session)',
  'hex.tcpSeqLabel': 'TCP Sequence (Relative)',
  'hex.noSessionInfo': 'No session metadata available for this packet.',

  // Inspector resize / minimize
  'inspector.minimizedLabel': 'Inspector (Minimized)',
  'inspector.expand': 'Expand',
  'inspector.expandTitle': 'Click to expand protocol tree & message inspector',
  'inspector.vResizeTitle': 'Drag to resize inspector height (double-click to minimize)',
  'inspector.hResizeTitle': 'Drag to resize Protocol Tree / Message width',

  // SessionsView
  'sessions.emptyTitle': 'No tracked sessions',
  'sessions.emptyDesc': 'Start a live capture or open a PCAP / PCAPNG file to automatically build connection flows.',
  'sessions.listTitle': 'Sessions · Connections ({count})',
  'sessions.anomalyOnly': 'Anomalies',
  'sessions.searchPlaceholder': 'Search IP, port, hostname (SNI), protocol...',
  'sessions.allStates': 'All',
  'sessions.retrans': 'Retrans {count}',
  'sessions.anomalies': 'Anomalies {count}',
  'sessions.openNewTab': 'New Tab',
  'sessions.openNewTabTitle': 'Open Session #S{id} in a new browser tab',
  'sessions.filterSession': 'Filter Packets',
  'sessions.followStream': 'Follow Stream ({count})',
  'sessions.flowTitle': 'Packet flow from connection open to close ({count} frames)',
  'sessions.flowHint': 'Click any arrow to jump to that packet in the inspector',
  'sessions.deltaTitle': 'Delta since previous packet in session (Δ)',
  'sessions.elapsedTitle': 'Elapsed since session start (Capture offset: +{sec}s)',
  'sessions.selectPrompt': 'Select a session on the left to inspect its connection flow.',
  'sessions.showingEvents': 'Showing {loaded} of {total} frames',
  'sessions.loadMoreEvents': 'Load more frames ({remaining} remaining)',
  'sessions.loadingMore': 'Loading...',

  // FollowStreamModal
  'stream.title': 'Follow Stream — Session #S{id}',
  'stream.searchPlaceholder': 'Search within stream...',
  'stream.dirAll': 'All Directions',
  'stream.copyAll': 'Copy All',
  'stream.empty': 'No payload data in this stream.',
  'stream.showingChunks': 'Loaded {loaded} / {total} chunks',
  'stream.loadMoreChunks': 'Load more chunks ({remaining} remaining)',

  // SearchView
  'search.placeholderText': 'Search packet messages / payloads (↑ for history)',
  'search.placeholderRegex': 'Regex search (e.g. error|timeout|ORD-\\d{4})',
  'search.placeholderHex': 'Hex bytes search (e.g. 48 54 54 50 2f 31 2e 31)',
  'search.clear': 'Clear query & results',
  'search.historyTitle': 'Search history ({count})',
  'search.recentHistory': 'Recent Searches',
  'search.noHistory': 'No saved search history.',
  'search.deleteHistory': 'Remove from history',
  'search.modeText': 'Text',
  'search.modeRegex': 'Regex',
  'search.modeHex': 'Hex Bytes',
  'search.caseSensitive': 'Case sensitive',
  'search.payloadOnly': 'Payload only',
  'search.searching': 'Searching...',
  'search.submit': 'Search All Packets',
  'search.recentChips': 'Recent:',
  'search.suggestedChips': 'Examples:',
  'search.resultSummary': 'Results for "{query}": {count} matching packets (click to jump & highlight bytes)',
  'search.emptyTitle': 'Full-Text Packet Message & Payload Search',
  'search.emptyDesc': 'Instantly search HTTP JSON bodies, headers, WebSocket text, DNS names, Syslog messages, and raw Hex bytes with exact byte-offset highlighting.',
  'search.noHits': 'No matching packets found.',
  'search.matchCount': '{count} match(es)',
  'search.openPacket': 'Inspect',
  'search.error': 'Search failed',

  // AnalyticsView
  'analytics.emptyTitle': 'No traffic statistics yet',
  'analytics.emptyDesc': 'Capture live traffic or open a PCAP file to see real-time I/O charts and protocol breakdowns.',
  'analytics.totalPackets': 'Total Packets',
  'analytics.captureDuration': 'Capture span {sec}s',
  'analytics.totalVolume': 'Total Volume',
  'analytics.avgSize': 'Avg {bytes} B / pkt',
  'analytics.trackedSessions': 'Tracked Sessions',
  'analytics.trackedSessionsSub': 'TCP / UDP / ICMP / ARP unified tracking',
  'analytics.anomalies': 'Detected Anomalies',
  'analytics.clickFilterAnomalies': 'Click to filter anomalous packets',
  'analytics.healthyTraffic': 'Healthy traffic',
  'analytics.ioTitle': 'Packet I/O Over Time (with Anomaly Spikes)',
  'analytics.ioLegendPackets': 'Packets',
  'analytics.ioLegendAnomalies': 'Anomalies',
  'analytics.ioPeak': 'Peak {count} pkts',
  'analytics.protoTitle': 'Protocol Distribution (click to filter)',
  'analytics.protoHeaderMeta': 'Share / Packets / Volume',
  'analytics.topTalkersTitle': 'Top Talkers (click IP to filter)',
  'analytics.statesAnomaliesTitle': 'Session States & Anomaly Breakdown',
} as const;

export type I18nKey = keyof typeof en;

const ko: Record<I18nKey, string> = {
  // Navigation & TopBar
  'nav.packets': '패킷 분석',
  'nav.sessions': '세션 · 흐름도',
  'nav.search': '메시지 검색',
  'nav.analytics': '통계 · I/O',
  'topbar.connecting': '연결 중...',
  'topbar.stopCapture': '실시간 캡처 중지',
  'topbar.startCapture': '실시간 캡처 시작',
  'topbar.openFile': 'PCAP / PCAPNG 파일 열기',
  'topbar.save': '현재 필터링된 패킷 저장 (.pcapng / .pcap)',
  'topbar.saveFormatTitle': '저장 포맷 선택',
  'topbar.savePcapng': '.pcapng (권장)',
  'topbar.savePcapngDesc': '마커 · 메모 보존 (Wireshark 호환)',
  'topbar.savePcap': '.pcap (클래식)',
  'topbar.savePcapDesc': '원본 패킷만 저장 (범용 호환)',
  'topbar.clearBufferTitle': '버퍼 비우기 — 실시간 캡처를 유지한 채 화면의 누적 패킷만 비웁니다',
  'topbar.closeFileTitle': '파일 닫기 — 열려 있는 PCAP 파일을 닫고 작업 공간을 비웁니다 (원본 파일은 삭제되지 않습니다)',
  'topbar.clearCaptureTitle': '캡처 비우기 — 메모리에 수집된 패킷과 세션 기록을 모두 비웁니다',
  'topbar.switchToLight': '라이트 모드로 전환',
  'topbar.switchToDark': '다크 모드로 전환',
  'topbar.switchLang': 'Switch language to English',
  'topbar.truncatedBadge': '상한 도달',
  'topbar.truncatedTitle': '최대 패킷 수({max}개) 상한에 도달했습니다. 무제한으로 열려면 --max-packets 0 옵션으로 실행하세요.',

  // Local File Open
  'localFile.nativeUnsupported': '현재 환경에서는 OS 파일 선택 창을 사용할 수 없습니다. CLI에서 `wireremora <파일경로>`로 열어주세요.',
  'localFile.indexingBanner': '로컬 디스크에서 직접 읽고 인덱싱 중:',

  // Live Capture Modal
  'live.modalTitle': '실시간 네트워크 패킷 캡처',
  'live.selectIface': '네트워크 인터페이스 선택',
  'live.noIp': 'IP 없음',
  'live.bpfLabel': 'BPF 캡처 필터 (선택사항)',
  'live.bpfPlaceholder': '예: tcp port 80 or 443, host 192.168.1.1, udp port 53',
  'live.resetBeforeStart': '캡처 시작 시 기존 패킷 목록 초기화',
  'live.lastError': '최근 캡처 오류: {err}',
  'live.permissionHint': 'macOS에서는 Wireshark ChmodBPF 권한이 없거나 root 권한이 필요한 경우 `sudo wireremora -i {iface}`로 실행할 수 있습니다.',
  'live.cancel': '취소',
  'live.start': '캡처 시작',
  'live.ifaceFetchError': '인터페이스 조회 실패',
  'live.startError': '캡처 시작 실패',

  // Toasts
  'toast.bufferCleared': '실시간 캡처를 유지한 채 누적 패킷 버퍼를 비웠습니다.',
  'toast.fileClosed': '열려 있던 PCAP 파일을 닫았습니다.',
  'toast.captureCleared': '수집된 패킷 버퍼를 모두 비웠습니다.',
  'toast.saved': '{name} 저장 완료 ({format})',
  'toast.savedPcapng': 'PCAPNG · 마커/메모 포함',
  'toast.savedPcap': 'PCAP 클래식',
  'toast.saveFailed': '저장 실패: {err}',
  'toast.fileLoaded': '{name} 로드 완료 ({count}개 패킷)',
  'toast.fileError': '파일 오류: {err}',
  'toast.filterClearedForJump': 'Packet #{id}로 이동하기 위해 기존 필터를 해제했습니다.',
  'toast.markFailed': '마커 업데이트 실패',
  'toast.unknownError': '알 수 없는 오류',

  // FilterBar
  'filter.placeholder': 'Display Filter (자동 완성 Tab / 히스토리 ↑) — 예: http && http.status >= 400 | marked | ip == ...',
  'filter.clear': '필터 지우기',
  'filter.historyTitle': '필터 히스토리 ({count})',
  'filter.autocompleteHeader': '필터 자동 완성 (Tab 선택 · Enter 적용)',
  'filter.showHistory': '히스토리 보기 ({count})',
  'filter.recentFilters': '최근 사용한 디스플레이 필터',
  'filter.showAutocomplete': '자동 완성 보기',
  'filter.clearAll': '전체 삭제',
  'filter.noHistory': '저장된 필터 히스토리가 없습니다.',
  'filter.deleteHistory': '히스토리에서 삭제',
  'filter.apply': '적용',
  'filter.syntaxError': '필터 문법 오류: {err}',
  'filter.quickFilters': '빠른 필터:',
  'filter.anomaliesOnly': '이상 패킷만',
  'filter.anomaliesTitle': '재전송, RST, HTTP 4xx/5xx, DNS 오류 패킷만 표시',
  'filter.markedOnly': '마커만',
  'filter.markedTitle': '마커가 표시된 패킷만 필터링 (단축키 M으로 마커 토글)',
  'filter.prevMark': '이전 마커',
  'filter.nextMark': '다음 마커',
  'filter.prevMarkTitle': '이전 마커 패킷으로 이동',
  'filter.nextMarkTitle': '다음 마커 패킷으로 이동',
  'filter.pinnedSession': 'Session #S{id} 고정 중',
  'filter.unpinSessionTitle': '클릭하여 세션 필터 해제',

  // Filter autocomplete descriptions
  'fs.http': 'HTTP 프로토콜 패킷',
  'fs.tls': 'TLS/HTTPS 프로토콜 패킷',
  'fs.dns': 'DNS 질의 및 응답',
  'fs.ws': 'WebSocket 프레임',
  'fs.tcp': 'TCP 세그먼트',
  'fs.udp': 'UDP 데이터그램',
  'fs.icmp': 'ICMP / Ping 패킷',
  'fs.arp': 'ARP 요청 / 응답',
  'fs.marked': '마커(북마크)가 표시된 패킷',
  'fs.anomaly': '이상 패킷 (재전송, RST, HTTP/DNS 오류)',
  'fs.retrans': 'TCP 재전송 패킷',
  'fs.ip': '출발지 또는 목적지 IP 일치',
  'fs.ipSrc': '출발지 IP 일치',
  'fs.ipDst': '목적지 IP 일치',
  'fs.port': '출발지 또는 목적지 포트 일치',
  'fs.tcpPort': 'TCP 포트 일치',
  'fs.udpPort': 'UDP 포트 일치',
  'fs.session': '특정 세션 번호(#S) 패킷',
  'fs.state': '세션 상태 (ESTABLISHED, CLOSED, RESET...)',
  'fs.phase': '패킷 단계 (HANDSHAKE, REQ, RES, RESET...)',
  'fs.httpStatus': 'HTTP 응답 상태 코드 비교 (예: 400, 500)',
  'fs.httpMethod': 'HTTP 요청 메서드 일치',
  'fs.httpUri': 'HTTP URI 경로 포함 검색',
  'fs.httpHost': 'HTTP Host 헤더 포함 검색',
  'fs.dnsQry': 'DNS 질의 도메인 포함 검색',
  'fs.tlsSni': 'TLS SNI 호스트명 포함 검색',
  'fs.tcpSyn': 'TCP SYN 플래그 설정 패킷',
  'fs.tcpRst': 'TCP RST(강제 종료) 패킷',
  'fs.tcpFin': 'TCP FIN(연결 종료) 패킷',
  'fs.len': '패킷 전체 바이트 길이 비교',
  'fs.payloadLen': '페이로드 길이 비교',
  'fs.contains': '패킷 정보/페이로드 문자열 포함 검색',
  'fs.payloadContains': '페이로드 본문 문자열 포함 검색',
  'fs.infoContains': 'Info 요약 컬럼 문자열 포함 검색',
  'fs.and': 'AND 조건 연결',
  'fs.or': 'OR 조건 연결',
  'fs.andNot': 'AND NOT 제외 조건',
  'fs.dynIp': '캡처 내 IP 주소',
  'fs.dynPort': '캡처 내 포트 번호',
  'fs.dynState': '세션 상태',
  'fs.dynPhase': '패킷 단계',
  'fs.dynHttpMethod': 'HTTP 메서드',
  'fs.dynHttpStatus': 'HTTP 상태 코드',
  'fs.dynHost': '캡처 내 호스트 / 도메인',

  // PacketTable
  'table.emptyTitle': '표시할 패킷이 없습니다',
  'table.emptyDesc': '로컬 PCAP / PCAPNG 파일을 디스크에서 직접 열거나, 표준 입력(예: tcpdump -U -w - | wireremora -) 또는 실시간 캡처로 분석을 시작하세요.',
  'table.startLiveBtn': '실시간 캡처 시작',
  'table.openFileBtn': '로컬 파일 열기',
  'table.colMarkTitle': '패킷 마커 (단축키 M)',
  'table.markAdd': '패킷 마커 표시 (M)',
  'table.markRemove': '마커 해제 (M)',
  'table.markRemoveWithNote': '마커 해제 ({note})',
  'table.markNoteTitle': '마커 메모: {note}',
  'table.filterSessionTitle': 'Session #S{id} 패킷만 필터링',
  'table.openFlowTitle': '세션 시퀀스 흐름도 보기',
  'table.followStreamTitle': 'Follow Stream (대화 내용 보기)',

  // ProtocolTree
  'tree.title': '프로토콜 계층 트리',
  'tree.packetTitle': 'Packet #{id} 프로토콜 트리',
  'tree.empty': '패킷을 선택하면 계층별 프로토콜 구조가 표시됩니다.',
  'tree.markBtn': '마커',
  'tree.markedBtn': '마커됨',
  'tree.markToggleTitle': '현재 패킷에 마커 표시 / 해제 (단축키 M)',
  'tree.addNote': '+ 메모',
  'tree.noteLabel': '메모: {note}',
  'tree.editNoteTitle': '마커 메모 편집',
  'tree.notePlaceholder': '마커 메모 입력...',
  'tree.saveNoteTitle': '메모 저장',
  'tree.tsharkOn': 'tshark 심층 모드 ON',
  'tree.tsharkOff': 'tshark 심층 분석',
  'tree.tsharkTitle': '로컬 Wireshark tshark 엔진으로 심층 프로토콜 디섹션 수행',
  'tree.tsharkErr': 'tshark 심층 분석 실패',

  // HexPayloadView
  'hex.emptyHeader': '메시지 / Hex / 연결성',
  'hex.empty': '패킷을 선택하면 디코딩된 메시지, Raw Hex, 세션 연결 정보가 표시됩니다.',
  'hex.tabPayload': '메시지 / Payload',
  'hex.tabHex': 'Hex + ASCII ({bytes}B)',
  'hex.tabConn': '세션 연결성',
  'hex.minimize': '최소화',
  'hex.minimizeTitle': '하단 상세 창 최소화',
  'hex.prevInSession': '같은 세션 이전 패킷 #{id}',
  'hex.nextInSession': '같은 세션 다음 패킷 #{id}',
  'hex.copy': '복사',
  'hex.copied': '복사됨',
  'hex.noTextPayload': '텍스트로 디코딩 가능한 애플리케이션 페이로드가 없거나 암호화된(TLS 등) 패킷입니다.',
  'hex.viewHexBtn': 'Hex + ASCII 보기',
  'hex.sessionMeta': '총 {count}개 패킷 · 방향: {dir} · 단계: {phase}',
  'hex.viewFlow': '흐름도 보기',
  'hex.followStream': 'Follow Stream',
  'hex.pairingLabel': '요청 · 응답 / 원본 페어링',
  'hex.jumpToPair': '{label} (#{id})로 이동',
  'hex.noPair': '1:1 요청·응답 페어 없음 (상단 이전/다음 버튼으로 세션 이동 가능)',
  'hex.tcpSeqLabel': 'TCP 시퀀스 (상대값)',
  'hex.noSessionInfo': '이 패킷에는 연결된 세션 정보가 없습니다.',

  // Inspector resize / minimize
  'inspector.minimizedLabel': '상세 인스펙터 (최소화됨)',
  'inspector.expand': '펼치기',
  'inspector.expandTitle': '클릭하여 프로토콜 트리 및 메시지 본문 창 펼치기',
  'inspector.vResizeTitle': '드래그하여 하단 창 높이 조절 (더블클릭으로 최소화)',
  'inspector.hResizeTitle': '드래그하여 프로토콜 트리 / 메시지 본문 너비 조절',

  // SessionsView
  'sessions.emptyTitle': '추적된 세션이 없습니다',
  'sessions.emptyDesc': '패킷을 실시간 캡처하거나 PCAP / PCAPNG 파일을 열면 커넥션 흐름이 자동으로 구성됩니다.',
  'sessions.listTitle': '커넥션 · 세션 목록 ({count})',
  'sessions.anomalyOnly': '이상 세션만',
  'sessions.searchPlaceholder': 'IP, 포트, 호스트명(SNI), 프로토콜 검색...',
  'sessions.allStates': '전체',
  'sessions.retrans': '재전송 {count}',
  'sessions.anomalies': '이상 {count}',
  'sessions.openNewTab': '새 탭에서 열기',
  'sessions.openNewTabTitle': 'Session #S{id}을 새 브라우저 탭에서 열기',
  'sessions.filterSession': '이 세션 패킷만 보기',
  'sessions.followStream': 'Follow Stream ({count})',
  'sessions.flowTitle': '연결 생성부터 종료까지의 패킷 흐름 ({count} frames)',
  'sessions.flowHint': '각 화살표를 클릭하면 해당 패킷의 상세 분석 화면으로 이동합니다',
  'sessions.deltaTitle': '세션 내 직전 패킷과의 시간 간격 (Δ)',
  'sessions.elapsedTitle': '세션 시작 기준 경과 시간 (전체 캡처 기준: +{sec}s)',
  'sessions.selectPrompt': '왼쪽에서 세션을 선택하여 연결 흐름을 확인하세요.',
  'sessions.showingEvents': '전체 {total}개 중 {loaded}개 표시 중',
  'sessions.loadMoreEvents': '프레임 더 불러오기 ({remaining}개 남음)',
  'sessions.loadingMore': '불러오는 중...',

  // FollowStreamModal
  'stream.title': 'Follow Stream — Session #S{id}',
  'stream.searchPlaceholder': '스트림 내부 텍스트 검색...',
  'stream.dirAll': '전체 방향',
  'stream.copyAll': '전체 복사',
  'stream.empty': '표시할 스트림 페이로드가 없습니다.',
  'stream.showingChunks': '총 {total}개 청크 중 {loaded}개 로드됨',
  'stream.loadMoreChunks': '청크 더 불러오기 ({remaining}개 남음)',

  // SearchView
  'search.placeholderText': '패킷 메시지/페이로드 검색 (히스토리 ↑)',
  'search.placeholderRegex': '정규식 검색 (예: error|timeout|ORD-\\d{4})',
  'search.placeholderHex': 'Hex 바이트 검색 (예: 48 54 54 50 2f 31 2e 31)',
  'search.clear': '검색어 및 결과 지우기',
  'search.historyTitle': '검색 히스토리 ({count})',
  'search.recentHistory': '최근 검색 히스토리',
  'search.noHistory': '저장된 검색 기록이 없습니다.',
  'search.deleteHistory': '기록 삭제',
  'search.modeText': '텍스트',
  'search.modeRegex': '정규식 (Regex)',
  'search.modeHex': 'Hex 바이트',
  'search.caseSensitive': '대소문자 구분',
  'search.payloadOnly': 'Payload만 검색',
  'search.searching': '검색 중...',
  'search.submit': '전체 패킷 검색',
  'search.recentChips': '최근 검색:',
  'search.suggestedChips': '추천 검색어:',
  'search.resultSummary': '"{query}" 검색 결과: {count}개 패킷 일치 (클릭 시 해당 패킷과 일치 바이트로 이동)',
  'search.emptyTitle': '패킷 내부 메시지 · 페이로드 전문 검색',
  'search.emptyDesc': 'HTTP JSON 본문, 헤더, WebSocket 텍스트, DNS 도메인, Syslog 메시지, Raw Hex 바이트까지 모든 패킷을 즉시 검색하고 정확한 바이트 오프셋으로 점프할 수 있습니다.',
  'search.noHits': '일치하는 패킷이 없습니다.',
  'search.matchCount': '{count}건 일치',
  'search.openPacket': '패킷 열기',
  'search.error': '검색 실패',

  // AnalyticsView
  'analytics.emptyTitle': '통계 데이터가 없습니다',
  'analytics.emptyDesc': '패킷을 캡처하거나 PCAP 파일을 열면 실시간 I/O 그래프와 프로토콜 분포가 표시됩니다.',
  'analytics.totalPackets': '총 패킷 수',
  'analytics.captureDuration': '캡처 시간 {sec}초',
  'analytics.totalVolume': '총 트래픽 볼륨',
  'analytics.avgSize': '평균 {bytes} B / pkt',
  'analytics.trackedSessions': '추적된 세션 / 커넥션',
  'analytics.trackedSessionsSub': 'TCP / UDP / ICMP / ARP 통합 추적',
  'analytics.anomalies': '탐지된 이상 이벤트',
  'analytics.clickFilterAnomalies': '클릭하여 이상 패킷 필터링',
  'analytics.healthyTraffic': '정상 트래픽',
  'analytics.ioTitle': '시간별 패킷 I/O 분포 (이상 패킷 스파이크 표시)',
  'analytics.ioLegendPackets': '패킷',
  'analytics.ioLegendAnomalies': '이상 패킷',
  'analytics.ioPeak': '최대 {count}건',
  'analytics.protoTitle': '프로토콜 분포 (클릭하여 필터링)',
  'analytics.protoHeaderMeta': '비율 / 패킷 / 볼륨',
  'analytics.topTalkersTitle': 'Top Talkers (IP 클릭 시 필터링)',
  'analytics.statesAnomaliesTitle': '세션 상태 & 이상 패킷 요약',
};

const DICTS: Record<Lang, Record<I18nKey, string>> = { en, ko };

interface I18nContextValue {
  lang: Lang;
  setLang: (lang: Lang) => void;
  toggleLang: () => void;
  t: (key: I18nKey, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [lang, setLangState] = useState<Lang>(() => detectInitialLang());

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const setLang = (next: Lang) => {
    setLangState(next);
    try {
      localStorage.setItem(LANG_STORAGE_KEY, next);
    } catch {
      // ignore
    }
  };

  const toggleLang = () => setLang(lang === 'ko' ? 'en' : 'ko');

  const t = (key: I18nKey, vars?: Record<string, string | number>): string => {
    let str = DICTS[lang][key] ?? DICTS.en[key] ?? key;
    if (vars) {
      for (const [k, v] of Object.entries(vars)) {
        str = str.replaceAll(`{${k}}`, String(v));
      }
    }
    return str;
  };

  return (
    <I18nContext.Provider value={{ lang, setLang, toggleLang, t }}>
      {children}
    </I18nContext.Provider>
  );
};

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error('useI18n must be used inside I18nProvider');
  }
  return ctx;
}

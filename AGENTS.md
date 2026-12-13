# Wiremora 프로젝트 지침 (Project Rules)

이 문서는 Wiremora 저장소에서 코드를 수정하거나 기능을 추가할 때 반드시 지켜야 하는 프로젝트 규칙을 정의합니다.

## 1. macOS 네이티브 파일 열기/저장 대화상자 단축키 및 무음 처리 규칙

`internal/nativepicker/picker_darwin.go`를 수정하거나 파일 열기/저장 흐름을 변경할 때, 저장/열기 창(`NSSavePanel`, `NSOpenPanel`)에서 `⌘C`, `⌘V`, `⌘X`, `⌘A`, `⌘Z`, `⇧⌘Z`가 macOS 경고음(`NSBeep`, "똑" 효과음) 없이 정상 동작하도록 아래 구조를 반드시 유지해야 합니다.

1. **`mainMenu` 구성 및 초기화 순서 유지 (`wrSetupMainMenu`, `wrInitAppKit`)**
   - `[app finishLaunching]` 호출 **이후**에 `[app setMainMenu:wrMainMenu]`를 설정해야 합니다.
   - `mainMenu`의 첫 번째 항목(`appMenuItem`)에는 반드시 유효한 서브메뉴(`NSMenu`)를 연결해야 뒤따르는 `Edit` 메뉴의 키 단축키가 AppKit에서 정상 라우팅됩니다.
   - `Edit` 서브메뉴에는 표준 편집 액션(`undo:`, `redo:`, `cut:`, `copy:`, `paste:`, `selectAll:`)과 단축키(`z`, `⇧z`, `x`, `c`, `v`, `a`)를 유지합니다.
2. **모달 실행 중 일시적 `Regular` 활성화 정책 전환 유지 (`wrRunPanelModal`)**
   - `NSOpenPanel` / `NSSavePanel`의 `[panel runModal]` 직전에 `[NSApp setActivationPolicy:NSApplicationActivationPolicyRegular]`, `wrSetupMainMenu(NSApp)`, `[NSApp activateIgnoringOtherApps:YES]` 순서로 호출해 macOS가 `Edit` 메뉴 바를 정식으로 활성화하도록 유지합니다.
   - `NSApplicationActivationPolicyAccessory` 상태로 `runModal`을 실행하거나 `NSEvent` 로컬 키 모니터로 `sendAction:`을 수동 처리하는 방식으로 되돌리지 않습니다. (단축키 미동작 또는 매 조합키 입력마다 `NSBeep` 경고음이 재발합니다.)
   - 패널이 닫힌 직후에는 `[panel orderOut:nil]` → `[NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory]` → `wrDrainEvents()` → 이전 앱 포커스 복원 순서를 유지합니다.
3. **브라우저 File System Access API(`showSaveFilePicker`) 사용 금지**
   - 프론트엔드(`web/src/App.tsx`)에서 파일 저장 시 Chrome 보안 경고("이 사이트에서 내가 수정한 내용을 볼 수 있습니다")를 유발하는 `window.showSaveFilePicker`를 사용하지 않습니다.
   - 로컬 저장은 Go 백엔드 네이티브 저장 API(`POST /api/export/save`)를 사용하고, GUI 저장 창이 없는 헤드리스 환경에서만 일반 `<a download>` 다운로드로 폴백합니다.

## 2. 상단 헤더(TopBar) 메뉴 바 및 탭 구성 규칙

1. **좌측 상단 데스크톱 메뉴 바 유지 (`web/src/components/TopBar.tsx`)**
   - 파일 열기/저장/닫기, 실시간 캡처 시작/중지/비우기, 테마·언어 전환 등의 기능은 우측 상단 아이콘 버튼이 아니라 좌측 상단의 데스크톱 스타일 메뉴 바(`파일` / `캡처` / `보기`)에 배치합니다.
   - 우측 상단(`.topbar-status`)에는 현재 소스명·용량, LIVE 상태 배지, 상한 배지 등 상태 표시만 유지합니다.
   - **메뉴 간 기능 중복 금지**: `파일` 메뉴는 파일 작업(`열기`, `저장`, `다른 이름으로 저장`, `필터링된 패킷 내보내기`, `파일 닫기`)만, `캡처` 메뉴는 실시간 캡처 및 버퍼 작업(`실시간 캡처 시작/중지`, `버퍼/캡처 비우기`)만 담당합니다.
   - **드롭다운 텍스트 겹침 방지 (`web/src/styles/theme.css`)**: `.menubar-dropdown`은 `width: max-content`를 유지하고, 단축키나 패킷 수(`N / M`) 같은 메타 정보는 설명 줄이 아닌 제목 행(`.menubar-item-head`) 우측에 배치합니다.
2. **상단 중앙 탭 명칭 및 위치 유지 (`web/src/i18n.tsx`)**
   - 중앙 내비게이션 탭은 헤더 정중앙에 유지하며, 간결한 명칭을 유지합니다.
   - 한국어: `패킷` · `세션` · `토폴로지` · `검색` · `통계`
   - 영어: `Packets` · `Sessions` · `Topology` · `Search` · `Analytics`

## 3. 저장(Save) / 다른 이름으로 저장(Save As) / 필터 내보내기 및 파일명 규칙

1. **저장 vs 다른 이름으로 저장 동작 분리 (`web/src/App.tsx`, `internal/server/server.go`, `internal/store/store.go`)**
   - **저장 (`⌘S` / `Ctrl+S`)**: 열려 있는 로컬 파일(`sourcePath`)이 있으면 저장 창을 띄우지 않고 기존 파일명·경로 그대로 임시 파일 작성 후 `os.Rename`으로 원자적 덮어쓰기를 수행합니다. 열린 파일이 없을 때(실시간 캡처 등)만 새 파일 저장 창을 엽니다.
   - **다른 이름으로 저장 (`⇧⌘S`)**: 항상 새 파일명으로 저장 창을 열어 별도 파일을 생성합니다.
   - **필터링된 패킷 내보내기 (`.pcapng`)**: 패킷 탭 필터바에 별도 내보내기 버튼을 중복 배치하지 않고 `파일` 메뉴에서 실행합니다. 백엔드(`Store.PrepareExport` → `matchPacketQuery`)는 패킷 리스트의 모든 활성 필터(`filter`, `session`, `protocol`, `anomaly`, `marked`)를 동일하게 적용하며 마커·메모를 PCAPNG 코멘트로 보존합니다.
2. **기본 저장 파일명 생성 규칙 (`web/src/api.ts` — `buildExportPrefix`, `defaultSaveFilename`)**
   - 실시간 캡처 저장 시 항상 `wiremora-` 접두사를 포함합니다 (예: `wiremora-live-en0-YYYY-MM-DD_HH-MM-SS.pcapng`).
   - 기존 파일을 열어 새 파일로 저장/내보내기할 때는 기존 파일명 끝의 타임스탬프(`-YYYY-MM-DD_HH-MM-SS`)와 `-filtered` 접미사를 먼저 제거한 뒤 현재 타임스탬프를 한 번만 부여해 파일명이 계속 길어지지 않도록 합니다.

## 4. 패킷·토폴로지 필터링 프리셋 통일 규칙

- 패킷 탭(`web/src/components/FilterBar.tsx`)과 토폴로지 탭(`web/src/components/TopologyView.tsx`)의 빠른 프로토콜 프리셋은 `web/src/api.ts`의 단일 상수 `PROTOCOL_FILTER_PRESETS` (`['HTTP', 'TLS', 'DNS', 'TCP', 'UDP', 'ICMP']`)를 공유해 항상 동일한 목록을 유지합니다.
- `SYSLOG`, `ARP`, `WS` 등 사용 빈도가 낮은 프로토콜이나 한쪽 탭에만 존재하는 별도 프로토콜 프리셋을 임의로 추가하지 않습니다.

## 5. 브랜딩 표기 및 아이콘 스타일 규칙

- **브랜딩 대소문자**: Wireshark를 패러디한 `wire + remora`의 축약어이므로 공식 표기는 **`Wiremora`**를 사용합니다 (`WireMora`로 표기하지 않습니다).
- **아이콘 에셋 및 배경**: 웹 파비콘 및 상단 심볼은 최적화된 `web/public/icon.png`(256×256)를 사용하며(루트의 대용량 원본 `icon.png`를 직접 임베딩하지 않습니다), `.brand-logo` 배경은 흰 배경이 아니라 UI 공통 푸른 강조 배경(`var(--accent-dim)`)과 푸른 테두리를 유지합니다.

## 6. 프론트엔드 빌드 및 Go 임베딩 주의사항

- `cd web && npm run build` 실행 시 `internal/webui/dist/`가 비워지므로 빌드 직후 반드시 `touch internal/webui/dist/.gitkeep`을 실행해 Git 추적 파일(`.gitkeep`)이 삭제되지 않도록 유지합니다.

## 7. 토폴로지 뷰 레이아웃, 실시간 안정성 및 애니메이션 규칙

`web/src/components/TopologyView.tsx` 및 관련 스타일(`web/src/styles/theme.css`)을 수정할 때 아래 동작과 시인성 원칙을 유지해야 합니다.

1. **기본 레이아웃 및 순서 유지**
   - 토폴로지 뷰의 기본 레이아웃은 **`force` (포스 그래프)**로 유지하며, 레이아웃 선택 버튼 순서도 `포스 그래프` · `방사형` · `원형` 순서를 유지합니다.
2. **실시간 캡처 중 레이아웃 안정화 유지**
   - 구조 변경 감지는 트래픽(바이트/패킷) 순위 변동에 영향을 받지 않도록 정렬된 노드·링크 ID 기준(`structuralSignature`)을 사용합니다.
   - 실시간 캡처 중 새 호스트나 패킷이 추가될 때 기존 노드 위치를 처음부터 재계산하거나 사용자의 줌/팬 시점을 강제로 초기화하지 않고, 기존 노드를 고정/강하게 앵커링한 증분 배치와 실시간 스로틀링(`LIVE_THROTTLE_MS`) 및 `실시간 고정(일시정지)` 기능을 유지합니다.
3. **실시간 유휴(Idle) vs 활성(Active) 시각 대비 유지**
   - 실시간 캡처 중 신규 패킷이 없는 **유휴 링크 및 유휴 노드**는 패킷 이동 펄스, 쉬머, 글로우, 궤도 링, 아이콘 점멸 없이 정적이고 낮은 대비로 표시합니다.
   - 실제로 신규 패킷이 발생한 방향(`deltaS2T > 0`, `deltaT2S > 0`)과 노드(`deltaPkts > 0`), 또는 사용자가 선택·호버한 개체에서만 패킷 흐름 펄스와 리플 애니메이션을 활성화해 현재 통신 중인 경로가 즉시 구분되도록 합니다.

## 8. 빨간색/로즈 계열 색상 의미 제한 규칙 (위험·경고 전용)

패킷 리스트 테이블, 세션 뷰, 토폴로지 뷰 전반에서 빨간색/로즈 계열 색상(`--rose`, `#fb7185`, `#e11d48`, `badge-red`, `btn-danger`, `chip-danger`, 유사 핑크 계열 `#f472b6` 등)은 **위험·경고·이상 상태** 표현에만 한정합니다.

1. **유지 대상 (실제 위험·경고·이상)**
   - 이상 패킷/세션/노드/링크 강조, TCP `RESET` 단계·상태 배지, 이상 필터(`chip-danger`), 오류 알림 등
2. **금지 대상 (정상 개체·상태에 적색 계열 사용 금지)**
   - 정상 세션 팔레트(`internal/session/tracker.go`의 `sessionPalette`)에 빨간색/로즈 계열 색상을 넣지 않습니다.
   - 정상 프로토콜 색상(`web/src/api.ts`의 `protocolColor`, 예: `ICMP`/`ICMPV6`)에 이상 경고색과 혼동되는 빨간색·핑크-로즈 계열을 사용하지 않습니다.
   - 오류나 위험이 아닌 일반 상태 토글(예: 토폴로지 `실시간 고정` 버튼)에는 `btn-danger` 대신 `btn-amber` 등 비-적색 스타일을 사용합니다.

# 아키텍처

## 구성

```
cmd/
  manaboard/   위키 서버 (HTTPS, PQ 하이브리드 TLS 전용)
  manactl/     관리 CLI: init · devcert · keygen · add-account · launch-script · verify · repair · snapshot · rotate · drop-epoch · audit-prune ·
               backup · verify-backup · restore · gc-blobs · migrate
  manacli/     문서 명령행 도구(에이전트용): login · read · list · search · boards · board · create · edit · post · write ·
               관리(pending · approve · reject · suspend · reinstate · invite · grants · grant)
  manasetup/   대화형 설치 마법사: manactl·manaboard·manacli 를 차례로 실행해 새 서버를 부트스트래핑
  manakey/     브라우저용 키 모듈 (GOOS=js GOARCH=wasm): 키 생성·서명·체크포인트 검증
  devtool/     개발 작업 실행기 (scripts/dev.ps1, dev.sh 가 감싼다)
internal/
  crypto/hybridsig  ML-DSA-87 + Ed25519ctx 하이브리드 서명
  crypto/seal       HKDF-SHA512 → AES-256-GCM 봉인, 패스프레이즈 봉인
  crypto/passhash   백업 비밀번호 해시(페퍼 + PBKDF2), 비밀번호 정책
  crypto/keyfile    키 파일(.mbkey) 형식
  keyring           base 키(순환 안 함) + 데이터 키 epoch(순환·폐기 가능)
  keystore          대상별 데이터 키(DEK) 파일 — 암호학적 파기
  store             추가 전용 암호화 로그 v2 (메타데이터 은닉, 패딩, 그룹 커밋, epoch, 재암호화)
  checkpoint        서버 서명 체크포인트 (꼬리 절단·롤백 검출, 투명성 공개)
  audit             월별 감사 로그 (가명 처리 IP)
  event             이벤트 종류, 재생, 저널(커밋·스냅샷)
  agentcli          manacli 본체(키 파일 로그인·챌린지 확인·세션 파일·문서 JSON API 호출)
  setup             manasetup 본체(질문 UI: 터미널·웹, 도구 실행, 보조 관리자 역할, 웹 UI 서버·단어 목록)
  auth              계정 · 키 파일 챌린지 · WebAuthn 자격 증명 · 세션 · 속도 제한
  webauthn          WebAuthn 등록·인증 검증 (자체 CBOR 디코더)
  acl               문서 중심 권한 모델 (문서별 규칙, 허용·차단, 가상 문서, 사용자 특성·그룹·프리셋 렌더링, 예전 부여 변환)
  doc               문서 모델·저장소 (type 1~6, 포럼 인덱스, 워크스페이스 파일·태그, 주 분류 로그, 게시판 글 목록, 링크 그래프)
  markup            자체 문법 파서·렌더러·HTML sanitizer·JSON/XML/YAML/TOML 시각화·SVG 다이어그램
  notify            사용자별 알림함·문서 주시 목록 (사용자별 데이터 키로 봉인)
  diff              줄 단위 차이(LCS, 크기 상한)
  i18n              화면 문구 목록(ko 기본, en)
  fsutil            원자적 파일 교체(Windows 일시 잠금 재시도)
  cli               패스프레이즈 입력, 설정 파일
  app               조립 + 권한 검사가 들어간 업무 기능 (HTTP 계층은 권한을 판단하지 않는다)
                    백업·복원, 전문 검색, 사용자 한도, 모니터링 수치, 데이터 형식 버전
  server            라우팅 · 화면(html/template, 언어별 묶음) · 보안 헤더 · CSRF · TLS · 모니터링 수신기
web/
  templates/        서버 렌더링 화면 (icons.html: 아이콘 스프라이트·안내 상자·단계 띠 부분 템플릿)
  static/           app.css · app.js · editor.js (+ 빌드 시 wasm_exec.js, manakey.wasm)
  static/img/       마나 로고·배경·화살표·풀밭 SVG (배경 장식과 CSS mask 용)
  help/syntax.md    기동 때 없으면 "도움말:문법" 문서로 심는 문법 안내
  help/user-guide.md, help/admin-manual.md
                    기동 때 없으면 "가이드:위키 이용 가이드", "가이드:관리자 매뉴얼" 로 심는 가이드(주 분류 "분류:가이드")
deploy/             설정 예시, systemd 유닛, Windows 작업 등록 스크립트, Containerfile(scratch)
```

외부 DB는 없다. 모든 상태 변경은 `store.Log`에 이벤트로 기록하고, 기동할 때 마지막 스냅샷에서 복원한 뒤 이후 이벤트를 재생한다.

## 기동 순서 (`app.Open`)

0. 데이터 디렉터리 배타 잠금(`LOCK`) — 다른 프로세스가 쓰고 있으면 거부. 데이터 형식 버전(`FORMAT.json`) 확인: 이 바이너리보다 새 형식이면 거부, 옛 형식이면 `manactl migrate` 안내
1. 키링 열기 → 서버 서명키 유도 → 데이터 키 파일(keystore) 읽기
2. 체크포인트를 모든 위치에서 읽어 서명 검증 → **저장소 전체를 검증하며 체크포인트와 대조** (MAC 체인, 복호화, 꼬리 절단·포크 검출)
3. 마지막 스냅샷 복원(등록 역순) + 이후 이벤트 재생
4. keystore 정합(고아 키 정리, 되살아난 파기 키 재파기, 누락 키는 기동 거부)
5. 싱크 연결, 감사 로그 열기, 첫 기동 기본값(정책·ACL 시스템 문서·도움말)

어느 단계든 무결성 문제가 있으면 기동하지 않는다.

## 저장소 v2

```
len(u32) | header | sealed body | mac(64)
header = ver=2 | epoch(u32) | seq(u64) | prevMAC(64)          ← 평문: 종류·시각이 없다
body   = kind(u16) | time(i64) | plen(u32) | payload | 0 패딩  ← PADMÉ 길이로 채움
```

- **그룹 커밋**: 동시에 들어온 Append들이 fsync 한 번을 공유한다.
- **쓰기 실패**는 마지막 정상 오프셋으로 되돌리고, **fsync 실패**는 이후 쓰기를 모두 거부한다(재시작 필요).
- **키 순환**: `manactl rotate`는 새 epoch를 만들고 저장소·감사 로그·데이터 키 파일을 새 키로 다시 쓴다. 이때 순서와 시각은 보존되고 새 MAC 체인과 rebase 체크포인트가 만들어진다. 이후 `drop-epoch`로 이전 키를 폐기한다.

### 이벤트

| 범위 | 코드 | 종류 |
|---|---|---|
| 예약 | `0x0001` | 스냅샷 |
| auth | `0x0101`~`0x010C` | 가입, 승인, 비밀번호 변경, 키 추가·폐기, WebAuthn 추가·삭제·카운터, 정지, 복구, 삭제, 거절 |
| auth | `0x010D`~`0x0112` | 계정 복구 요청·발급·사용·취소, 초대 코드 발급·소비 |
| acl | `0x0201` | 권한 설정(최종 값) |
| doc | `0x0301`~`0x0309` | 생성, 리비전, 파기, 글 게시, 파일 태그, 태그 요청·결정, (예약), rebase |
| doc | `0x030A`~`0x030C` | 이름 바꾸기, 휴지통, 되살리기 |
| keystore | `0x0401`~`0x0402` | 데이터 키 생성·파기 |
| notify | `0x0501`~`0x0505` | 알림함 열기, 알림, 읽음, 주시, 알림함 삭제 (내용은 사용자별 키로 봉인) |

규칙:
- 코드는 재사용하지 않는다.
- 알 수 없는 코드를 만나면 기동하지 않는다.
- 실시간 변경과 재생은 같은 `applyLocked`를 거친다.
- 구성 요소는 **자기 잠금 안에서 Commit** 한다. 스냅샷은 모든 구성 요소의 잠금을 등록 순서(`doc, auth, acl, notify, keystore`)대로 쥐고 찍으며, 복원은 역순으로 한다. 온라인 백업(`Journal.Freeze`)도 같은 순서로 잠근다.

## 문서 형식

| 코드 | 이름 | 구현 |
|---|---|---|
| 0 | 가상 문서 | `system:virtual` 하나. 문서 저장소에 없는 권한 전용 객체: 문서가 아닌 객체(문서·게시판 만들기, 사용자, 사용자·문서 그룹, 프리셋)를 단락으로 둔다(권한 절) |
| 1 | 참고자료 | 자체 문법(`도움말:문법`) + WYSIWYG 편집기, 페이지 헤더·TOC 자동 |
| 2 | 포럼 | 헤드 = 문서 리비전(`<<#0>>`), 글 = 4가지 인덱스, 서브스레드(저도 궁금해요) |
| 3 | 워크스페이스 | 역방향 스택 포럼 + 파일 저장소(`base`·`latest`·승인된 태그, rebase) |
| 4 | 주 분류 | 헤드 = 소속 문서 자동 목록, 로그 = 소속 추가·제외 기록(리비전 적용 시 결정적으로 생성) |
| 5 | ACL 시스템 데이터 | `system:acl` 하나. 단락: 신규 계정, 사용자, 문서, 권한(모든 문서 규칙), 권한 구조, 태그 요청, 감사 기록 |
| 6 | 게시판 | 게시판형 분류 문서. 위 = 소개 문서(임베딩)와 본문, 그 아래 = 글 목록(최신순, 한 쪽 10·20·50·100개). 글은 주 분류 자리에 게시판을 적은 type 1~3 문서 |

### 게시판 (type 6)

- 게시판은 주 분류처럼 **소속 문서를 모은다**(같은 `members` 색인을 쓴다). 문서의 `Meta.MainCategory` 에 게시판 ID 를 적으면 그 문서가 게시판의 글이다. 게시판에는 type 1~3 만 들 수 있다(`doc.ErrNotPostable`). 주 분류와 달리 소속 변경 로그는 남기지 않는다. 게시판 자체는 주 분류에 들 수 있다.
- **글쓰기**(`POST /w/{게시판}?action=write`)는 `app.PostToBoard` 가 새 문서를 `<게시판>/<번호>` ID 로 만든다. 번호는 `doc.Store.NextPostID` 가 지금 있는 문서·휴지통·넘겨주기(옛 이름)·파기된 ID(`gens`)를 모두 보고 가장 큰 번호 + 1 로 정하므로 다시 쓰이지 않는다. 동시에 같은 번호를 받으면 `Create` 가 `ErrExists` 를 내고 다음 번호로 다시 시도한다. 이벤트는 보통 문서 생성(`DocCreated`·`DocRevised`)과 같아서 새 이벤트 코드나 저장 형식 변화가 없다.
- **게시판 만들기**: ACL 시스템 데이터처럼 관리자와 명시적으로 허용된 사용자만 한다. 문서 생성 권한(가상 문서 `#create` W)에 더해 `#create-board` 의 W 를 **그 사용자 자신에게 직접 건 규칙**으로 받아야 한다(`app.CanCreateBoard`). 그 단락에 사용자가 아닌 주체의 규칙을 거는 것은 `app.SetRule` 이 거절한다(`ErrBoardGrant`). 권한이 없으면 새 문서 화면에 게시판 형식 카드와 모아보기의 "새 게시판 만들기" 단추가 나오지 않는다.
- **권한**: 게시판에 글을 올리려면(새 글이든, 편집에서 주 분류 칸을 게시판으로 바꾸든) 게시판 W 가 필요하다. 주 분류 칸이 이미 그 게시판이면 다시 묻지 않는다(게시판 W 를 잃어도 자기 글은 고칠 수 있다). 게시판 글쓰기는 문서 생성 권한(`#create`)을 묻지 않지만 만든 문서 수 한도는 적용한다. 글에는 보통 새 문서처럼 글쓴이·문서 관리자 rwx 규칙이 붙고, 게시판의 권한 상속을 켜면 게시판의 문서 전체 규칙도 물려받는다. 글 목록·모아보기의 글 수는 열람자가 **R** 을 가진 글만 센다(제목·글쓴이를 보이므로 X 로는 부족).
- **한 쪽 글 수**: `?n=` 으로 고르며 `app.BoardPageSizes` 밖의 값은 기본값(20)이 된다. 고른 값은 `__Host-mb_board_n` 쿠키(HttpOnly, SameSite=Strict)에 기억한다.
- **소개 문서**: 게시판과 메인 페이지 위에는 별도의 참조 문서(type 1)를 임베딩한다. 어느 문서인지는 `doc.Meta.Intro` 에 적는다. 게시판은 게시판 문서의 메타데이터, 메인 페이지는 ACL 시스템 문서(`app.HomeIntroHost`)의 메타데이터다. 이 칸은 `app.SetIntro`(`POST /w/{host}?action=intro`)로만 바뀐다. `CreateDoc` 은 비우고 `EditDoc`(되돌리기 포함)은 지금 값을 유지한다. 정할 수 있는 사람은 게시판은 게시판 W, 메인 페이지는 관리자다. 고를 문서는 정하는 사람이 R 을 가진, 휴지통에 없는 참조 문서여야 한다(`ErrIntro`). 없는 이름이면 새 참조 문서를 만들고(문서 생성 권한·용량 한도), 게시판이면 게시판 본문을 그 문서로 옮긴 뒤 게시판 본문을 비운다(역사에 남는다). 화면은 `app.IntroAs` 가 소개 문서를 그 문서 자체를 컨테이너로 렌더링하므로, 열람자 R·단락 권한이 그 문서를 직접 열 때와 같다. 이름이 바뀐 소개 문서는 넘겨주기를 따라간다. 메타데이터 칸이 하나 늘었을 뿐이라 이벤트 코드·저장 형식은 그대로다.
- **글 고정**: 게시판 문서의 `doc.Meta.Pinned`(고정한 순서, 최근이 앞, 최대 `doc.MaxPinned`=10)에 적은 글은 모든 쪽의 맨 위에 보이고 쪽 나누기에서는 빠진다(`BoardView.Pinned`, 글 수 `Count` 에는 든다). 바꾸는 길은 `app.PinPost`(`POST /w/{게시판}?action=pin`) 하나이고, 게시판 생성 권한(`CanCreateBoard`)과 그 게시판의 W 가 모두 필요하다. 고정할 글은 지금 그 게시판에 있고 휴지통에 없으며 고정하는 사람이 읽을 수 있어야 한다. 고정·해제는 게시판 문서의 새 판(주석 "글 고정: …")으로 남고, `EditDoc`·되돌리기는 지금 목록을 유지한다. 게시판을 떠났거나 휴지통에 있거나 열람자가 읽을 수 없는 고정 글은 화면에서 빠진다.
- 게시판은 주 분류처럼 **이름을 바꿀 수 없다**(글의 메타데이터가 옛 이름을 가리키게 되므로).
- **모아보기**: `/boards`(게시판), `/categories`(주 분류)는 열람자가 R 을 가진 것만 이름순으로 보인다. 홈 화면 타일과 상단 메뉴(게시판)에서 들어간다.

### 페이지 헤더
주 분류, 일반 분류 역링크, 제목, TOC 임베딩 필드, 태그, 가중 링크 그래프로 구성된다. 헤더의 모든 링크·이웃은 열람자의 참조 권한으로 걸러진다.

가중치: `w(A,B) = Σ(A→B 링크 위치 가중치) + Σ(B→A)`이다. 양방향 링크면 +0.5, 같은 주 분류면 ×1.2를 적용한다. 위치 가중치는 제목 1.0, 본문 0.6, 인용 0.3이다.

### 포럼 인덱스 (가정 — 확정 필요)

| 체계 | 표기 | 부여 규칙 |
|---|---|---|
| 일반 | `<<#N>>` | 스레드(서브스레드 포함) 전체에서 공유하는 순번 |
| 답장 | `<Re<#Org:N>#i>` | N번 글에 대한 i번째 답장. Org = N번 글이 속한 서브스레드(원본이면 생략) |
| 편집 | `<Ed<#Org:N>#e>` | N번 글의 e번째 편집(작성자만). 헤드는 리비전으로 편집 |
| 서브스레드 헤드 | `<Th:SUB#<Ref-Org:N>#i>` | N번 글(0 = 헤드)에서 시작한 i번째 서브스레드 SUB |

서브스레드의 글은 원본 스레드 화면에서 숨겨지고(헤드 링크만 표시), 서브스레드 화면에서는 그 글만 보인다. 실제로는 같은 문서에 저장된다. 답장·편집 글은 대상이 될 수 없다(대상은 일반 인덱스 글).

### 판 비교·되돌리기·이름 바꾸기·휴지통

- **비교**: 두 판을 줄 단위로 비교한다(R 필요). 열람자가 읽을 수 없는 단락은 양쪽에서 빼고 비교한다. 한쪽 20,000줄, 가운데 LCS 표 1,600만 칸을 넘으면 비교하지 않는다.
- **되돌리기**: 옛 판의 내용·메타데이터로 새 판을 만든다. 편집과 같은 검사(바뀐 단락마다 단락 W)를 거친다.
- **이름 바꾸기**: 문서 W + 문서 생성 권한이 필요하다. 봉인 AAD 는 처음 ID(`SealID`)를 계속 써서 다시 암호화하지 않는다. 권한·주시 목록을 새 이름으로 옮기고, 옛 이름은 넘겨준다(읽을 수 있는 사람에게만). 옛 이름으로 새 문서를 만들면 넘겨주기는 사라지고, 데이터 키 세대가 올라가 키 ID 가 겹치지 않는다. 주 분류(type 4)·게시판(type 6)·시스템 문서는 바꿀 수 없다.
- **휴지통**: 문서 W 로 넣고 되살린다. 휴지통의 문서는 목록·검색·분류 소속·임베딩에서 빠지고, 수정·게시·올리기가 막히며, 되살릴 수 있는 사람(W)에게만 보인다. 영구 삭제는 파기(데이터 키 파기)로만 한다.

## 권한 (문서 중심 모델, `internal/acl`)

- **비트**는 R(읽기)/W(쓰기)/X(참조)이고, 기본은 거부다.
- **규칙은 문서가 가진다.** 사용자마다 접근 범위를 적지 않는다. 문서와 각 단락이 규칙 목록을 가지며, 규칙은 `주체 + 허용 비트 + 차단 비트`다. 주체는 `user:ID`, `ugroup:사용자그룹`(기본 제공 `ugroup:all` = 모든 사용자), `pgroup:권한그룹`, `docmanagers`(문서 관리자 특성을 가진 사용자), 그리고 렌더링만 만드는 `preset:프리셋`이다.
- **실효 권한** = 해당하는 모든 규칙의 허용 합 − 차단 합(**차단이 이긴다**). 문서 전체 권한은 그 문서의 직접 규칙, 렌더링된 프리셋 규칙, 모든 문서 범위 프리셋, 상속된 규칙을 합친다. 단락은 그 단락에 해당하는 규칙이 있으면 `(허용−차단) ∧ 문서 전체 권한`, 없으면 문서 전체 권한을 따른다. 임베딩·링크·이미지는 열람자 자신의 권한으로 판단한다(예전의 "문서 주체" 마스킹은 없앴다).
- **가상 문서** `system:virtual`(형식 코드 0, `acl.VirtualDoc`, 하나뿐, 문서 저장소에는 없다): 문서가 아닌 객체를 단락으로 둔다. `#create`(문서 만들기 W), `#create-board`(게시판 만들기 W, 사용자 주체만), `#user:ID`(사용자 객체: 그 사용자 관리·특성), `#ugroup:ID` · `#dgroup:ID` · `#preset:ID`(권한 구조 관리). `종류:*` 단락의 규칙은 그 종류의 모든 객체에 적용된다. 가상 문서의 단락은 서로 독립이다(문서 전체 권한으로 마스킹하지 않는다).
- **사용자 특성**(가상 문서 `#user:ID` 의 attribute): 문서 관리자 여부, 직접 속한 사용자 그룹, 직접 적용된 프리셋. 모든 소속과 사용자 기준 설정은 여기에만 둔다.
- **그룹과 프리셋**: 사용자 그룹(다른 사용자 그룹 포함 가능), 문서 그룹(문서·`문서#단락` 목록과 다른 문서 그룹 포함, 기본 제공 `all` = 모든 문서), 권한 프리셋(사용자 그룹·범위(문서, 문서 그룹)·허용·차단; 개별 사용자는 사용자 특성으로 적용), 권한 그룹(`PermGroup`: 개별 사용자를 받지 않는 프리셋. 사용자 그룹과 결합해 쓰고, 문서 규칙의 주체 `pgroup:ID` 가 될 수 있다. 범위가 있으면 프리셋처럼도 적용된다).
- **권한 렌더링**: 설정이 바뀔 때마다(`applyLocked` 끝) 프리셋·권한 그룹의 범위를 문서별 규칙(`rendered`, 모든 문서 범위는 `renderedAll`)으로, 사용자 특성과 그룹 포함 관계를 사용자별 주체 집합(`principals`)으로 다시 만든다. 렌더링 결과는 저장하지 않는다(설정에서 언제든 다시 만든다). 관리 화면 권한 목록에 출처 "프리셋(렌더링)"으로 보인다.
- **관리자**(`-admin`)는 서버 설정이다. 저장하지 않으며, 계정 자신의 규칙은 그대로 둔 채 `Effective` 가 모든 권한으로 덮어쓴다(`Own` 은 덮어쓰기 전 값).
- **새 문서**에는 `user:만든사람` 과 `docmanagers` 에 rwx 규칙만 붙는다(게시판 글도 같다). 문서 관리자 특성은 그 뒤로 만들어지는 문서에 효력이 있다.
- **누가 규칙을 바꾸나**(`app/perms.go`): 관리자와 관리 화면 권한 단락(grants) W 를 가진 사용자는 어느 문서·가상 문서 단락이든, 자기가 그 객체에 가진 비트만 바꾼다(허용·차단 모두). 만든 사람은 자기가 속한 권한 그룹 전체에게 문서 전체의 허용 비트만 주고 거둔다(개별 사용자·사용자 그룹·단락·차단은 관리자를 통한다). 권한 구조는 가상 문서 해당 단락 W 가 필요하고, 그 변경이 남에게 주게 되는 권한(프리셋·권한 그룹의 범위 전체에서 그 비트)을 바꾸는 사람도 가져야 한다. 모든 문서 범위와 문서 관리자 특성은 관리자만 준다.
- **상속**: 그룹형 문서(주 분류·게시판)는 문서 권한 설정에서 상속을 켤 수 있다. 켜면 소속 문서(주 분류·분류 목록에 그 문서를 적은 문서)가 그 문서의 문서 전체 규칙(직접·렌더링)을 물려받는다. 상위의 상위도 상속을 켰으면 따라간다(최대 8단계, 순환 차단). 상속 설정은 관리자 경로만.
- **일괄 관리**: 관리 화면 권한 단락에서 대상 목록(`문서`, `문서#단락`, `접두어*`, `dgroup:그룹`)에 같은 규칙을 한 번에 걸거나 지우고(`app.SetRules`: 먼저 모두 검사하고 하나라도 안 되면 아무것도 바꾸지 않는다), 목록의 줄마다 개별로 지운다. 문서 화면의 "권한"(`?action=perms`)은 그 문서의 규칙·상속을 보여 주고 만든 사람·관리자가 바꾼다.
- **이벤트**: `ACLRule 0x0202`, `ACLInherit 0x0203`, `ACLUserAttrs 0x0204`, `ACLUserGroup 0x0205`, `ACLDocGroup 0x0206`, `ACLPreset 0x0207`, `ACLDocRenamed 0x0208`, `ACLDocForgotten 0x0209`, `ACLUserForgotten 0x020A`. 그룹·프리셋을 지우면 그것을 가리키는 소속·포함·범위·규칙도 같은 이벤트 안에서 지운다. 문서 파기·계정 삭제·이름 바꾸기는 규칙과 그룹·범위의 참조를 함께 정리한다.
- **예전 모델 변환**: 저장된 예전 사용자 기준 부여(`ACLSet 0x0201`)와 예전 스냅샷(부여 배열)은 재생할 때 변환한다(`applyLegacyLocked`). 사용자 주체 → `user:ID` 규칙, 주체 `*` → `ugroup:all`, 객체 `system:create`·`system:create-board`·`user:ID` → 가상 문서 단락, 객체 `*`(모든 문서) → 모든 문서 범위 프리셋 `legacy-권한` 을 사용자 특성(또는 `ugroup:all`)에 적용. 문서 주체 부여는 새 모델에 없으므로 버린다. 재생으로 바뀌므로 저장 형식 버전은 그대로다. 변환 뒤 스냅샷은 새 형식(`v: 2`)으로 쓴다.
- 편집할 때는 바뀐 단락마다 단락 W를 확인한다.
- 주 분류(type 4)에 문서를 넣으려면 분류 X, 게시판(type 6)에 넣으려면 게시판 W 가 필요하다. 게시판을 만들려면 `#create` W 와 사용자 자신에게 직접 걸린 `#create-board` W 가 필요하다(관리자는 늘 가능).
- 사용자 한도(관리자 제외): 만든 문서 수(기본 1,000), 올린 첨부 총량(기본 2GiB). 넘으면 거부하고 감사 기록에 `quota`로 남긴다.

## 키 파일 잠금 해제

| 방식 | 키 파일 봉인 | 로그인에 필요한 것 | 만드는 곳 |
|---|---|---|---|
| 패스프레이즈 | PBKDF2-SHA512 100만 회 → AES-256-GCM (용도 `keyfile`) | `.mbkey` + 패스프레이즈 | `manakey.generate`, `manactl keygen` |
| 잠금 파일 | 무작위 256비트 → HKDF → AES-256-GCM (용도 `keyfile/unlock-file/v1`) | `.mbkey` + `.mbunlock` | `manakey.generatePair`, `manactl keygen -pair` |

- 방식은 키 파일 메타데이터 `unlock`(없으면 패스프레이즈, `"file"` 이면 잠금 파일)에 적히고 AAD 로 묶인다. 지워서 다른 방식으로 위장하면 열리지 않는다.
- 잠금 파일(`-----BEGIN MANABOARD UNLOCK FILE-----`)에는 비밀과 짝 정보(서버·사용자·키 ID)가 있다. 짝 정보는 잘못 고른 파일을 알려 주는 용도이고, 실제 결속은 AAD 와 GCM 이 한다.
- 서버 쪽 변화는 없다. 등록하는 것은 공개키 하나뿐이어서 잠금 파일은 키 개수(4개)에 들지 않는다.
- 로그인 화면은 고른 키 파일의 `unlock` 을 읽어(`manakey.inspect`) 방법을 자동으로 맞춘다.

## 계정 흐름

```
가입 신청 ──► Pending ──(ACL 문서 "신규 계정" 단락 W: 승인/거절)──► Active
Active ── 백업 비밀번호 ──► [WebAuthn 등록 시 2차 인증] ──► Enrollment 세션(10분, /me 전용)
        └ 키 파일 서명 ──► [WebAuthn 등록 시 2차 인증] ──► Full 세션(12시간, 유휴 30분)
Enrollment ── /me 의 "읽기 전용으로 임시 로그인"(-temp-login, 기본 켜짐) ──► ReadOnly 세션(1시간 고정, 새 토큰)
  ReadOnly: 실효 권한을 r·x 로 가린다. GET 읽기 경로(/, /search, /w/…, /files, /u/…, /inbox)만, 편집 화면·쓰기·관리·/me 불가,
            휴지통 문서 숨김. 판단은 app.SessionMay(라우팅)·app.Permits·*As 함수(ViewDocAs 등). 시작 시 감사 login.temp + 본인 알림
/me: 키 생성(브라우저 WASM)·등록(≤4)·폐기(세션 즉시 폐기), 비밀번호 변경(현재 비밀번호 확인, 다른 세션 폐기),
     WebAuthn 등록·삭제(Full 세션만), 로그인한 기기 목록·개별/전체 로그아웃, 계정 삭제(Full + 비밀번호 재확인, 데이터 키 파기)

복구: 관리자 A 요청 ──► 다른 관리자 B 승인 ──► 일회용 코드(24시간, 해시만 저장, B 화면에 한 번)
      ──► 사용자가 /recover 에서 코드 + 새 백업 비밀번호 ──► 기존 키 파일·보안 키·세션 전부 폐기 ──► Enrollment 세션
가입 방식: open(기본) | invite(관리자가 발급한 일회용 초대 코드, 7일) | closed. 승인 대기 상한(기본 50).
```

### 알림
문서 주시(R 필요), 주시 문서의 수정·글·이름 바꾸기·휴지통, 내 글에 달린 답장, 태그 요청 결과, 가입 승인, 계정 복구를 알린다.
알림 시점에 읽을 권한이 없는 사람에게는 보내지 않는다. 사용자당 최근 200개, 주시 문서 500개까지. 알림 문구는 서버 기본 언어(한국어)로 만들어진다.

## 화면과 경로

| 경로 | 용도 |
|---|---|
| `/login`, `/signup`, `/recover`, `/recover/code`, `/2fa` | 키 파일 로그인, 가입 신청, 백업 비밀번호·복구 코드 로그인, WebAuthn |
| `/me`, `/me/sessions` | 마이페이지, 로그인 기기 관리 |
| `/inbox` | 알림 |
| `/`, `/search?q=&p=`, `/new` | 처음 화면(바로 가기 타일·흐름 안내·최근 문서), 전문 검색, 새 문서 |
| `/w/{문서}` (`?rev=`, `?sub=`, `?action=edit\|history\|diff`) | 문서 보기·편집·역사·비교 (POST: revert, rename, trash, restore, watch, unwatch) |
| `/lang` (POST) | 화면 언어 선택(쿠키) |
| `/files?d=&n=&t=` | 워크스페이스 파일(샌드박스 CSP, 안전한 이미지만 inline) |
| `/w/system:acl` | ACL 시스템 문서(관리 화면). 문서 목록 필터 `dq dtype dby dfield dfrom dto`, 권한 목록 필터 `gq gobj gwho gscope gr gw gx`(`internal/server/admin_filter.go`, 보이는 줄만 줄임) |
| `/api/transparency` | 최신 서명 체크포인트 + 서버 공개키(로그인 불필요) |
| `/api/v1/...` | 문서 JSON API(manacli·에이전트용). 아래 절 |

### 문서 JSON API와 manacli

에이전트가 manaboard 로 작업할 수 있게 하는 인터페이스다. MCP 는 쓰지 않고, 명령행 도구 `manacli`(`internal/agentcli`)가 이 API 를 부른다.

| 경로 | 세션 | 내용 |
|---|---|---|
| `GET /api/v1/whoami` | 읽기 | 사용자, 읽기 전용 여부, 문서·게시판 생성 가능 여부 |
| `GET /api/v1/docs?p=` · `GET /api/v1/search?q=&p=` | 읽기 | 최근 문서(한 쪽 50개) · 전문 검색 |
| `GET /api/v1/boards` · `GET /api/v1/board/{게시판}?p=&n=` | 읽기 | 게시판 목록 · 글 목록(고정 글 따로) |
| `GET /api/v1/doc/{문서}?rev=&sub=` | 읽기 | 원문(마크업). 열람자가 읽을 수 없는 단락은 뺀다(`partial`). 스레드 글·주 분류 소속 문서 포함 |
| `GET /api/v1/doc/{문서}?full=1` | Full | 고치기용 전체 원문(W, 편집 화면과 같다) |
| `POST /api/v1/docs` | Full | 문서 만들기(`CreateDoc`) |
| `POST /api/v1/doc/{문서}?action=edit` | Full | 고치기(`EditDoc`). `base` 필수(낡으면 409), 주지 않은 칸은 지금 값 유지 |
| `POST /api/v1/doc/{문서}?action=post` | Full | 포럼·워크스페이스 글쓰기(`PostArticle`: normal·reply·edit·subthread) |
| `POST /api/v1/doc/{문서}?action=write` | Full | 게시판 새 글(`PostToBoard`) |

- 원문 읽기는 `app.ReadDocText` 가 한다: 권한·휴지통·읽기 전용 규칙은 `ViewDocAs` 와 같고, 단락은 비교 화면처럼 `markup.FilterSections` 로 거른다. 열람은 `doc.read`(Detail `rev N text`·`rev N source`)로 감사 기록에 남는다. 쓰기는 화면과 같은 app 함수를 그대로 부르므로 권한·용량·감사가 같다.
- 세션 없는 `/api/v1/` 요청은 리다이렉트하지 않고 JSON 401 을 준다. 오류는 모두 `{"error": 문구}`.
- **로그인**은 로그인 화면과 같은 `/api/auth/challenge` → `/api/auth/verify` 다. manacli 는 키 파일을 패스프레이즈(파일·환경 변수·표준 입력) 또는 잠금 파일로 열고, 서명하기 전에 챌린지 메시지를 `auth.ParseChallengeMessage` 로 풀어 서버 ID(키 파일의 것)·출처(접속한 주소)·사용자·키 ID·만료(5분 이내)를 확인한다. 보안 키 2차 인증이 필요한 계정은 명령행으로 로그인할 수 없다(세션을 바로 끝낸다).
- 받은 세션 토큰은 세션 파일(기본 사용자 설정 폴더의 `manaboard/cli-session.json`, 권한 0600)에 둔다. 접속은 TLS 1.3 + 양자 내성 키 교환만(서버와 같다), 리다이렉트는 따라가지 않으며, http 는 루프백 개발 서버에만 허용한다. 서버 인증서를 시스템이 모르면 `-ca` 로 CA 파일을 준다. `logout` 은 서버 세션을 끝내고 파일을 지운다.
- User-Agent 가 `manacli/` 로 시작하므로 "내 로그인 기기"에 `manacli(명령행)` 으로 보인다.

관리 API(`internal/server/api_admin.go`, 모두 Full 세션). 관리 화면과 같은 app 함수를 부르므로 권한은 ACL 시스템 문서의 단락 권한으로 정해진다.

| 경로 | 내용 |
|---|---|
| `GET /api/v1/admin/pending` | 승인 대기 가입 신청(`PendingAccounts`, 신규 계정 단락 R) |
| `POST /api/v1/admin/account` | `{"op","id"}` — approve·reject(신규 계정 단락 W), suspend·reinstate(사용자 단락 W + 대상 사용자 W). **delete 는 받지 않는다**(되돌릴 수 없는 파기는 화면의 확인을 거친다) |
| `POST /api/v1/admin/invite` | 초대 코드 발급(`IssueInvite`) |
| `GET /api/v1/admin/grants` | 모든 문서·가상 문서 규칙(직접·렌더링). 항목 `{obj, section, subject, allow, deny, source}`. 관리 화면 필터와 같은 조건(`gq gobj gwho gscope gsrc gr gw gx gd`) |
| `POST /api/v1/admin/grant` | `{"who","obj","perm","deny"}` — `SetRules`. who 는 주체, obj 는 대상(줄마다 여럿: 문서, 문서#단락, 접두어*, dgroup:그룹, system:virtual#단락), perm·deny 는 허용·차단 비트(r·w·x 조합). 둘 다 비면 규칙을 지운다 |

### 설치 마법사 manasetup

새 서버를 부트스트래핑하는 대화형 래퍼다(`cmd/manasetup`, `internal/setup`). 실행 파일은 `-bin` 폴더, manasetup 과 같은 폴더, PATH 순으로 찾고, 질문은 표준 입력에서 한 줄씩 읽는다(파이프로 답을 넣어 자동화할 수 있다, 답 한 줄 4KiB 상한).

1. 설치 종류: 운영 / 개발(HTTPS + `manactl devcert` 또는 루프백 HTTP `-dev-http`)
2. 데이터 폴더와 **산출물 폴더**(키 파일·비밀 값·설정 파일, 데이터 폴더 안은 거절 — 자동 백업에 들어가지 않게)
3. 키링: 패스프레이즈를 무작위로 만들거나 입력받아 `keyring.passphrase`(0600)에 쓰고 `manactl init`
4. 수신 주소·origin 검증, TLS(개발용 인증서 생성 또는 운영 인증서 경로), 가입 방식, 임시 로그인, 백업·체크포인트(데이터 밖)·모니터링(루프백) 주소
5. 첫 관리자: `manactl keygen`(잠금 파일 또는 패스프레이즈), 백업 비밀번호(정책 검사) 생성, `manactl add-account`. 추가 `-admin` ID
6. `manaboard.conf` 작성(비밀 값 없음)
6½. 실행 스크립트(`setup.LaunchScript`, `manactl launch-script` 와 같은 생성기): `start-manaboard.sh`(0700, 유닉스) 또는 `start-manaboard.ps1`(Windows). manaboard 실행 파일·설정 파일·패스프레이즈 파일의 절대 경로를 넣고(비밀 값은 넣지 않음, `MANABOARD_PASSPHRASE_FILE` 로 바꿀 수 있음), 파일이 없으면 띄우지 않으며, 추가 인자는 manaboard 에 넘긴다. 운영 Linux 면 이 인스턴스의 경로(실행 파일, 설정 파일 위치, `systemd-creds` 로 봉인한 패스프레이즈, 서비스 계정, 데이터·백업·체크포인트 쓰기 허용)로 채운 `manaboard.service` 와 그 머리말의 설치 명령도 만든다. 격리 설정은 `deploy/systemd/manaboard.service` 와 같다(`TestSystemdUnitMatchesDeploy`)
7. `manactl verify`
8. (선택) 서버를 띄우고 수신 로그를 기다린 뒤 `manacli login`(키 파일 서명, 개발 인증서면 `-ca`)·`whoami`. 보조 관리자: invite 모드면 초대 코드 발급, 웹 가입 신청을 `pending` 으로 확인, `approve`, 역할(`setup.Roles`)의 권한을 `grant`. 끝나면 `logout` 하고 서버를 정상 종료(유닉스 SIGTERM, Windows 는 새 프로세스 그룹 + Ctrl+Break, 15초 뒤 강제 종료)
9. 만든 파일과 다음 할 일(봉인·오프라인 보관·키 파일 전달·서비스 등록) 요약

**웹 UI**(`manasetup -web [-web-addr 127.0.0.1:7990]`): 마법사는 질문 인터페이스(`setup.UI`)만 쓰므로 터미널(`Prompter`)과 웹(`WebUI`)이 같은 절차를 밟는다. `WebUI` 는 마법사 고루틴이 건 질문(ask·secret·confirm·choose·wait)을 화면에 내고 답을 질문 번호로 받는다(지나간 질문의 답은 버린다). 화면은 스크립트 없이 폼과 작업 중 `meta refresh` 로 움직인다. 비밀 값 질문은 가린 칸이고 진행 기록에는 값을 남기지 않는다.

- 수신은 루프백 IP(127.0.0.1, ::1, localhost → 127.0.0.1)만. 원격 서버는 SSH 로컬 터널로 연다.
- 시작할 때 단어 목록(`internal/setup/words.txt`, 596개)에서 `crypto/rand` 로 8개를 골라 하이픈으로 이은 패스프레이즈(약 73.8비트)를 표준 출력에만 낸다. 입력은 소문자·공백/하이픈 정규화 후 SHA-256 을 상수 시간 비교한다. 틀릴 때마다 1초 지연(한 번에 하나씩 확인), 10번 틀리면 잠겨 다시 시작해야 한다.
- 통과하면 무작위 세션 쿠키(HttpOnly, SameSite=Strict)와 세션별 CSRF 토큰. POST 는 Origin·Sec-Fetch-Site 가 같은 출처여야 한다. Host 가 루프백 이름이 아니면 421(DNS 리바인딩 방지, 터널의 로컬 포트를 위해 포트는 따지지 않는다). CSP `default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'`, 본문 64KiB, 헤더·읽기 시간 제한.
- Ctrl+C 면 기다리던 질문을 `ErrAborted` 로 끝내 마법사가 띄운 서버를 정상 종료하고 manacli 를 로그아웃한 뒤 나간다. 띄운 서버는 `Tracker` 가 기억해 남은 것을 멈춘다(터미널 모드의 Ctrl+C 도 같다). 유닉스에서는 서버를 자기 프로세스 그룹으로 띄워 터미널의 Ctrl+C 가 바로 가지 않게 한다.

이미 있는 키링·키 파일·계정·인증서는 건너뛰므로 중간에 멈춘 뒤 다시 실행해 이어 갈 수 있다. 보조 관리자 역할은 `system:acl` 에 rwx(단락 쓰기에 문서 W 가 필요)를 주고 맡기지 않는 단락을 `x`(숨김)나 `rx`(읽기만)로 명시해 낮춘다. 단락 부여가 없으면 문서 권한을 그대로 따르기 때문이다.

| 역할 | 주는 권한 |
|---|---|
| 가입 승인 담당 | `system:acl` rwx, `#new-accounts` rwx, `#users` rx, 나머지 단락 x |
| 운영 관리자(권한 부여 제외) | + `#users`·`system:virtual#user:*`·`#documents`·`#tag-requests` rwx, `#audit` rx, `#grants` rx, `#structure` rx, `system:virtual#create` rwx |
| 전체 위임 | 모든 단락 rwx, `system:virtual` 의 `user:*`·`ugroup:*`·`dgroup:*`·`preset:*`·`create`·`create-board` rwx |

### 화면 테마 "마나"

- 색 역할: 마나 `#3333ff`/`#1a1aff`(머리띠·주 버튼·링크·현재 단계), 마나-alt `#792bee`/`#6a13ec`(그라데이션 짝·보조 영역),
  민트 `#80ffd5`/`#66ffcc`(배지·안내 상자·어두운 바탕의 포커스), 풀밭 `#66ff99`/`#5fed8e`(바닥 풀밭·완료·빈 화면). 모두 `app.css` 의 `:root` 변수이며 어두운 모드 값도 함께 둔다.
- 민트·풀밭은 밝은 색이라 그 위 글자는 늘 짙은 남색(`--ink-light`)을 쓴다. 밝은 모드 포커스 링은 마나, 어두운 모드는 민트.
- 그래픽은 모두 같은 출처 정적 파일이다: 배경 장식은 `img/backdrop.svg`, 단계·흐름을 잇는 화살표와 안내 상자의 곡선 화살표, 바닥 풀밭 물결은 SVG 를 CSS `mask` 로 써서 테마 색을 입힌다. 인라인 스타일·스크립트는 그대로 쓰지 않는다.
- 아이콘은 `icons.html` 의 `<symbol>` 스프라이트를 페이지에 한 번 넣고 `{{template "i" "이름"}}` 로 쓴다. 장식이므로 `aria-hidden`, 뜻은 옆 글자가 전한다. 좁은 화면에서는 머리띠 메뉴가 아이콘만 남고 글자는 화면 읽기용으로 숨는다.
- 안내 문구(`*.guide.title/text`, `home.*`, `steps.*`, `edit.type.*`)는 i18n 목록에 ko·en 으로 있다. 문서·관리 화면의 기존 본문 문구는 아직 한국어만 있다.

## 전문 검색

평문 색인을 두지 않는다(색인이 곧 평문 사본이 된다). 검색할 때 열람자가 읽을 수 있는 문서만 복호화해 찾고, 읽을 수 없는 단락은 빼고 찾는다.
사용자별 속도 제한(분당 20회, 순간 10회), 한 번에 256MiB·3초 상한이 있고, 넘으면 "일부만 찾음"으로 알린다. 검색어는 감사 기록에 남기지 않는다.

## 운영 기능

- **백업**: `-backup-dir`(주기 `-backup-every`, 보관 `-backup-keep`) 또는 `manactl backup`. 모든 구성 요소를 잠근 시점의 저장소·데이터 키·첨부·체크포인트·감사 로그·형식 파일을 복사하고, 파일 목록(크기·SHA-256)을 서버 신원 키로 서명한다. **키링은 넣지 않는다.**
- **복원**: `manactl verify-backup -from B -keyring K`(목록 서명·해시 + 내용 전체 검증) → `manactl restore -from B -data DIR`. 복원은 정의상 롤백이므로 서명한 rebase 체크포인트를 모든 체크포인트 위치에 남긴다. 브라우저는 seq 가 줄어든 것을 보고 사용자에게 알린다.
- **모니터링**: `-metrics-addr`(루프백 전용)에서 Prometheus 형식 수치(저장소 seq·크기, 체크포인트·백업 경과 시간, 세션, 계정, 문서, 로그인 실패, 속도 제한, 권한 거부, 감사 기록 실패). 사용자·문서 식별 정보는 넣지 않는다.
- **설정 파일**: `-config`(이름 = 값, 명령줄 우선, 모르는 이름은 오류). 예시: `deploy/manaboard.conf.example`.
- **배포**: `deploy/systemd/manaboard.service`(systemd-creds 로 패스프레이즈 봉인, 강한 샌드박스), `deploy/windows/install-task.ps1`(SCM API 가 표준 라이브러리에 없어 작업 스케줄러 사용), `deploy/Containerfile`(scratch + 재현 빌드 바이너리).
- **고아 첨부**: `manactl verify`가 보고하고 `manactl gc-blobs`가 지운다.
- **형식 버전**: `FORMAT.json`. 새 형식은 거부, 옛 형식은 `manactl migrate`(알려진 변환 단계만, 먼저 백업).
- **줄바꿈**: 브라우저는 textarea 를 CRLF 로 보낸다. 저장 전에 `markup.NormalizeNewlines`로 LF 로 바꾼다(단락 ID 부여 전에).
- **개발용 HTTP**: `-dev -dev-http`(루프백 주소만)로 TLS 없이 띄워 자체 서명 인증서를 믿지 않는 브라우저에서 화면을 확인한다(`dev.ps1 run -http`). HSTS·upgrade-insecure-requests 를 빼고 origin 을 `http://localhost`로 쓴다.

## 기본 문서 심기

기동할 때 `app.SeedHelp`, `app.SeedGuides` 가 다음 문서를 **없을 때만** 만든다. 만들 때 모든 사용자(`ugroup:all`)에게 `r|x` 규칙을 건다.

| 문서 | 형식 | 원문 |
|---|---|---|
| `도움말:문법` | 참고자료 | `web/help/syntax.md` |
| `분류:가이드` | 주 분류 | `internal/app/guides.go` |
| `가이드:위키 이용 가이드` | 참고자료, 주 분류 `분류:가이드` | `web/help/user-guide.md` |
| `가이드:관리자 매뉴얼` | 참고자료, 주 분류 `분류:가이드` | `web/help/admin-manual.md` |

- 있으면(휴지통 포함) 내용·메타데이터·권한을 건드리지 않는다. 관리자가 고친 내용과 좁힌 권한이 유지된다. 그래서 새 버전의 원문이 나와도 기존 설치에는 반영되지 않는다(반영하려면 관리자가 직접 고친다).
- 이름을 바꿔 옛 ID 가 넘겨주기로만 남았으면 만들지 않는다. 파기되어 흔적이 없으면 다시 만든다.
- 분류를 먼저 만들고, 가이드는 그 ID 가 주 분류 형식일 때만 소속시킨다.

## 규모 측정 (문서 2,000개, 각 약 4KB, Windows 개발 PC)

| 항목 | 결과 |
|---|---|
| 문서 만들기 | 25.7ms/문서 (이벤트마다 fsync, 데이터 키 파일 다시 쓰기 포함) |
| 저장소 크기 | 32.7MiB (패딩·스냅샷 포함), 데이터 키 파일 173KiB |
| 기동(키 유도 + 체인 전체 검증 + 스냅샷 복원) | 9.0초, 힙 +12MiB |
| 전문 검색(전 문서 복호화) | 0.24초 |
| 최근 문서 한 쪽 | 4ms |

측정: `MANABOARD_LOAD=2000 go test -run LoadProfile -v ./internal/app`. 기동 시간의 상당 부분은 의도적으로 느린 패스프레이즈 키 유도다.
데이터 키 파일은 키를 만들 때마다 통째로 다시 쓰므로(원자성), 문서가 수만 개로 늘면 생성 비용이 선형으로 늘어난다.

## 남은 작업

- HSM/TPM 키링 백엔드, 원격 증명(TEE)
- WebAuthn 의 실제 인증기 검증(가상 인증기 단위 테스트만 있음)과 브라우저 화면 자동 검증(헤드리스 브라우저는 외부 도구라 미포함)
- 포럼 인덱스 해석과 단락 권한 상한의 명세 확정
- 화면 문구: 머리글·로그인·가입·복구·마이페이지·알림·검색·목록·오류·알림 메시지는 한국어·영어. 문서 화면·관리 화면 본문과 서버가 만드는 알림 문구는 아직 한국어만 있다.
- 데이터 키 파일의 증분 저장(대규모에서 문서 생성 비용)

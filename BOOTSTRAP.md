# 프로덕션 부트스트래핑

manaboard 를 운영 환경에 처음 설치하고 띄우는 순서다. Linux(systemd) 기준이며 경로는 `deploy/` 예시 값을 따른다. 옵션 전체와 운영 절차는 관리자 매뉴얼([web/help/admin-manual.md](web/help/admin-manual.md))의 "설치와 기동" 절과 [docs/SECURITY.md](docs/SECURITY.md)의 "운영 절차"를 본다.

## 설치 마법사로 한 번에 하기

2~4단계와 기동 후 점검의 계정 작업은 대화형 설치 마법사 `manasetup` 이 묻고 답하며 대신 실행한다. `manactl`·`manaboard`·`manacli` 와 같은 폴더에 두고(또는 `-bin DIR`) 서버가 멈춘 상태에서 실행한다.

```
manasetup
```

| 단계 | 하는 일 |
|---|---|
| 설치 종류 | 운영 / 개발(HTTPS + 개발용 인증서, 또는 루프백 HTTP) |
| 폴더 | 데이터 폴더, 산출물 폴더(키 파일·비밀 값·설정 파일. 데이터 폴더 안은 거절) |
| 키링 | 패스프레이즈를 무작위로 만들어 `keyring.passphrase`(0600)에 쓰고 `manactl init` |
| 서버 설정 | 수신 주소, origin, 인증서(개발이면 `manactl devcert`), 가입 방식, 임시 로그인, 백업·체크포인트·모니터링 |
| 첫 관리자 | `manactl keygen`(잠금 파일 또는 패스프레이즈) → 백업 비밀번호 생성 → `manactl add-account`, 추가 `-admin` |
| 설정 파일 | `manaboard.conf`(비밀 값 없음), `manactl verify` |
| 실행 스크립트 | `start-manaboard.sh`(Windows 는 `start-manaboard.ps1`). 운영 Linux 면 이 인스턴스의 경로로 채운 `manaboard.service` 와 설치 명령도 |
| 관리자 로그인·보조 관리자(선택) | 서버를 잠시 띄워 `manacli login`, 초대 코드 발급 → 웹 가입 신청 확인 → 승인 → 역할 권한 부여 → 로그아웃·서버 종료 |

- **웹 UI:** `manasetup -web` 이면 같은 절차를 브라우저로 진행한다. 루프백(`127.0.0.1:7990`, `-web-addr` 로 바꿈)에만 열리므로 원격 서버라면 자기 컴퓨터에서 `ssh -L 7990:127.0.0.1:7990 <서버>` 로 터널을 만든 뒤 `http://127.0.0.1:7990/` 을 연다. 터미널에 나온 패스프레이즈(하이픈으로 이은 단어 8개)를 입력해야 시작되고, 10번 틀리면 잠긴다. 웹에서는 직접 입력한 비밀 값이 가린 칸으로 들어간다.
- **비밀 값:** 기본은 무작위 생성이며 화면에 나오지 않는다. 터미널에서 직접 입력하면 입력이 화면에 보인다.
- **자동화:** 질문을 표준 입력에서 한 줄씩 읽으므로 답을 파이프로 미리 넣을 수 있다.
- **이어서 하기:** 이미 만든 키링·키 파일·계정은 건너뛴다. 운영 인증서가 아직 없으면 서버 단계를 건너뛰고, 인증서를 둔 뒤 다시 실행하면 이어 간다.
- **보조 관리자 역할:** 가입 승인 담당(승인·초대만), 운영 관리자(사용자·문서·태그 관리, 권한 부여 제외), 전체 위임(권한 부여 포함). 모든 권한이 필요한 관리자는 `-admin` 에 적는다.
- **끝난 뒤:** 마법사가 출력하는 "다음 할 일"(패스프레이즈 봉인, 키링 오프라인 보관, 키 파일 전달, 서비스 등록)을 아래 4~6단계대로 마친다. 산출물 폴더의 평문 비밀 값은 봉인·전달한 뒤 지운다.

아래는 마법사 없이 직접 하는 순서다.

## 0. 바이너리 빌드

```powershell
./scripts/dev.ps1 dist
```

- 대상별 재현 가능 빌드가 `dist/<OS>-<아키텍처>/` 에 만들어지고 `SHA256SUMS` 가 함께 생긴다. 두 번 빌드해 해시가 같으면 재현성이 확인된다.
- 서버에는 `manaboard`, `manactl`, (마법사를 쓰면) `manasetup`·`manacli` 를 올린다(예: `/usr/local/bin`). 그 밖에는 `manacli` 를 에이전트가 도는 기기에만 둔다.

## 1. 호스트 준비

```
useradd --system --home /var/lib/manaboard --shell /usr/sbin/nologin manaboard
install -d -o manaboard -g manaboard -m 0700 /var/lib/manaboard
```

- 백업·체크포인트 위치는 **데이터와 다른 매체**에 만든다(예: `/mnt/backup/manaboard`, `/mnt/audit-media/manaboard-checkpoints`).
- 공개 주소의 TLS 인증서(`fullchain.pem`, `privkey.pem`)를 준비한다(ACME 등). `manactl devcert` 는 개발용이라 운영에 쓰지 않는다.
- 서버는 양자 내성 하이브리드 TLS 키 교환만 받는다. 최신 브라우저는 지원하지만, 오래된 클라이언트나 중간 장비가 있으면 미리 확인한다.

## 2. 키링 만들기

키링 패스프레이즈는 저장소 전체를 여는 열쇠다. 길고 무작위인 값을 쓴다.

```
manactl init -data /var/lib/manaboard -passphrase-file passphrase.txt
systemd-creds encrypt --name=keyring-passphrase passphrase.txt /etc/manaboard/keyring-passphrase.cred
shred -u passphrase.txt
```

- 봉인한 뒤에는 디스크에 평문 패스프레이즈 파일을 남기지 않는다.
- **키링 파일과 패스프레이즈는 오프라인 매체에 따로 보관한다.** 자동 백업에는 키링이 들어가지 않으므로, 둘을 잃으면 백업이 있어도 데이터를 복구할 수 없다.

## 3. 첫 관리자 만들기

첫 관리자는 승인해 줄 사람이 없으므로 서버를 띄우기 전에 `manactl` 로 직접 등록한다.

```
manactl keygen -data /var/lib/manaboard -user alice -out alice.mbkey -pair
manactl add-account -data /var/lib/manaboard -passphrase-file <키링 패스프레이즈> \
  -user alice -pub alice.mbkey.pub -password-file alice-backup.pass
```

- **표준 입력:** `-pub`, `-password-file`, `-passphrase-file` 을 빼면 그 값을 표준 입력에서 한 줄씩 묻는다. `add-account` 의 순서는 공개키(`.pub` 파일 내용) → 백업 비밀번호 → 키링 패스프레이즈다. 입력이 화면에 보이고 셸 기록에 남을 수 있으므로 비밀 값은 파일(권한 0600, 쓴 뒤 삭제)로 주는 편이 안전하다.
- **키 파일 방식:** `-pair` 를 쓰면 `alice.mbkey` 와 `alice.mbunlock` 두 파일로 연다. 패스프레이즈 방식을 원하면 `-pair` 대신 `-passphrase-file` 을 쓰고, 키링과 다른 값을 쓴다.
- **백업 비밀번호:** 15자 이상.
- **파일 전달:** 키 파일은 본인에게 안전한 경로로 건넨다. 그 뒤 서버에 남은 키 파일과 비밀번호 파일은 지운다.
- **권장:** 이 키는 서버에서 만들어졌다. 첫 로그인 후 마이페이지에서 브라우저로 새 키 파일을 만들고, 서버에서 만든 키는 폐기한다.
- **관리 권한:** `add-account` 는 계정만 만들고 권한은 주지 않는다. 관리 권한은 서버를 `-admin alice` 로 띄워야 생긴다.

## 4. 설정 파일

`deploy/manaboard.conf.example` 을 `/etc/manaboard/manaboard.conf` 로 복사해 고친다.

| 항목 | 정할 내용 |
|---|---|
| `origin` | 사용자가 주소창에 치는 주소와 **정확히 같아야** 한다. 키 파일 서명과 보안 키 인증이 이 주소에 묶인다. |
| `cert` / `key` | 1단계에서 준비한 운영 인증서 |
| `admin` | 두 명 이상 권장(계정 복구에 두 사람 승인 규칙이 적용된다). 아직 계정이 없는 사람도 미리 적어 둘 수 있다. |
| `backup-dir`, `checkpoint-dir` | 데이터와 다른 매체 |
| `signup` | 운영에서는 `invite` 또는 `closed` 권장 |
| `temp-login` | 기밀 문서를 다루면 `false` |
| `trusted-proxy` | 리버스 프록시 뒤에 둘 때만 프록시 대역 |

패스프레이즈 같은 비밀 값은 설정 파일에 넣지 않는다. 모르는 항목 이름이 있으면 서버가 시작하지 않는다.

## 5. 서비스 등록과 기동

직접 띄우거나 시험할 때는 데이터 폴더에 실행 스크립트를 만들어 둘 수 있다(비밀 값 없음, 패스프레이즈 파일은 데이터 폴더 밖).

```
manactl launch-script -data /var/lib/manaboard -config /etc/manaboard/manaboard.conf -passphrase-file <패스프레이즈 파일>
/var/lib/manaboard/start-manaboard.sh
```

운영에서는 아래처럼 서비스로 등록한다.

```
cp deploy/systemd/manaboard.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now manaboard
```

- 유닛에는 전용 계정, 봉인된 패스프레이즈, 쓰기 가능 경로 제한, 시스템 호출 제한, 코어 덤프 끄기가 들어 있다. 백업·체크포인트 경로를 바꿨다면 유닛의 `ReadWritePaths` 도 고친다.
- **Windows:** 관리자 PowerShell 에서 `deploy/windows/install-task.ps1` 로 작업 스케줄러에 등록한다. 패스프레이즈 파일에는 전용 계정만 읽을 수 있는 ACL 이 걸린다.
- **컨테이너:** `deploy/Containerfile`.
- **첫 기동 때 자동으로 생기는 것:** 기본 정책(문서끼리 읽기·참조 가능, 사용자 권한은 없음), 문법 도움말, 관리자·사용자 가이드 문서.

## 6. 기동 후 점검

1. **로그인:** alice 가 `https://<origin>/login` 에서 키 파일로 로그인되는지 확인한다.
2. **두 번째 관리자:** 가입 신청을 받아 승인한다(`signup = invite` 이면 초대 코드로).
3. **권한 정책:** 관리 화면에서 문서 생성 권한(`system:virtual#create`)과 게시판 생성 권한(`system:virtual#create-board`)을 누구에게 줄지 정하고, **권한 구조**에서 사용자 그룹·권한 그룹과 문서 관리자를 정한다. 관리자 매뉴얼의 첫날 체크리스트를 따른다.
4. **무결성 검사:** 서버를 잠시 멈췄을 때 `manactl verify -data /var/lib/manaboard` 로 전체를 검사할 수 있다.
5. **백업 확인:** 첫 자동 백업이 생기면 `manactl verify-backup -from <백업> -keyring <키링 사본>` 으로 복원할 수 있는지 확인한다.
6. **모니터링:** `metrics-addr`(루프백 전용)를 켜고 다음 지표에 경보를 건다.
   - `manaboard_checkpoint_age_seconds`
   - `manaboard_backup_age_seconds`
   - `manaboard_audit_write_failures_total`
   - `manaboard_login_failures_total`

## 주의할 점

- **개발 옵션 금지:** `-dev`, `-dev-http`, `-dev-bootstrap` 은 운영에서 쓰지 않는다.
- **리버스 프록시에서 TLS 를 끝낼 때:** 양자 내성 보호는 사용자와 프록시 사이에만 적용된다. 프록시와 서버 사이 구간도 보호하고, `origin` 은 프록시의 공개 주소로 맞춘다.
- **에이전트(`manacli`)를 쓸 때:** 사람 계정을 빌려주지 말고 권한을 최소로 준 전용 계정을 만든다. 키 파일과 세션 파일은 에이전트 작업 폴더 밖에 둔다.

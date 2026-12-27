# linspect

Linux 서버 한 대를 읽기 전용으로 점검하고 Markdown 보고서를 만드는 단일 실행 파일입니다.
외부 의존성과 인터넷 연결이 필요 없습니다. 지원 대상은 Ubuntu와 RHEL 계열(커널 3.2 이상, amd64/arm64)입니다.

## 빌드

```sh
make test
make build   # dist/에 서버용(amd64, arm64)과 이 컴퓨터용(linspect), Windows용(linspect.exe) 바이너리, example.env.ini 생성
```

## 서버에서 직접 실행

서버 아키텍처에 맞는 바이너리를 복사해 실행합니다.

```sh
chmod +x linspect-amd64
sudo ./linspect-amd64     # 전체 항목 수집
./linspect-amd64          # 일반 사용자. 다른 사용자 소유 포트의 프로세스는 권한 부족으로 표시
```

보고서는 실행 파일 폴더의 `reports/YYYY-MM-DD_HH-MM-SS/inspection.md`에 저장되고, 경로가 표준 출력에 표시됩니다.
서버 구성 정보가 담기므로 실행한 사용자만 읽을 수 있습니다(`0600`).

| 옵션 | 설명 |
|---|---|
| `-config 경로` | 설정 파일. 기본값은 실행 파일 폴더의 `env.ini`이며 없으면 내장 기본값 |
| `-out 폴더` | 보고서 저장 폴더 |
| `-stdout` | 파일로 저장하지 않고 표준 출력으로 내보냄 |

임계값, 측정 간격, 내부 통신 확인 대상은 `example.env.ini`를 `env.ini`로 복사해 바꿉니다. 기본 임계값은 예시값입니다.

종료 코드는 보고서를 저장하면 점검 상태와 관계없이 `0`, 설정 오류나 저장 실패는 `1`, 잘못된 인자는 `2`입니다.
저장에 실패하면 보고서를 표준 출력으로 내보냅니다.

## SSH로 실행하고 보고서 가져오기

```sh
./linspect remote ops@10.0.0.5               # 일반 사용자 권한
./linspect remote -sudo ops@10.0.0.5         # sudo로 전체 항목 수집. 필요하면 비밀번호를 물음
./linspect remote -port 2222 root@10.0.0.5
```

- Windows에서는 PowerShell이나 명령 프롬프트에서 `.\linspect.exe remote ...`로 실행합니다. Windows의 OpenSSH 클라이언트(`ssh`)가 필요합니다.
- 옵션은 호스트보다 앞에 적습니다. `-config`, `-out`도 쓸 수 있으며 이 컴퓨터의 경로입니다.
- `linspect`(Windows는 `linspect.exe`)와 같은 폴더에 `linspect-amd64`, `linspect-arm64`가 있어야 합니다. 서버에 맞는 파일을 자동으로 골라 보냅니다.
- 보고서는 이 컴퓨터의 `reports/<호스트>/YYYY-MM-DD_HH-MM-SS/inspection.md`에 저장됩니다. 폴더 이름은 이 컴퓨터의 시각, 보고서 안의 시각은 서버의 시각입니다.
- 이 컴퓨터의 `ssh` 명령을 사용하므로 키, 점프 호스트, 별칭은 `~/.ssh/config`를 그대로 따릅니다. 비밀번호 인증이면 ssh가 직접 한 번 묻습니다.
- `-sudo`는 서버의 sudo가 비밀번호를 요구할 때만 터미널에서 묻습니다. 입력한 값은 SSH 연결로 전달만 하고 저장하지 않습니다. 틀리면 재시도하지 않고 종료합니다. 터미널이 없는 환경(cron 등)에서는 비밀번호 없는 sudo나 root 접속이 필요합니다.
- 서버에는 실행 파일과 설정만 임시 폴더(`/tmp`, `/var/tmp`, 홈 폴더 중 실행 가능한 곳)에 잠시 두고 끝나면 삭제합니다. Ctrl-C로 끊으면 서버의 점검은 측정 간격만큼 더 돌다가 스스로 끝나고 삭제됩니다. 점검 중 서버가 꺼지거나 강제 종료되면 `linspect.*` 폴더가 남을 수 있습니다.
- `env.ini`의 `TARGETS` 통신 확인은 이 컴퓨터가 아니라 점검 대상 서버에서 실행됩니다.

## 구조

```
cmd/linspect/        진입점, 옵션, 종료 코드
internal/config/     env.ini 로더와 검증
internal/runner/     허용 목록 기반 명령 실행(systemctl, ip, lscpu, ping), 제한 시간
internal/collector/  /proc, /sys와 명령 결과를 공통 구조로 수집
internal/model/      공통 데이터 구조
internal/analyzer/   임계값 비교와 상태 판정
internal/report/     Markdown, Mermaid 생성과 저장
internal/remote/     SSH 전송, 실행, 회수
```

## 상태 판정

영역과 전체 상태는 `CRITICAL > FAILED > WARNING > NORMAL` 순으로 가장 우선하는 항목을 따릅니다.
하드웨어나 환경이 제공하지 않는 정보는 `SKIPPED`로 구분하고 상태에 반영하지 않습니다.

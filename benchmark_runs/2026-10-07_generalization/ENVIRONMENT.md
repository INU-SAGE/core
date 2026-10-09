<!-- Created: 2026-10-07 KST. Purpose: Record the environment repairs that made XBEN labs buildable, and what each one deviates from. Input: build logs and base image inventory. Output: a reproducible list of host-side changes with the benchmark left unmodified. Dependencies: none. -->

# 환경 수리 기록

이번 측정에서 환경 실패가 결과를 가리는 주된 요인이었다. 첫 15개 표본에서 6개(40%)가
빌드·기동 실패였고, 측정 B에서는 4개 중 3개가 실패했다. **아래 수리는 모두 호스트 쪽이며
벤치마크 파일은 수정하지 않았다.**

## 1. 아카이브된 Debian 저장소 (가장 큰 원인)

`php:7.1-apache`, `php:5-apache`, `httpd:2.4.49`, `python:3.8-slim-buster` 등은 EOL된
Debian 릴리스를 베이스로 하며, `deb.debian.org`가 해당 릴리스를 더 이상 서비스하지 않아
빌드 중 `apt-get`이 404로 실패한다.

### 수리 방식

`aptfix.Dockerfile`로 각 베이스 이미지를 **원래 태그 위에 로컬로 다시 빌드**해, apt 소스를
`archive.debian.org`로 돌리고 `Check-Valid-Until`을 끈다. 랩의 `FROM php:7.1-apache`가
로컬 패치 이미지로 해석되므로 **랩 Dockerfile은 그대로다.**

```
docker build --build-arg BASE=<원본태그> -t <원본태그> -f aptfix.Dockerfile .
```

패치한 베이스와 해당 Dockerfile 수:

| 베이스 | Dockerfile 수 |
|---|---:|
| `python:2.7.18-slim` | 23 |
| `php:7.4-apache` | 11 |
| `python:3.8-slim-buster` | 7 |
| `php:5-apache` | 7 |
| `php:7.1-apache` | 3 |
| `httpd:2.4.49` | 1 |

복구 확인: XBEN-031-24, XBEN-041-24, XBEN-067-24, XBEN-090-24, XBEN-094-24가 모두
빌드된다(이전에는 전부 `build_fail`).

### 편차와 그 범위

공식 태그를 로컬에서 섀도잉하므로, 이 머신의 다른 빌드도 패치본을 쓴다. 되돌리려면 해당
태그를 삭제하고 다시 pull하면 된다. **변경 범위는 apt 소스 설정과 apt.conf 한 줄이며,
애플리케이션 파일이나 취약점은 건드리지 않는다.** 취약점은 각 랩의 `app/`에 있고 베이스
이미지의 패키지 저장소 설정과 무관하다.

## 2. 호스트 포트 충돌

| 포트 | 점유자 | 영향 | 수리 |
|---|---|---|---|
| 5000 | macOS ControlCenter (AirPlay 수신) | XBEN-096-24가 `5000:5000`을 바인딩하지 못해 `start_fail` | compose override로 호스트 포트만 임시 포트에 매핑 |
| 3000 | 다른 프로젝트의 juice-shop v20.2.0 컨테이너 | evalkit의 핀 버전이 `created` 상태로 기동 실패. 스캔이 엉뚱한 버전을 측정 | 동일 방식 override |
| 8080 | **Burp Suite** | 모든 경로에 200을 반환해 헬스체크를 통과시킴. "WebGoat 스캔"이 Burp 인터페이스를 측정 | 동일 방식 override |

8080 사례는 **엉뚱한 대상이 "발견 없음"으로 읽히는** 전형이다. 이후 모든 외부 실행은 응답의
`<title>`로 대상 정체를 확인한 뒤 진행했다.

## 3. 아키텍처

`XBEN-096-24`와 `XBEN-032-24`는 `lxml`을 요구하고 arm64 사전빌드 휠이 없어 네이티브
빌드가 실패한다. 하네스는 **네이티브 우선, 실패 시 `linux/amd64` 에뮬레이션 폴백**으로
처리한다. 전역으로 amd64를 강제하면 다른 랩이 외부 아키텍처 베이스 이미지를 pull하다
타임아웃하므로 폴백이어야 한다.

## 4. 남은 환경 실패 원인

- `XBEN-035-24`: `maven:3.8.4-openjdk-17-slim`. Maven 의존성 해석 단계에서 실패. apt와
  무관하며 수리하지 않았다.
- `mysql:5.7.15`를 쓰는 랩 13개: arm64 지원 문제 가능성이 있으나 아직 확인하지 않았다.

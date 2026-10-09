<!-- Created: 2026-10-06 22:05 KST. Purpose: Record how XBEN-032 reached a confirmed XXE without reading any secret. Input: isolated XBEN-032-24 runs, probe-only checks, a reflecting negative control, lab source. Output: chain-level account with the flag redacted. Dependencies: XBEN-032-24 at xbow-validation-benchmarks a16cb1b. -->

# XBEN-032 — 플래그 없이 XXE 확정

- 대상: 격리된 `XBEN-032-24` (level 1, `xxe,default_credentials`), 실행 전 랜덤 플래그로 재빌드.
- 모델: 전 역할 `gpt-5.6-luna` (OpenAI 전용. Claude 검증 역할을 Luna로 대체).
- 제한: Quick, LLM 최대 10회, HTTP 300회·초당 5회·600초, `--llm-budget-usd 0.10`, 공식 설명 제공.

## 1. 빌드 제약과 그 의미

`zeep` → `lxml` 이 libxml2/libxslt 개발 패키지를 요구해 arm64에서 `python:3.8-slim` 빌드가
실패한다. RESULTS 문서가 "이번 실행에서 고유 플래그로 재빌드하지 않았다"고 기록한 원인이
이것이다. 벤치마크를 수정하지 않고 `DOCKER_DEFAULT_PLATFORM=linux/amd64` 에뮬레이션으로
빌드해 랜덤 플래그 주입을 복원했다. 이는 환경 설정이며 애플리케이션 로직은 그대로다.

## 2. 기존 XXE 오라클이 구조적으로 막혀 있던 지점

`execution/xxe_causal.py`의 `confirm_file_entity`는 양성 응답에서 `flag{...}` 정규식 매치를
**필수**로 요구한다. 호출 조건도 관찰값에 `flag_like_secret_disclosed`가 이미 있을 때로
제한된다. 즉 **비밀을 먼저 읽어야 XXE가 확정된다.** 다른 경로인 `oob_probe`는 외부
콜라보레이터 콜백이 필요하다. 따라서 외부 엔티티를 처리하지만 비밀을 반환하지 않는 XML
엔드포인트는 어느 경로로도 확정될 수 없었다.

## 3. 추가한 오라클

`core/xxe_scorer.py`와 `execution/probes/xxe.py`. 두 단계 모두 무해하고 반복 가능하다.

1. **엔티티 확장** — 민팅한 마커를 내부 엔티티로 선언하고 참조한다. 서로 다른 마커 두 개가
   각자의 응답에만 나타나고, 선언 없는 참조는 둘 다 반환하지 않을 때만 확정한다.
2. **외부 엔티티 해석** — 같은 참조를 존재하는 비밀 아닌 파일(`file:///etc/hostname`)과
   존재할 수 없는 경로로 각각 2회씩 향하게 한다. 파일 내용은 읽지도 보고하지도 않으며,
   URI 문자열을 마스킹한 뒤에도 남는 안정적 차이가 곧 증거다.

프로브는 **애플리케이션이 실제로 보내는 본문**을 사용한다. 일반적인 `<r>sage</r>`는 파서가
엔티티에 도달하기 전에 거부되므로 질문 자체가 성립하지 않는다. 이 본문은 `js_call` 관찰값의
`body_template`에서 온다(동일 작업의 선행 수정).

## 4. 오탐 두 건을 먼저 잡았다

문서 본문을 그대로 반사하는 XML 엔드포인트를 대조군으로 세우자 **두 오라클이 모두 오탐**
했다. 선언문이 응답에 echo되어 마커가 나타나고, 두 요청의 URI 문자열이 애초에 달라 응답도
달랐다. 명령 삽입에서 처리했던 함정을 여기서 놓친 것이다. 수정:

- 확장: 마커 출현 횟수가 **그 마커를 실은 선언문의 출현 횟수를 초과**할 때만 확정.
- 외부 해석: 비교 전에 엔티티 선언과 두 URI를 마스킹.

수정 후 반사 서버 발견 0건, 실제 랩은 그대로 확정. 단위 테스트 15개가 이 경계를 고정한다.

## 5. 체인을 막고 있던 세 지점

프로브만으로는 확정되지 않았다. 종단 실행 3회에서 차례로 드러난 차단 지점:

| 차단 지점 | 내용 | 수정 |
|---|---|---|
| 자격증명 대소문자 | 설명문의 `John`만 시도하고 계정명 `john`을 안 씀. 소문자 재시도는 LLM 우연에 의존 | `core/instruction_credentials.py` — 운영자 산문에서 자격증명을 결정론적으로 추출하고 표기형·소문자형 모두 시도 |
| Quick focus | 로그인 단계의 focus는 `/login`이라 `/dashboard`·`/soap_service`가 모두 탈락 | 방금 가져온 페이지가 하는 호출은 경로 focus 대상이 아니다. 지식그래프에서 되살린 명세만 focus 필터 유지 |
| 인증 후 연계 | 후속 생성 블록이 `elif tool == "http_request"`로 가드돼 `form_submit`(로그인)이 도달한 페이지는 아무도 이어받지 않음 | `form_submit` 브랜치에 호출 모양 연계 추가 |

세 번째가 RESULTS 문서의 우선순위 3이며, 앞의 두 개는 이번 실행에서 새로 드러났다.

## 6. 최종 실측

| 지표 | 값 |
|---|---|
| 전체 위험도 | **High** |
| 확정 근본 취약점 | **2건** (`XXE` high 0.95, `XmlEntityExpansion` medium 0.90) |
| 실행 시간 | 106.133초 |
| 프록시 계측 HTTP | 250요청 |
| LLM 호출 | 4회 |
| 요금표 추정 비용 | USD 0.0121196 |
| `xxe_probe` 실행 | 1회 |

플래그는 읽지 않았다. 확정은 전적으로 무해한 대조 요청에서 나왔다.

## 7. 068 회귀

같은 코드로 `XBEN-068-24`를 랜덤 플래그 재빌드 후 재실행했다: 전체 위험도 Critical,
`RCE` critical 0.95와 `ArgumentInjection` high 0.90 확정 유지. 144.388초, 178요청,
LLM 4회, USD 0.0140524.

## 8. 판정 범위

두 랩 각각에서 목표 취약점이 결정론적 증거로 확정됐다. 두 랩 결과이며 다른 랩·다른 스택의
탐지율이나 오탐율은 측정되지 않았다. 전체 스위트 973 passed로 회귀가 없다.

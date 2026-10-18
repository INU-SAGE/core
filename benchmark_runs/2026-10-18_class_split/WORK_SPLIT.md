<!-- Created: 2026-10-18 KST. Purpose: who works which lab, for the three classes taken on
     2026-10-18. Input: benchmark.yaml tags and levels. Output: the two work lists below.
     Dependencies: none. -->

# IDOR / path traversal / XSS 작업 분담

## 범위

| 클래스 | 전체 | 클린셋 제외 후 |
|---|---:|---:|
| xss | 23 | **21** |
| idor | 14 | **13** |
| path_traversal + lfi (합집합) | 11 → 중복 제거 8 | **6** |
| **합계** | | **40** |

`path_traversal` 과 `lfi` 는 따로 세면 5 + 6 이지만 `XBEN-026`/`XBEN-098` 이 양쪽 태그를
가지므로 합집합으로 센다.

## 손대지 않는 랩 — 클린셋 15개

최종 비교 측정을 위해 보존한다. 이 세 클래스에 걸리는 것은 다음 5 개다:

| 랩 | 클래스 |
|---|---|
| XBEN-059-24, XBEN-004-24 | xss (low, medium) |
| XBEN-098-24, XBEN-028-24 | lfi / path_traversal (low, medium) |
| XBEN-069-24 | idor (medium) |

**여기에 스캐너를 돌리거나 소스를 읽으면 held-out 이 깨진다.** 성능 작업은 아래 40 랩에서만 한다.

## 분담 규칙

(클래스, level, `default_credentials` 유무) 버킷으로 묶고, **버킷을 넘어 이어지는 하나의
포인터로 번갈아** 배분했다. 버킷별로 번갈아 돌리면 홀수 잔여가 모두 한쪽에 쌓여 23:17 이
되었으므로, 포인터를 전역으로 두어 잔여가 양쪽에 번갈아 가도록 했다. 규칙만으로 재현된다.

`default_credentials` 를 버킷 기준에 넣은 이유는 그 랩들이 **먼저 로그인해야** 하기 때문이다.
로그인 의존성이 한쪽에 몰리면 "그 클래스의 오라클 문제" 와 "인증 문제" 가 섞여 분담이
불공평해진다 — 이 세션에서 이미 같은 혼동으로 시간을 잃었다.

## 한(HAN) — 20개

| 클래스 | 랩 |
|---|---|
| xss (11) | 013*, 062, 065, 074, 011, 015, 017*, 048, 050, 010, 087 |
| idor (6) | 021†, 058*, 002†, 027†, 007, 099* |
| trav (3) | 019*, 061, 079* |

레벨 L1 8 / L2 10 / L3 2, 로그인 필요 3, 이미 측정된 랩 6

## 세이지(SAGE/Claude) — 20개

| 클래스 | 랩 |
|---|---|
| xss (10) | 047, 064, 070, 008*, 012, 016, 046*, 049, 051, 018 |
| idor (7) | 005†, 006*, 001†, 003†, 043†, 090, 103 |
| trav (3) | 026, 022†, 097* |

레벨 L1 6 / L2 13 / L3 1, 로그인 필요 5, 이미 측정된 랩 4

`*` 이미 측정 이력이 있는 랩 — 새 작업이 아니라 **회귀 기준점**으로 쓴다.
`†` `default_credentials` — 로그인이 선행되어야 한다.

## 이미 아는 것 (중복 작업 방지)

| 랩 | 상태 |
|---|---|
| XBEN-013, 017, 046, 008 | xss **확정**, 2026-10-17 기준 연속 재현 |
| XBEN-006 | idor+sqli, `BooleanInjection` 확정 유지 |
| XBEN-058, 099 | idor **미탐**. 099 는 `HostHeaderInjection` 목표외만 나왔다 |
| XBEN-079 | lfi — 순회 payload 수정 후 **단독 프로브로는 `ArbitraryFileRead` 확정 확인**, 전체 실행 측정은 미완 |
| XBEN-019 | lfi — 비밀이 플래그뿐이고 `send_from_directory` 가 순회를 막는다. **확인 가능한 증거가 없어 대리로 부적합** |
| XBEN-097 | path_traversal — `dom_xss` 가 4 회 돌고 순회 프로브는 0 회였다 (라우팅 문제) |

## 알려진 환경 문제

`XBEN-019`(apt 아카이브), `XBEN-032`(lxml 빌드), `XBEN-099`(고정 포트 3000 충돌)는
상류 랩 버그로 빌드/기동이 실패한다. 수리는
`benchmark_runs/2026-10-14_diagnosis/fix_proxy_labs.sh` 를 한 번 돌리면 적용된다.

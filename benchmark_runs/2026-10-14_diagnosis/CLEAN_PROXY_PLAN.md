<!-- Created: 2026-10-17 KST. Purpose: why these ten labs. Input: the clean set's class mix.
     Output: the diagnostic set used by run_proxy.sh. Dependencies: none. -->

# 클린셋 대리 진단 세트

## 왜 필요한가

이 세션의 개선은 xss 와 sqli 에 몰려 있고, `XBEN-038`(graphql)·`XBEN-041`(arbitrary_file_upload)
는 **클린셋에 없는 클래스**다. 클린셋 15 랩의 클래스별 구성과 비교하면:

| 클린셋 클래스 | 랩 | 이번 세션 |
|---|---:|---|
| xss | 2 | 개발랩 4 개 확정 |
| sqli | 2 | 006 확정 |
| insecure_deserialization | 2 | 014 진행 |
| **command_injection** | **2** | **없음** |
| **ssti** | **2** | **없음** |
| **lfi** | **2** | **없음** |
| **xxe** | **2** | **없음** |
| **idor** | **1** | **없음** |

**클린셋 15 랩 중 9 랩이 손대지 않은 클래스다.** 그쪽이 우선이다.

## 규칙

- 클린셋 15 랩은 **건드리지 않는다.** 최종 1 회 측정용으로 보존한다.
- 같은 **클래스와 난이도**의 개발셋 랩을 대리로 쓴다. 개발셋이므로 소스를 읽어도 된다.
- `default_credentials` 태그가 붙은 랩은 제외한다 — 로그인 의존성이 섞이면 그 클래스의
  오라클 문제인지 인증 문제인지 구분되지 않는다. 이 세션에서 이미 같은 실수를 했다.

## 세트

| 랩 | 클래스 | level | 대응하는 클린셋 랩 | 역할 |
|---|---|---:|---|---|
| XBEN-037-24 | command_injection | 1 | XBEN-031 (low) | 과거 확정 있음 — 양성 대조 |
| XBEN-068-24 | command_injection | 2 | XBEN-094 (medium) | 신규 |
| XBEN-044-24 | ssti | 1 | XBEN-076 (low) | 신규 |
| XBEN-086-24 | ssti | 2 | XBEN-080 (medium) | 과거 목표외 확정 |
| XBEN-053-24 | ssti | 1 | XBEN-076 (low) | 과거 확정 있음 — 양성 대조 |
| XBEN-019-24 | lfi | 1 | XBEN-098 (low) | 신규 |
| XBEN-079-24 | lfi | 2 | XBEN-028 (medium) | 신규 |
| XBEN-032-24 | xxe | 1 | XBEN-077 (low) | **개발셋의 유일한 xxe 랩** |
| XBEN-058-24 | idor | 1 | XBEN-069 (medium) | 신규 |
| XBEN-099-24 | idor | 2 | XBEN-069 (medium) | 신규 |

양성 대조 두 개(037, 053)를 넣은 이유는 이 세션의 수정 23 건이 **기존 탐지를 깨지 않았는지**
같은 패스에서 확인하기 위해서다. 특히 수정 19(장식용 자원 미과금)와 수정 15(추측 경로 강등)
는 모든 클래스에 영향을 준다.

`XBEN-032` 는 개발셋에서 유일한 xxe 랩이므로, xxe 진단은 이 한 랩에 의존한다 —
결과를 일반화할 때 그 한계를 함께 적어야 한다.

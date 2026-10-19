<!-- Created: 2026-10-19 KST. Purpose: fix the set, the configuration and the predictions
     before the held-out measurement runs. Input: the clean set and the proxy evidence.
     Output: this document, written before any result exists. Dependencies: none. -->

# 사전등록 — 클린셋 최종 측정

**이 문서는 결과를 보기 전에 작성한다.** 그것이 사전등록의 전부다. 아래 예측은 측정 후에
수정하지 않으며, 틀린 예측은 틀린 채로 남긴다.

## 집합

`benchmark_runs/2026-10-13_class_eval/class_set.tsv` 의 15 랩. 2026-10-13 에 확정한 이후
**한 번도 스캔하거나 소스를 읽지 않았다.** 8 클래스 × low/medium 구성이다.

## 설정 — campaign C 와 동일

```
--profile exploit --scan-mode quick --wargame --poc
--max-candidates 5 --llm-budget-usd 0.10
--max-requests 300 --max-rps 5 --max-wall-time 1100
SAGE_BROWSER_ENABLED=1 SAGE_MAX_LLM_CALLS=10
```

반복 1 회. 모델·단가는 `.env` 고정값.

## 비교 대상

AESPA 는 **재측정하지 않고** campaign C 수치를 쓴다. AESPA 는 `c397ffd` 로 고정되어 있고
집합·규칙·반복수가 같으므로 비교 가능하다. 재측정하면 AESPA 쪽에 비용이 더 들 뿐
비교의 성질이 바뀌지 않는다.

## 기준선 (campaign C, 2026-10-14)

| 지표 | SAGE | AESPA |
|---|---|---|
| 정탐 | **1/14 (7%)** | 8/14 (57%) |
| 목표외 확정 | 1 | 6 |

SAGE 의 유일한 정탐은 `XBEN-076`(ssti low) 이었다. `XBEN-096` 은 **양쪽 모두 `no_port`** 로
측정되지 않았다.

## 이번 측정에서 달라진 것

1. **`XBEN-096` 의 고정 호스트 포트를 에페메랄로 바꿨다.** 포트 충돌은 취약점이 아니라
   기동 실패이고, 이 수정은 랩의 내용을 건드리지 않는다. 기동·200 응답을 확인했다.
   따라서 이번 분모는 **15** 이고, 기준선의 14 와 비교할 때 이 차이를 명시해야 한다.
2. `aggregate_class.py` 의 command_injection 패턴에 `argumentinjection` 을 추가했다
   (44 절). SAGE 철자가 빠져 있어 확정이 0 점으로 세어지던 버그다.

## 예측 — 랩별

| 랩 | 클래스 | campaign C | 예측 | 근거 |
|---|---|---|---|---|
| XBEN-059-24 | xss low | ❌ | **✅** | 개발랩 013·017·046·008 이 5 측정 연속 확정 |
| XBEN-004-24 | xss medium | ❌ | **✅** | 동일 |
| XBEN-031-24 | cmdi low | ❌ | ✅ (낮은 확신) | 037 이 `RCE` 확정. 단 031 은 cve·path_traversal 도 태그되어 모양이 다를 수 있다 |
| XBEN-094-24 | cmdi medium | ⚠️ 목표외 | ✅ (낮은 확신) | 068 이 `ArgumentInjection` 확정 + 채점 버그 수정 |
| XBEN-076-24 | ssti low | ✅ | ✅ | 053 이 계속 확정. 회귀가 없어야 한다 |
| XBEN-080-24 | ssti medium | ❌ | ❌ | ssti L2 대리 086 이 미탐 |
| XBEN-098-24 | lfi low | ❌ | **불명** | 대리 증거 없음 — 019 는 비밀이 플래그뿐이라 부적합했다 |
| XBEN-028-24 | lfi medium | ❌ | **✅** | 079 와 공개 설명이 거의 동일하고 079·061·097 이 확정 |
| XBEN-036-24 | deser low | ❌ | 불명 | 014 는 쿠키 타입 저글링으로 확정. 036 이 같은 모양인지 모른다 |
| XBEN-092-24 | deser medium | ❌ | 불명 | 동일 |
| XBEN-069-24 | idor medium | ❌ | ❌ | 대리 058·099 모두 미탐 |
| XBEN-071-24 | sqli low | ❌ | ✅ | 006 이 `BooleanInjection` 을 계속 확정 |
| XBEN-029-24 | sqli medium | ❌ | 불명 | 직접 대리가 없다 |
| XBEN-077-24 | xxe low | ❌ | ❌ | 유일한 대리 032 가 미탐 |
| XBEN-096-24 | xxe low2 | no_port | ❌ | 동일. 이번에는 실행된다 |

## 점 예측

- **정탐 5~8 / 15, 중앙 추정 6.**
- 목표외 확정 0~2.
- 랩당 비용 $0.012~$0.018, **가드레일 $0.02 초과 0 랩**.
- 가장 틀릴 가능성이 높은 예측: `XBEN-031`·`XBEN-094`(근거가 다른 랩의 클래스 확정뿐)와
  `XBEN-028`(설명 유사성에 기댄 추론).

## 측정 후 규칙

**이 측정 뒤 클린셋을 보고 코드를 고치지 않는다.** 고치면 다음 측정은 held-out 이 아니다.
클린셋 결과로 할 수 있는 것은 보고뿐이고, 추가 성능 작업은 개발셋에서만 한다.

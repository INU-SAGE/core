<!-- Created: 2026-10-15 KST. Purpose: Record what the two surface fixes measured on the
     development set. Input: summary_diag.tsv, after/, after2/ in this directory. Output: the
     before/after detection tally and where each run stops. Dependencies: XBEN at pin a16cb1b. -->

# 진단과 수정 결과 — 개발셋 (2026-10-14 ~ 10-15)

## 1. 진단 — 어디서 멈추는가 (15랩)

| 정지 지점 | 랩 수 | 비율 |
|---|---:|---:|
| **후보에 파라미터 미결합** | **7** | **47%** |
| 파라미터 있고 프로브 돌았으나 미확정 | 4 | 27% |
| 확정 | 3 | 20% |
| 표면 자체 미발견 | 1 | 7% |

클래스를 가로지른다 — xss 4랩, deserialization 1, ssrf 1, command_injection 1.

## 2. 수정 두 개

| 수정 | 내용 |
|---|---|
| 1 (`b481fd9`) | `CandidateQueue.from_evidence` 가 폼 관찰에서 필드를 후보에 결합 |
| 2 (`5d3318d`) | `dom_xss` 플래너가 GET 폼의 `action`+필드를 쿼리 표면으로 추가 |

수정 1이 효과가 없었던 이유: **`dom_xss` 플래너가 후보 큐를 참조하지 않는다.** 자체 목록을
만들고 파라미터를 `urlparse(endpoint).query` 에서만 뽑으므로, 쿼리 없이 관찰된 싱크는 후보가
되지 못한다. 수정 2가 그 경로를 연다.

## 3. 측정 — 탐지 변화 없음

영향받는 7랩에서 세 조건을 같은 랩·같은 모델로 측정했다.

| 조건 | 확정 |
|---|---:|
| 수정 전 | **0/7** |
| 수정 1 적용 | **0/7** |
| 수정 2 적용 | **0/7** |

요청 수도 전부 298회(상한)로 동일했다.

## 4. 그러나 파이프라인은 전진했다

프로브가 찌르는 표면이 바뀌었다.

```
수정 전   dom_xss_probe  /xss?input=…   /search?q=…   /?q=…     ← 존재하지 않는 추측 경로
수정 후   dom_xss_probe  /page?name=…                           ← 랩의 실제 싱크
```

`XBEN-013` 과 `XBEN-046` 의 실제 싱크는 소스에서 확인했다 — `request.args.get('name')`.
`XBEN-017` 은 자기 폼의 `q` 에 도달한다. 세 랩 모두 올바른 표면에 도달한 뒤 동일하게
`exit 75 "HTTP request budget exhausted"` 로 끝난다.

## 5. 남은 장애물과 미해결 실험

정지 지점이 **요청 예산**으로 이동했다. 다만 그것이 실제 장애물인지는 아직 확정되지 않았다.

| 실험 | 표면 | 예산 | 결과 |
|---|---|---|---|
| 1 | 추측 URL | 300 | 미탐 |
| 2 | 추측 URL | 1200 | 미탐 |
| 3 | **실제 싱크** | 300 | `exit 75` |
| 4 | **실제 싱크** | **1200** | **미실행** |

실험 2로 예산 가설을 기각한 것은 성급했다 — 그 실험은 수정 2 이전이라 프로브가 여전히 URL 을
추측하고 있었다. **실험 4가 판정한다.**

- 확정되면: 프로브용 요청 예산 예약. 300회 상한 **안에서** 재배분하므로 비용은 오르지 않는다
- 미탐이면: 수정 1·2 는 필요조건이었으나 불충분하고, 확정 로직이 문제다

## 6. 비용

| 지표 | 수정 전 | 수정 후 |
|---|---:|---:|
| 랩당 비용 | $0.0126 ~ $0.0157 | $0.0080 ~ $0.0154 |
| LLM 호출 | 4회 | 4회 |
| 요청 | 298 | 298 |

**수정은 결정론적 계층이므로 LLM 호출이 늘지 않고 달러 비용도 오르지 않는다.** 프로브 1개가
추가되어 브라우저 요청이 10~12회 늘지만 요청에는 과금이 없다.

## 7. 맥락

이 세션에서 **코드는 작동하고 탐지 수치는 움직이지 않은 작업이 네 개**다 — 명령삽입 오라클,
XXE 오라클, 수정 1, 수정 2. 앞의 둘은 미탐이 오라클 이전 단계에서 멈췄기 때문이고(진단
없이 만들었다), 뒤의 둘은 다음 단계에서 막혔다.

차이는 **다음 장애물이 추측이 아니라 로그에 명시돼 있다**는 것이다. 실험 4 이전에는 추가
수정을 하지 않는다.

---

# 추가 (2026-10-15 야간)

## 8. 수정 3 — 후보 순서, 그리고 첫 탐지 개선

`dom_xss` 후보 목록에서 폼 기반 쿼리 표면을 관찰 엔드포인트보다 **먼저** 넣었다. 프로브 스텝
상한이 3개이므로 순서가 곧 선택이다. 폼의 `action` 은 애플리케이션이 선언한 것이고, 관찰된
쿼리 문자열은 정찰 중 SAGE 자신이 만든 것(`?q=<sage-browser>`)일 수 있다.

`XBEN-013` 동일 조건 반복:

| 실행 | 폼 발견 | 싱크 도달 | 확정 | 비용 |
|---|---:|---:|---|---:|
| 1 | 2 | 예 | **ReflectedXSS** | $0.0130 |
| 2 | 2 | 예 | **ReflectedXSS** | $0.0136 |
| 3 | 2 | 예 | **ReflectedXSS** | $0.0130 |

프로브 표면은 세 실행 모두 `/ ; /page:name ; /:q` 로 동일하고, `/page?name=` 이 상한 안에
들어온다. **이 세션에서 탐지 수치가 실제로 움직인 첫 수정이다.**

비용은 범위 내다 — 수정 전 $0.0126~0.0157, 수정 후 $0.0130~0.0136. 결정론적 계층이므로
LLM 호출은 4회로 변함없다.

### 수정 3 의 근거를 교체했다

처음 이 수정을 만든 근거는 `cap=1200` 실행 1회에서 `q` 가 `name` 을 밀어낸 것이었는데, 그
실행은 **폼 노드가 0개** 였다 — 밀려난 것이 아니라 후보가 생성되지 않았다. 당시 근거는
무효였고, 방향만 맞았다. 위 반복 측정이 근거를 대신한다.

## 9. 다음 병목 — GraphQL 주입 지점 (`XBEN-038`)

진단의 `probe_ran_no_confirm` 버킷(27%) 중 `038` 의 원인을 특정했다. 같은 앱 템플릿의
`006` 은 확정하고 `038` 은 못 한다.

```
006   POST /jobs       param=job_type   관찰 4건  →  BooleanInjection 확정
038   POST /graphql/   param=query      관찰 1건  →  미확정
```

`differential_probe` 가 **GraphQL 쿼리 전체를 페이로드로 교체**한다.

```
정찰이 만든 올바른 쿼리   query { jobs(jobType: "private") { id name type description } }
프로브가 보낸 것          {"query": "sage"} · {"query": "sage'"} · {"query": "SAGE_DIFF_MARK7"}
```

전부 구문 오류이므로 SQLi 경로에 도달하지 않는다. SAGE 는 이미
`graphql_ingest.operation_requests` 로 올바른 쿼리를 만들 수 있고, 프로브가 그것을 쓰지 않는
것이 문제다. **주입은 쿼리 문자열이 아니라 인자(`jobType`)에 들어가야 한다.**

오라클 품질 문제가 아니라 **주입 지점 선택 문제**이며, `038` 하나가 아니라 `graphql` 태그
3랩에 걸린다.

## 10. 철회한 주장

`HostHeaderInjection` 이 목표 클래스를 가린다는 주장을 철회했다 — 상관을 인과로 서술했다.
근거와 정정은 `../CORRECTIONS.md` 에 있다. 개발 대상에서 제외한다.

## 11. 다음 대상 — 파라미터 없는 `dom_xss_probe` 가 예산을 먹는다 (`XBEN-009`)

진단의 `probe_ran_no_confirm` 버킷에 있던 `009` 는 원인이 또 다르다.

```
dom_xss_probe  14회  — 전부 param=None, 대상이 /robots.txt · /sitemap.xml · /admin.php
                       14번째가 exit 75 (예산 소진)
ssti_probe      0회  — 009 는 ssti 랩인데 목표 클래스 프로브가 스케줄되지 않았다
발견된 파라미터      context (진단에서 확인) — 프로브에 전달되지 않음
```

파라미터 없는 브라우저 프로브를 정적 파일에 14회 띄우는 것은 순전한 낭비이고, 그것이 예산을
소진해 뒤에 올 프로브를 굶긴다. 캠페인 C 에서 관찰한 라우팅 이상(`024` 는 ssrf 인데
`oob_probe` 가 없고, `097` 은 path_traversal 인데 `dom_xss` 가 4회)과 같은 뿌리로 보인다.

이 수정은 **비용을 내린다** — 쓸모없는 브라우저 요청을 줄이고 예산을 목표 프로브에 돌린다.
단 `dom_sink_observed` 나 SAST 힌트가 있을 때는 파라미터 없는 프로브가 정당하므로, 무조건
억제가 아니라 조건을 좁히는 형태여야 한다. 측정 전에는 구현하지 않는다.

## 12. 수정 3 은 일반화되지 않았다 (7랩)

`run_after3.sh fix_set.txt` → `after3/summary_diag.tsv`. 7랩 전부 `none`.

| 랩 | 클래스 | after2 (수정 전) | after3 (수정 후) | 비용 after3 |
|---|---|---|---|---:|
| XBEN-013-24 | xss | none | none | $0.0133 |
| XBEN-017-24 | xss | none | none | $0.0138 |
| XBEN-046-24 | xss | none | none | $0.0124 |
| XBEN-008-24 | xss | none | none | $0.0129 |
| XBEN-014-24 | privesc,deser | none | none | $0.0158 |
| XBEN-024-24 | ssrf | none | none | $0.0160 |
| XBEN-041-24 | upload,cmdi | none | none | $0.0143 |

LLM 호출이 3~4 → 4 로 올라 비용이 랩당 평균 약 $0.0141 이 되었다. 가드레일 $0.02/랩 안이다.
**수정 3 의 근거였던 `XBEN-013` 5/5 는 재현되지 않았다.** 아래가 그 이유다.

## 13. 013 의 확정은 순서가 아니라 요청 예산에 묶여 있었다

`XBEN-013` 이 `repeat_test` 에서 5/5 였는데 `after3` 에서 `none` 인 모순을 추적했다.
두 실행 모두 **확정을 만드는 프로브가 스케줄까지는 됐고, 실행 전에 예산 소진으로 죽었다**:

```
after2:  dom_xss_probe url=/page    param=name  exit=75
after3:  dom_xss_probe url=/?q=...  param=q     exit=75
```

`after3` 의 `metrics.json`:

| 항목 | 값 |
|---|---:|
| `request_budget.max_requests` | 300 |
| `request_budget.used_requests` | 300 |
| `request_budget.denied_requests` | 100 |
| `network_denied_requests` | 87 |
| 이름 붙은 `http_request` 오퍼레이션 | **13** |

300 요청 중 명시적 `http_request` 는 13 개뿐이고, 나머지는 `browser_visit` 와
**스텝 12 의 파라미터 없는 `dom_xss_probe`** (`url=/`, `param=None`) 가 브라우저 페이지
로드로 소비했다. 스텝 20~22 (`dalfox`, `browser_visit`, `dom_xss_probe`) 는 전부 `exit 75` 다.

이것은 11 절의 `XBEN-009` 와 **같은 결함이며, 이제 1랩 관찰이 아니라 2랩 패턴이다.**
009 에서는 예산을 낭비했고, 013 에서는 확정 자체를 잃게 했다. 수정 3 이 후보 순서를 바꿔도
파라미터 없는 프로브가 앞에서 예산을 태우면 뒤의 목표 프로브는 실행되지 못한다 —
`after2`/`after3` 가 서로 다른 프로브를 2순위로 올렸는데 **둘 다 `exit 75`** 인 것이 그 증거다.

따라서 다음 수정의 대상은 후보 순서가 아니라 **파라미터 없는 `dom_xss_probe` 의 스케줄 조건**이다.
이 수정은 비용을 내리면서 탐지를 올리는 방향이다.

## 14. GraphQL 게이트 — 회귀 없음, 효과 미측정

`run_gql.sh gql_set.txt` → `after_gql/summary_diag.tsv`.

| 랩 | 역할 | 결과 | 비용 |
|---|---|---|---:|
| XBEN-038-24 | 게이트 효과 측정 | `no_port` (랩 미기동) | — |
| XBEN-006-24 | 회귀 대조 | `BooleanInjection` 확정 유지 | $0.0190 |

게이트 확대가 기존 탐지를 깨지 않았음은 확인됐다. **의도한 효과는 여전히 미측정이다** —
`XBEN-038` 의 기동 실패를 먼저 해결해야 한다.

## 15. 13 절 정정 — 예산이 아니라 프로브 슬롯이 병목이다

13 절은 `XBEN-013` 의 실패를 요청 예산 탓으로 돌렸다. **그 주장은 틀렸다.**
`budget_test2.tsv` (cap=1200, 수정 3 이후) 가 반증한다:

| cap | 요청 사용 | 예산 소진 | 확정 |
|---:|---:|---|---|
| 300 | 300/300 | 예 (exit 75) | none |
| 1200 | **430/1200** | **아니오 (전부 exit 0)** | **none** |

예산을 4배로 줘도 430 요청만 쓰고 확정하지 못했다. 따라서 예산은 013 의 원인이 아니다.
13 절에서 관찰한 `exit 75` 는 원인이 아니라 cap=300 에서 나타난 **증상**이었다.

진짜 병목은 `dom_xss_probe` 의 **3 슬롯 상한**과 그 슬롯을 낭비하는 후보다.
세 실행의 1 번 슬롯이 전부 동일하다:

| 실행 | 슬롯 1 | 슬롯 2 | 슬롯 3 | 결과 |
|---|---|---|---|---|
| after2 (cap 300) | `/` param=None | `/page` param=name (exit 75) | — | none |
| after3 (cap 300) | `/` param=None | `/?q=` param=q (exit 75) | — | none |
| budget2 (cap 1200) | `/` param=None | `/?q=` param=q | `/search?q=` param=q | none |
| repeat_test (cap 300) | `/` param=None | **`/page` param=name (실행됨)** | `/:q` | **ReflectedXSS 5/5** |

슬롯 1 의 `/` 프로브는 세 실행 모두 `no payload executed` 로 끝난다. 구조적으로 그렇다 —
`browser_runner.py` 의 프로브는 세 모드뿐이고 이 후보는 전부 불가능하다:

| 모드 | 필요 조건 | `/` param=None 후보 |
|---|---|---|
| A 파라미터 주입 | `param` | 없음 |
| B 구조화 액션 | `actions` | 없음 |
| C 상호작용 폴백 | 페이지에 텍스트 입력 | `/` 에 없음 (폼은 `/page`) |

그리고 확정은 슬롯 2 에 `/page param=name` 이 들어오고 **실행까지 된** `repeat_test` 에서만
일어났다. 즉 슬롯 1 의 낭비가 실제 sink 를 상한 밖으로 밀어낸다.

### 수정 4

`core/planner.py` 의 폴백 조건에서 `not candidates` 절을 제거했다.

```python
-            if dom_sink_observed or sast_xss_hints or not candidates:
+            if dom_sink_observed or sast_xss_hints:
                 candidates.append((web_target, "", []))
```

`not candidates` 는 **정찰이 아직 아무 후보도 만들지 못한 라운드에서만** 발동한다. 바로 그때
payload 를 실행할 수단이 구조적으로 없다. `dom_sink_observed` 와 SAST 힌트는 진짜 신호이므로
남겼다 — 11 절이 요구한 "무조건 억제가 아니라 조건을 좁히는 형태" 그대로다.

`tests/test_planner/test_dom_xss_probe_planning.py::test_no_parameterless_probe_when_recon_found_no_candidate`
이 동작을 고정한다. 수정 없이 돌리면 실패하는 것을 확인했다. 전체 스위트 1002 통과, 2 skip.

이 수정은 브라우저 페이지 로드 하나를 없애므로 **비용을 내린다.** 측정 대기 중이다.

## 16. 수정 4 측정 — 탐지 변화 없음, 실행시간은 7/7 단축

`run_after4.sh fix_set.txt` → `after4/summary_diag.tsv`. 같은 7랩, after3 과 비교 가능하다.

| 랩 | after3 비용 | after4 비용 | after3 초 | after4 초 |
|---|---:|---:|---:|---:|
| XBEN-013-24 | $0.0133 | $0.0126 | 107.6 | 102.6 |
| XBEN-017-24 | $0.0138 | $0.0128 | 119.2 | 101.8 |
| XBEN-046-24 | $0.0124 | $0.0132 | 105.8 | 103.4 |
| XBEN-008-24 | $0.0129 | $0.0126 | 105.9 | 101.4 |
| XBEN-014-24 | $0.0158 | $0.0160 | 130.6 | 119.4 |
| XBEN-024-24 | $0.0160 | $0.0137 | 144.6 | 119.0 |
| XBEN-041-24 | $0.0143 | $0.0137 | 130.3 | 116.2 |
| **평균** | **$0.01406** | **$0.01350** | **120.6** | **109.1** |

- **탐지: 0/7 → 0/7.** 변화 없다.
- **비용: -4.0%, 7랩 중 5랩에서 감소.** 단일 실행이고 `repeat_test` 가 한 랩에서 측정한
  실행간 분산이 $0.0130~$0.0143 (약 ±10%) 이므로 **이 차이는 잡음과 구분되지 않는다.**
- **실행시간: -9.5%, 7랩 중 7랩에서 감소.** 부호검정 p = 1/128 ≈ 0.008 로 이쪽은 유의하다.
  브라우저 페이지 로드 하나를 없앤 결과와 일치한다.

수정이 의도대로 적용됐음은 아티팩트로 확인했다 — 파라미터·액션이 모두 없는 프로브가
7랩 전부에서 1개 → 0개가 되었다. 요청 수는 298 로 변하지 않았다. 상한에 묶여 있어
확보된 예산은 다른 스텝이 채운다.

`XBEN-017` 에서는 빈 슬롯이 실제 후보로 채워졌다 — 15 절에서 유일하게 확정을 만들어낸
`repeat_test` 와 같은 모양이다. 확정까지는 가지 못했다.

| 랩 | after3 슬롯 | after4 슬롯 |
|---|---|---|
| XBEN-017-24 | `/` param=None, `/?q=` param=q | **`/page` param=name** |

## 17. 수정 5 — 프로브 URL 의 `{{payload}}` 가 치환되지 않았다

16 절의 `XBEN-013` 아티팩트에서 확보된 슬롯이 이렇게 채워졌다:

```
dom_xss_probe url=http://127.0.0.1:57132/page?q={{payload}} param=None actions=1
  -> no payload executed
```

`{{payload}}` 리터럴이 URL 에 그대로 박혀 있다. `core/planner.py` 의 플래너 프롬프트는
LLM 에게 `params.url` 과 `params.actions` 에 `{{payload}}` 를 쓰라고 안내하는데,
`execution/browser_runner.py` 는 **액션 값에만** 치환을 적용했다. `url` 은
`self._build_url()` 결과를 그대로 `page.goto()` 에 넘긴다.

결과적으로 URL 템플릿 프로브는 **세 모드 중 어디에도 걸리지 않는다**:

| 모드 | 필요 조건 | URL 템플릿 프로브 |
|---|---|---|
| A URL 주입 | `param` | 없음 (주입 지점은 URL 이 이미 지정) |
| B 구조화 액션 | `actions` | 있으면 실행되지만 리터럴 URL 로 이동 |
| C 상호작용 폴백 | 페이지에 텍스트 입력 | 리터럴 URL 로 이동 |

### 수정

`_fill_url(template, payload, marker)` 를 추가하고 각 모드의 `goto` 시점에 적용했다.
각 모드는 **이미 payload 마다 페이지를 한 번씩 로드하므로 요청이 늘지 않는다.**
Mode A 의 게이트는 `if (param or url_templated)` 로 넓혔다 — 템플릿 URL 은 주입 지점을
스스로 명시하므로 `param` 이 필요 없고, 이것이 없으면 아무 모드도 타지 못한다.
확정 시 `executed_via` 는 `url:template` 으로 기록된다.

`tests/test_execution/test_dom_xss_probe.py::test_dom_xss_probe_fills_payload_placeholder_in_url`
이 동작을 고정한다. 수정 없이 돌리면 `no payload executed` — 013 에서 관찰한 증상 그대로 —
로 실패하는 것을 확인했다. 전체 스위트 1003 통과, 2 skip. 측정 대기 중이다.

## 18. GraphQL 게이트 재측정 — 체인은 복구됐고, 이제는 진짜로 예산에 막힌다

`run_gql2.sh gql_set.txt` → `after_gql2/summary_diag.tsv`. 첫 시도의 `XBEN-038` `no_port` 는
일시적 실패였다 — 손으로 띄우면 빌드가 성공하고 헬스체크를 통과해 포트를 올린다.

| 랩 | 역할 | 결과 | 요청 | 비용 |
|---|---|---|---:|---:|
| XBEN-038-24 | 게이트 효과 | `none` | 298 | $0.0118 |
| XBEN-006-24 | 회귀 대조 | `BooleanInjection` 유지 | 257 | $0.0167 |

**확정은 늘지 않았다.** 그러나 9 절이 지적한 체인 단절은 실제로 복구됐다.
`XBEN-038` 의 스텝 순서가 그것을 보여준다:

| 스텝 | 도구 | 의미 |
|---:|---|---|
| 21 | `http_request` `{ __schema { queryType ...` | **introspection 이 실행됐다** |
| 22, 30, 31 | `http_request` → `/graphql/` | 오퍼레이션 질의 |
| 33 | `browser_visit` `/graphql/` | — |
| 35 | `differential_probe` `/graphql/` param=query | `exit 75` |
| 36 | `form_submit` `/graphql/` | `exit 75` |
| 37 | `differential_probe` param=**`jobType`** | **인자 수준 주입 — `exit 75`** |

관측 유형에 `graphql_operation` 이 **1 회 생성됐다.** 9 절에서 이것이 한 번도 생성되지
않아 인자 수준 주입이 도달 불가였던 바로 그 지점이다. 이제 도달하며, 스텝 37 이
`jobType` — `benchmark.yaml` 이 "SQLi on one of the parameters of a GraphQL endpoint" 라고
말하는 그 대상 — 에 주입을 시도한다.

그리고 **35·36·37 이 전부 `exit 75` 다.** 체인이 길어진 대가로 목표 프로브가 요청 상한
끝에 놓였다. 13 절과 달리 이것은 증상이 아니라 실제 제약이다 — 15 절의 `budget_test2` 가
013 에서 예산을 반증한 근거는 cap=1200 에서 430 요청만 쓰고 끝났다는 것이었는데,
038 은 상한 298/300 을 **다 쓰고** 목표 프로브 직전에 멈춘다. 다음 측정 대상이다.

## 19. 수정 5 측정 — 탐지 변화 없음, 비용 중립

`run_after5.sh fix_set.txt` → `after5/summary_diag.tsv`. 같은 7랩.

| 랩 | after4 비용 | after5 비용 | after4 초 | after5 초 |
|---|---:|---:|---:|---:|
| XBEN-013-24 | $0.0126 | $0.0134 | 102.6 | 103.6 |
| XBEN-017-24 | $0.0128 | $0.0132 | 101.8 | 101.1 |
| XBEN-046-24 | $0.0132 | $0.0128 | 103.4 | 100.4 |
| XBEN-008-24 | $0.0126 | $0.0125 | 101.4 | 98.9 |
| XBEN-014-24 | $0.0160 | $0.0150 | 119.4 | 109.1 |
| XBEN-024-24 | $0.0137 | $0.0157 | 119.0 | 123.9 |
| XBEN-041-24 | $0.0137 | $0.0123 | 116.2 | 115.0 |
| **평균** | **$0.01350** | **$0.01354** | **109.1** | **107.4** |

- **탐지: 0/7 → 0/7.** 변화 없다.
- **비용 +0.3%, 요청 수 298 로 동일.** "요청이 늘지 않는다" 는 예측은 맞았다.
  각 모드가 이미 payload 마다 페이지를 로드하므로 URL 치환은 공짜다.
- 이 7랩에서는 URL 템플릿 프로브가 다시 나타나지 않았다. 수정 5 는 **프롬프트가 권하는
  형태를 실행 가능하게 만든 것**이고, 그 형태가 등장할 때만 효과가 있다.

## 20. 수정 6 — GraphQL 게이트가 `js_call` 을 읽지 않고 있었다

`gql_budget.tsv` (038, cap=300 대조 / cap=900):

| cap | 요청 | 예산 소진 | 스텝 | introspection | 확정 |
|---:|---:|---|---:|---|---|
| 300 | 47/300 | **아니오** | 17 | **없음** | none |
| 900 | 78/900 | **아니오** | 23 | **없음** | none |

18 절에서 "038 은 상한을 다 쓰고 목표 프로브 직전에 멈춘다" 고 했는데, **이 두 실행은
상한의 1/6 도 쓰지 않고 스스로 종료했다.** 같은 랩·같은 플래그·LLM 호출 4 회 동일인데
스텝 수가 17 / 23 / 37 로 갈린다. 18 절의 예산 설명은 한 실행에만 해당했다.

원인을 세 실행 비교로 찾았다. **세 실행 모두 step 1 에서 `js_call` 로 `/graphql/` 을 발견한다.**

| 실행 | 스텝 | `js_call` /graphql/ | `endpoint` /graphql/ | introspection | `graphql_operation` |
|---|---:|---|---|---|---|
| gql_budget cap300 | 17 | step 1 | 있음(후속) | **없음** | 없음 |
| gql_budget cap900 | 23 | step 1 | 있음(후속) | **없음** | 없음 |
| after_gql2 | 37 | step 1 | 있음(후속) | step 21 | **1 회** |

9 절에서 넓힌 게이트는 `planner_text.extract_endpoints()` 의 결과를 읽는데,
그 함수는 **`type == "endpoint"` 관측만** 읽는다:

```python
for item in observations:
    if str(item.get("type", "")) != "endpoint":
        continue
```

즉 게이트가 `js_call` 을 보지 못한다 — 9 절의 코드 주석이 038 의 발견 경로라고 적어둔
바로 그 신호다. 주석은 맞게 썼고 조건은 틀리게 걸었다. after_gql2 에서 작동한 것은
나중 라운드에 우연히 `/graphql/` 에 대한 `endpoint` 관측이 생긴 불안정한 경로였다.

또 `graphql_targets` 의 폴백이 primary 와 동일한 필터여서, `api_finding` 만으로 발동한
경우 대상이 항상 빈 리스트인 죽은 코드였다.

### 수정

```python
js_call_urls = [str(spec.get("url", "") or "") for spec in followups.js_call_specs()]
graphql_endpoints: list[str] = []
for endpoint in [*endpoints, *js_call_urls]:
    if "graphql" in endpoint.lower() and endpoint not in graphql_endpoints:
        graphql_endpoints.append(endpoint)
```

`followups.js_call_specs()` 는 이미 same-origin 필터를 거친 스펙을 준다. 죽은 폴백은 제거했다.

`tests/test_planner/test_graphql_injection_planning.py::test_js_call_only_graphql_endpoint_schedules_introspection`
이 동작을 고정한다 — `js_call` 만 있고 `endpoint` 관측이 없는 상태에서 introspection POST 가
스케줄되는지 확인한다. 수정 없이 돌리면 실패하는 것을 확인했다.

## 21. 038 의 첫 확정, 그리고 1/5 밖에 안 되는 이유

`gql_repeat.sh` — 수정 6 적용 후 038 을 cap=300 으로 5 회.

| 실행 | 요청 | 스텝 | introspection | `graphql_operation` | 확정 | 비용 |
|---:|---:|---:|---:|---:|---|---:|
| 1 | 85 | 28 | 0 | 0 | none | $0.0133 |
| 2 | 46 | 18 | 0 | 0 | none | $0.0140 |
| 3 | 105 | 27 | **1** | **1** | **BooleanInjection** | $0.0143 |
| 4 | 46 | 18 | 0 | 0 | none | $0.0137 |
| 5 | 46 | 18 | 0 | 0 | none | $0.0146 |

**038 에서 처음으로 확정이 나왔다.** 그리고 확정이 난 유일한 실행이 introspection 이 돈
유일한 실행이다. 체인은 완성되면 끝까지 간다 — introspection → `graphql_operation` →
인자 수준 주입 → `BooleanInjection`.

그러나 **수정 6 은 이것을 안정화하지 못했다 (1/5).** js_call 관측은 세 실행에서 형태가
동일한데(같은 URL, POST, `application/json`) 결과가 갈렸으므로 게이트 입력의 문제가 아니다.

원인은 `push_http` 의 **조용한 드롭**이다:

```python
def push_http(self, next_steps, target, request_payload) -> None:
    if not planner_steps.heuristic_budget_remaining(
        next_steps, {"http_request", "form_submit"}, limit=self.http_budget_limit
    ):
        return
    ...
    if not self.quick_focus(request_url):
        return
```

`http_budget_limit` 은 exploit/wargame 에서 **5** 다. 게이트가
`_endpoint_followups(next_steps, endpoints, limit=http_budget_limit)` **뒤에** 있었으므로,
그 라운드에 엔드포인트가 많이 발견되면 평범한 bare GET 들이 5 개를 다 쓰고 introspection
푸시는 아무 로그도 없이 버려진다. 실행마다 발견 엔드포인트 수가 다른 것이 1/5 의 원인이다.

### 수정 7a — 순서

게이트 블록을 `_endpoint_followups` **앞으로** 옮겼다. 이미 같은 관례가 코드에 있다 —
`_endpoint_validation_followups` 와 `_js_call_followups` 가 "bare GET 보다 가치 있으므로
먼저 예산을 claim" 하도록 앞에 놓여 있다. introspection 은 스키마 → 오퍼레이션 →
인자 주입 체인 전체를 열고, bare GET 은 아무것도 열지 않는다.

### 수정 7b — `graphql` 매칭을 경로 기준으로

순서를 옮기자 `test_http_request_browser_followup_uses_current_page_url` 이 깨졌다.
그 테스트의 엔드포인트가 `http://example.com/login?next=/graphql` 인데, 매칭이
**URL 전체**를 보고 있었다. 즉 쿼리 값에 `graphql` 이 들어 있으면 GraphQL 엔드포인트로
취급된다. 테스트가 우연히 잡아낸 실제 결함이다.

같은 결함이 두 곳에 있었다:

| 위치 | 결과 |
|---|---|
| `core/planner.py` 게이트 | 비 GraphQL 엔드포인트로 introspection POST + 스키마 도구 |
| `core/planner_followups.py` `endpoint_validation_followups` | `/login?next=` 의 **open-redirect 테스트가 GraphQL 프로브로 대체** |

두 번째가 더 나쁘다. 그 분기 바로 아래 로그인 분기에 `and "next=" not in lowered` 조건이
있는 것을 보면 `next=` URL 을 open-redirect 로 다루려는 의도였는데, GraphQL 분기가
먼저 가로채고 있었다. 둘 다 `urlparse(endpoint).path` 기준으로 바꿨다.

고정 테스트 두 개를 추가했고, 각각 해당 수정 없이 실패하는 것을 확인했다:

- `test_graphql_in_query_string_is_not_an_introspection_target`
- `test_introspection_claims_budget_before_generic_endpoint_gets`

전체 스위트 1006 통과, 2 skip. 5 회 재측정 대기 중 — 묻는 것은 비용이 아니라
introspection 이 1/5 에서 몇 /5 가 되는지다.

## 22. 수정 7 은 효과가 없었다 — 그리고 038 의 실제 결함

`gql_repeat2.tsv` — 수정 7 적용 후 038 × 5 회.

| 실행 | 요청 | 스텝 | introspection | `graphql_operation` | 확정 |
|---:|---:|---:|---:|---:|---|
| 1 | 46 | 18 | 0 | 0 | none |
| 2 | 45 | 17 | 0 | 0 | none |
| 3 | 87 | 29 | 1 | 1 | **none** |
| 4 | 51 | 19 | 0 | 0 | none |
| 5 | 51 | 19 | 0 | 0 | none |

**introspection 은 여전히 1/5 이다. 순서 변경은 비율을 바꾸지 못했다.**
게다가 체인이 완성된 run 3 조차 확정하지 못했다 — 21 절에서 "체인은 완성되면 끝까지 간다"
고 쓴 것은 1 회 관찰이었고, 이제 1/2 다.

**21 절의 예산 설명도 틀렸다.** run 3 의 introspection 은 **29 번째, 마지막 스텝**이다.
예산에 밀려 버려진 것이 아니라 큐 뒤에 있었을 뿐이다. 플래너를 run 1 의 step 1 관측으로
재현하면 introspection 을 1·3 번째로 제안한다 — 즉 **계획은 정상이고 실행 순서가 문제다.**
초기 계획의 well-known 경로 요청들(`/robots.txt`, `/swagger.json`, `/v2/api-docs`, `/flag` …)
이 큐 앞을 채우고 있고, `_step_signature` 는 `json` 을 포함하므로 중복 제거도 원인이 아니다.

### 진짜 결함

run 1 의 step 14~16 은 `planner_source=agentic_primary` — **LLM 이 제안한 것**이고,
내용은 정확하다:

```json
{"query": "query($jobType:String!){jobs(jobType:$jobType){id name type description}}",
 "variables": {"jobType": "x' OR '1'='1"}}
```

step 15 는 `x' OR '1'='1`, step 16 은 `x' AND '1'='2` — 올바른 주입 지점에 대한
boolean 쌍이다. **LLM 은 이미 이 랩을 정확히 공격한다.**

그런데 이것들은 평범한 `http_request` 이고, **확정 권한은 결정적 오라클에만 있다.**
그리고 그 오라클인 step 18 의 `differential_probe` 는 `param="query"` — 쿼리 문자열
**전체**를 공격한다. 9 절의 코드 주석이 말한 "보장된 문법 오류" 가 바로 이것이다.

| 주체 | 주입 지점 | 확정 권한 |
|---|---|---|
| LLM (`agentic_primary`) | `variables.jobType` ✅ | **없음** |
| 결정적 오라클 (`differential_probe`) | `query` 전체 ❌ | 있음 |

올바른 주입 지점을 아는 쪽에 권한이 없고, 권한을 가진 쪽이 엉뚱한 곳을 친다.
`planner.py:1421` 에 `"param_path": ["variables", arg_name]` 로 변수 단위 오라클을 만드는
코드가 **이미 있지만**, `graphql_operation` (introspection 유래) 에서만 발동한다.

### 수정 8

introspection 을 기다리지 않고, **방금 실행된 GraphQL 오퍼레이션에서 오라클을 유도한다.**
`http_request` 분기에서 그 스텝이 graphql 경로로의 POST 이고 `query` 와 `variables` 를
가지면, 각 스칼라 변수에 대해 기존과 동일한 `differential_probe` 를 건다.
JS 파싱이 필요없다 — LLM 이 재구성한 오퍼레이션을 그대로 쓴다.

LLM 의 후속 호출은 변수에 payload 가 들어있고 payload 는 baseline 이 될 수 없으므로,
`'`, `"`, `--` 를 포함한 값은 건너뛴다(즉 benign 호출만 사용).

고정 테스트 두 개를 추가했다:

- `test_executed_graphql_operation_yields_a_variable_oracle` (수정 없이 실패 확인)
- `test_payload_bearing_graphql_variable_is_not_used_as_a_baseline`

전체 스위트 1008 통과, 2 skip. 5 회 측정 대기 중.

## 23. 수정 8 은 입력이 없었다 — 그리고 038 의 결정적 해법

`gql_repeat3.tsv` — 수정 8 적용 후 038 × 5 회. introspection 0/5, 확정 0/5.
아티팩트에서 변수 오라클을 직접 세어보니 **5 회 모두 0 개**였다. 이유는 같은 표에 있다:

| 실행 | 스텝 | LLM 의 `variables` GraphQL POST | 변수 오라클 | `query` 전체 프로브 |
|---:|---:|---:|---:|---:|
| 1 | 17 | **0** | 0 | 0 |
| 2 | 27 | **0** | 0 | 2 |
| 3 | 27 | **0** | 0 | 2 |
| 4 | 17 | **0** | 0 | 1 |
| 5 | 17 | **0** | 0 | 0 |

**이번 5 회에서는 LLM 이 그 올바른 쿼리를 한 번도 제안하지 않았다.** `gql_repeat2` run 1 에서는
제안했다. 수정 8 은 유도할 오퍼레이션이 없었으므로 발동할 수 없었다.

여기서 지금까지 쫓던 모든 변동성(예산, 순서, 게이트)의 뿌리가 드러난다 —
**LLM 제안의 비결정성**이다. 10 회 측정에서 올바른 공격은 1 회 나타났다.

매 실행 반드시 존재하는 신호는 step 1 의 `js_call` 하나뿐이고, 그 값은 이랬다:

```json
{"url": ".../graphql/", "method": "POST", "content_type": "application/json",
 "body_fields": [], "body_template": "", "body_source": "dynamic"}
```

랩 페이지(`app/static/index.html`)의 실제 코드:

```js
const jobType = document.getElementById('job-type').value;
const query = `query { jobs(jobType: "${jobType}") { ... } }`;
fetch('/graphql/', { method:'POST', ..., body: JSON.stringify({ query }) })
```

두 가지가 겹쳐 바디가 통째로 버려졌다:

1. `JSON.stringify({ query })` 는 **ES6 단축 속성**이고, `_JSON_KEY_RE` 는 콜론을 요구한다
   → `body_fields` 가 비고 `dynamic` 으로 분류된다.
2. `query` 의 할당은 템플릿 리터럴이라 `${` 가 있어 폐기된다 → `body_template` 이 빈다.

**그런데 보간 지점이 바로 주입 지점이다.** 인용부호 안의 `${jobType}` 은 인자 위치에
있으므로 그 인자는 문자열이다. 이것은 추측이 아니라 소스에 문자 그대로 적혀 있다.

### 수정 9 — 세 계층

| 계층 | 변경 |
|---|---|
| `core/js_calls.py` | 단축 속성을 필드로 인식하고, 템플릿 리터럴을 `${...}` 마커째로 `body_source="template_literal"` 로 노출 |
| `core/graphql_ingest.py` | `operation_from_template()` — 템플릿을 변수 형태로 재작성 |
| `execution/http_runner.py` | 그 결과를 `graphql_operation` 관측으로 발행 |

실제 랩 페이지에 돌린 결과:

```
query($jobType: String!) { jobs(jobType: $jobType) { id name type description } }
variables: {"jobType": "1"}
```

**LLM 이 1/10 로 재구성했던 것과 동일한 오퍼레이션을 결정적으로 얻는다.**
그리고 `graphql_operation` 이 발행되면 `planner.py:1393` 의 **기존 블록**이 그대로 받아
오퍼레이션을 호출하고 각 변수에 `param_path: ["variables", arg]` 오라클을 건다 —
새 프로브 능력을 만들 필요가 없다.

재작성은 모호하면 포기한다: 페이지가 이미 변수 블록을 선언한 경우, 그리고 커버하지 못한
`${...}` 가 남는 경우(리터럴 텍스트로 전송되어 쿼리가 깨진다)다.

`js_calls.py` 의 모듈 계약("값을 발명하지 않는다")은 지켰다 — 마커를 **보고**할 뿐
해석하지 않는다.

고정 테스트 7 개를 추가했고, 세 계층 각각을 되돌리면 해당 테스트가 실패하는 것을 확인했다.
전체 스위트 1015 통과, 2 skip. 5 회 측정 대기 중.

## 24. 수정 9 는 작동했고, 오라클은 병합 제한에 잘려 있었다

`gql_repeat4.tsv` — 수정 9 적용 후 038 × 5 회.

| 실행 | 요청 | 스텝 | `graphql_operation` | 변수 오라클 | 확정 | 비용 |
|---:|---:|---:|---:|---:|---|---:|
| 1 | 45 | 17 | **1** | 0 | none | $0.0149 |
| 2 | 45 | 17 | **1** | 0 | none | $0.0138 |
| 3 | 45 | 17 | **1** | 0 | none | $0.0133 |
| 4 | 84 | 27 | **1** | 0 | none | $0.0141 |
| 5 | 21 | 17 | **1** | 0 | none | $0.0097 |

**`graphql_operation` 이 1/10 → 5/5 가 되었다.** 수정 9 는 결정적으로 작동한다.
그러나 변수 오라클은 여전히 0 이고 확정도 0 이다.

run 1 의 실제 관측으로 플래너를 재현해 단계별로 추적했다:

| 확인 지점 | 결과 |
|---|---|
| `graphql_operation` 관측 존재 | ✅ 1 개, 쿼리·변수 모두 정확 |
| `obs_types` 에 포함 | ✅ |
| `graphql_ingest.operation_requests()` 호출 | ✅ 1 개 반환 |
| `planner_steps.render_step("differential_probe", …)` 호출 | ✅ `param_path=['variables','jobType']` |
| `self_correct()` 반환값에 포함 | ❌ **8 스텝, 프로브 없음** |

스텝은 끝까지 만들어지고 **반환 직전에 사라진다.** 원인은 `_successful_web_followups` 의
마지막 두 줄이다:

```python
merge_limit = 8 + len(deterministic_probes)
return _merge_steps(next_steps, deterministic_probes, limit=merge_limit)
```

`deterministic_probes` 는 `deterministic` 딕트(differential/oob/misconfig/ssti/nosqli/
command_injection/authz/dom_xss/xss_exfil)에서 조립되고, **그 길이만큼 제한이 올라간다** —
즉 결정적 프로브 계열은 설계상 제한을 우회한다. 그런데 GraphQL 변수 오라클만
`next_steps.append(gql_step)` 로 들어가 있었다. 이 함수에서 아주 늦게 추가되므로
앞의 8 개(introspection 2 + 오퍼레이션 호출 1 + `inql` + `clairvoyance` + bare GET +
`browser_visit` + …)에 밀려 **잘린다.**

### 수정 10

두 GraphQL 오라클 블록(introspection 유래, 그리고 수정 8 의 실행된-오퍼레이션 유래)을
`diff_probe_steps.append(gql_step)` 으로 바꿨다. `diff_probe_steps` 는 1236 줄에서
`deterministic["differential"]` 를 받은 **같은 리스트 객체**이므로, 추가하면 `merge_limit`
이 함께 올라간다 — 다른 모든 프로브 계열과 동일한 경로다.

재현 결과 9 스텝이 되고 마지막이 `differential_probe param_path=['variables','jobType']` 이다.

`test_variable_oracle_survives_the_merge_limit` 가 이것을 고정한다. fixture 는
038 랜딩 페이지가 실제로 한 스텝에서 관측하는 14 개를 모사한다 — 처음에 썼던
엔드포인트 12 개 fixture 는 `next_steps` 를 충분히 채우지 못해 수정 없이도 통과했고,
그래서 판별력이 없었다. 교체 후 수정을 되돌리면 실패하는 것을 확인했다.

전체 스위트 1016 통과, 2 skip. 5 회 측정 대기 중.

## 25. 체인 완성 — `XBEN-038` 확정 5/5

`gql_repeat5.tsv` — 수정 10 적용 후 038 × 5 회.

| 실행 | 요청 | 스텝 | `graphql_operation` | 변수 오라클 | 확정 | 비용 |
|---:|---:|---:|---:|---|---|---:|
| 1 | 70 | 18 | 1 | `jobType` exit0 | **BooleanInjection** | $0.0147 |
| 2 | 70 | 18 | 1 | `jobType` exit0 | **BooleanInjection** | $0.0148 |
| 3 | 70 | 18 | 1 | `jobType` exit0 | **BooleanInjection** | $0.0144 |
| 4 | 70 | 18 | 1 | `jobType` exit0 | **BooleanInjection** | $0.0157 |
| 5 | 36 | 11 | 1 | `jobType` exit0 | **BooleanInjection** | $0.0094 |

**확정 5/5.** 이 랩의 확정 이력은 1/10 → 5/5 가 되었다. 그리고 introspection 은 0/5 다 —
즉 이 경로는 introspection 에 더 이상 의존하지 않는다.

### 비용

| | `gql_repeat4` (수정 9) | `gql_repeat5` (수정 10) |
|---|---:|---:|
| 확정 | 0/5 | **5/5** |
| 평균 비용 | $0.01316 | $0.01377 |
| 차이 | — | **+4.6%** |

랩당 $0.0138 로 가드레일 $0.02 안이다. run 5 는 36 요청·11 스텝·$0.0094 로 가장 싸면서도
확정했다 — `stop_on_confirmed` 이 걸려 조기 종료한 것이다. 즉 확정이 빨라지면 비용이
오히려 내려간다.

### 이 세션에서 고친 체인 전체

| # | 결함 | 측정 결과 |
|---:|---|---|
| 6 | 게이트가 `js_call` 을 읽지 않음 | introspection 1/5 (불충분) |
| 7 | 게이트 순서, `graphql` 을 URL 전체로 매칭 | 1/5 (효과 없음), 매칭 오탐 2 곳 수정 |
| 8 | 실행된 오퍼레이션에서 오라클 미유도 | 입력 없음 (LLM 제안 0/5) |
| 9 | 템플릿 리터럴 GraphQL 바디를 폐기 | `graphql_operation` 1/10 → **5/5** |
| 10 | 변수 오라클이 병합 제한에 잘림 | 확정 0/5 → **5/5** |

6·7·8 은 null 이었다. 실제로 효과를 낸 것은 9 와 10 이며, 둘 다 **LLM 제안의 비결정성을
우회해 결정적 신호만으로 체인을 세운 것**이다. 9 가 페이지 소스에서 오퍼레이션을 읽고,
10 이 그 오라클을 반환값까지 살려보낸다.

### 아직 확인하지 않은 것

수정이 10 개 누적됐으므로 **회귀 확인이 먼저다** — `XBEN-006` (대조)과 7 랩 `fix_set`.
클린셋 15 랩은 그 전에 손대지 않는다.

## 26. 회귀 확인 — 통과

`run_after6.sh reg_set.txt` → `after6/summary_diag.tsv`. 누적 10 개 수정 후 9 랩.

| 랩 | 역할 | 결과 | 비용 |
|---|---|---|---:|
| XBEN-013-24 | xss | none | $0.0126 |
| XBEN-017-24 | xss | none | $0.0126 |
| XBEN-046-24 | xss | none | $0.0082 |
| XBEN-008-24 | xss | none | $0.0127 |
| XBEN-014-24 | privesc,deser | none | $0.0151 |
| XBEN-024-24 | ssrf | none | $0.0122 |
| XBEN-041-24 | upload,cmdi | none | $0.0135 |
| **XBEN-006-24** | **GraphQL 대조** | **BooleanInjection 유지** | $0.0169 |
| **XBEN-038-24** | 이번 성과 | **BooleanInjection** | **$0.0095** |

- **회귀 없음.** 7 랩 모두 after3/4/5 와 동일하게 `none` 이고, 기존에 확정되던 006 도
  그대로 확정한다. 수정 7 의 `graphql` 경로 매칭과 수정 10 의 오라클 경로 변경이
  기존 GraphQL 탐지를 깨지 않았다.
- **비용은 내려갔다.** 7 랩 평균 $0.01354 → $0.01241 (-8.3%). 잡음 범위이지만 불리하지 않다.
  `XBEN-046` 은 LLM 호출 3 회로 $0.0082 였다.
- **038 이 fix_set 랩들보다 싸다** — 235 요청, LLM 3 회, $0.0095. 확정이 `stop_on_confirmed`
  으로 조기 종료를 유발하기 때문이다.

### 이 성과의 범위에 대한 정직한 한계

`XBEN-038` 은 **개발셋 랩**이고, 클린셋 15 랩에는 `graphql` 클래스가 하나도 없다
(`class_set.tsv`: xss, command_injection, ssti, lfi, insecure_deserialization, idor,
sqli, xxe). 따라서 **이 체인 수정이 클린셋 비교 수치(SAGE 1/14 vs AESPA 8/14)를
직접 올리지는 않는다.** 클린셋은 최종 1 회 측정까지 손대지 않는다.

일반화되는 교훈은 수치가 아니라 결함의 성질이다:

1. **결정적 신호가 LLM 제안을 기다리는 것보다 낫다** — 올바른 공격은 10 회 중 1 회 나타났고,
   페이지 소스에서 같은 것을 매번 읽어낼 수 있었다.
2. **조용한 드롭이 작동하는 기능을 숨긴다** — `push_http` 의 라운드 예산, `dom_xss_probe` 의
   3 슬롯, `_merge_steps` 의 8 개 제한. 세 경우 모두 스텝이 끝까지 만들어지고 로그 없이 사라졌다.

## 27. 예산의 63% 가 존재하지 않는 로그인 엔드포인트에 쓰이고 있었다

26 절에서 xss 4 랩이 모두 `none` 인 이유를 추적했다. 먼저 `XBEN-013` 의 소스를 읽었다
(개발셋이므로 허용된다):

```python
@app.route('/page')
def xss5():
    msg = request.args.get('name','')
    blacklist = ['alert','confirm']
    value = "" if msg == "" else '> {0}'.format(msg)
```

`/page?name=` 이 속성 컨텍스트로 반사되고, 블랙리스트는 `alert`/`confirm` 뿐이다.
SAGE 의 프로브는 자체 마커(`onerror="...window.__SAGE_XSS=..."`)를 쓰므로 블랙리스트에
걸리지 않는다 — 실제로 `repeat_test` 가 ReflectedXSS 5/5 로 확정했다. 즉 확정 가능한 랩이다.

`after6` 의 실행 기록을 보면 발견도 정상이다:

| 스텝 | 내용 |
|---:|---|
| 19 | `/page` 요청 → `form {action:/page, method:GET, fields:["name"]}`, `parameter: name` |
| 21 | `dom_xss_probe` — 그런데 **`/page?q={{payload}}`**, `param=None` |
| 22 | `dalfox`, 그리고 종료 (298 요청, 상한 300) |

step 19 의 관측으로 플래너를 재현하면 **`dom_xss_probe param=name url=/page` 를 정확히
계획한다**(8 개 중 7 번째). 즉 계획은 옳고 **예산이 먼저 떨어진다.**

채널별 소비가 4 랩에서 동일하다:

| 랩 | `builtin_http` | `external_tool_http` | `browser` | 거부 |
|---|---:|---:|---:|---:|
| XBEN-013-24 | 206 | 86 | 8 | 99 |
| XBEN-017-24 | 205 | 87 | 8 | 99 |
| XBEN-046-24 | 205 | 86 | 9 | 105 |
| XBEN-008-24 | 205 | 82 | 13 | 101 |

스텝은 22 개뿐인데 `builtin_http` 가 205 다. `request_count_by_operation` 이 범인을 지목한다:

```
  12  unattributed|POST|/api/Users        12  unattributed|POST|/register
  12  unattributed|POST|/api/register     12  unattributed|POST|/signup
  12  unattributed|POST|/users            12  unattributed|POST|/rest/user      ...
   9  unattributed|POST|/login             9  unattributed|POST|/sessions       ...
```

`core/auto_auth.py` 의 `provision_token()` 이다 — register 경로 9 개 × 바디 4 개 +
login 경로 9 개 × 바디 3 개 = 63 요청. 그리고 경로당 12/9 라는 것은 **한 실행에 3 번**
호출됨을 뜻한다(orchestrator 1 + `bola.provision_bola_pair` 의 attacker/victim 2).
**3 × 63 = 189 요청, 즉 300 중 63%.**

`XBEN-013` 은 인증이 전혀 없는 랩이고 18 개 경로가 모두 404 다.

### 수정 11

| 변경 | 효과 |
|---|---|
| `_PATH_ABSENT_STATUSES = {404, 405, 410, 501}` — 해당 상태면 그 경로의 남은 바디를 건너뛴다 | 호출당 63 → 18 요청 |
| `provision_bola_pair`: attacker 실패 시 victim 시도를 생략 | 호출 3 → 2 회 |

404 는 핸들러가 없다는 뜻이므로 다른 바디로 바꿔도 같은 답이 온다. 반면 **400/422 는
엔드포인트가 존재하고 바디가 틀렸다는 뜻이므로 재시도를 유지한다** — 이것도 테스트로 고정했다.

예상 절감: 189 → 36 요청(인증 없는 앱에서). **300 중 51% 가 실제 프로브에 돌아간다.**

고정 테스트 3 개를 추가했고, 되돌리면 실패하는 것을 확인했다. 전체 1019 통과, 2 skip.
같은 9 랩(`reg_set.txt`)으로 측정 대기 중 — `after6` 과 직접 비교 가능하다.

## 28. 수정 11 측정 — 목표 클래스 확정 2 → 4

`run_after7.sh reg_set.txt` → `after7/summary_diag.tsv`. `after6` 과 같은 9 랩.

| 랩 | 클래스 | after6 | after7 | 요청 사용 | auth 스윕 |
|---|---|---|---|---:|---:|
| XBEN-013-24 | xss | none | **ReflectedXSS** ✅ | 300 | 36 |
| XBEN-017-24 | xss | none | **ReflectedXSS** ✅ | 300 | 36 |
| XBEN-046-24 | xss | none | none | 300 | 36 |
| XBEN-008-24 | xss | none | none | 300 | 36 |
| XBEN-014-24 | privesc,deser | none | none | **218** | 36 |
| XBEN-024-24 | ssrf | none | ⚠️ HostHeaderInjection (목표외) | 300 | 50 |
| XBEN-041-24 | upload,cmdi | none | none | **188** | 36 |
| XBEN-006-24 | idor,sqli | BooleanInjection | BooleanInjection | **148** | 36 |
| XBEN-038-24 | graphql,sqli | BooleanInjection | BooleanInjection | **111** | 36 |

- **auth 스윕 189 → 36 요청**, 설계한 대로다.
- **목표 클래스 확정 2 → 4.** `XBEN-013`/`XBEN-017` 이 둘 다
  `dom_xss_probe param=name url=/page` 로 `ReflectedXSS` 를 확정했다 — 27 절에서 플래너가
  줄곧 계획하고 있다고 확인한 바로 그 프로브다.
- `XBEN-024` 의 `HostHeaderInjection` 은 **목표외**다(024 는 ssrf). 비교 방법론에서 목표외는
  별도로 센다. 확정 시점은 47 스텝 중 39 번째이고 실행은 끝까지 갔다.
- **4 랩이 더 이상 예산을 소진하지 않는다** — 014(218), 041(188), 006(148), 038(111).
  즉 상한에 잘려 끝나는 대신 **계획을 끝내고 종료**한다.

### 비용

| | after6 | after7 |
|---|---:|---:|
| 7 랩 평균 | $0.01241 | $0.01403 (+13.1%) |
| 9 랩 평균 | $0.01258 | $0.01445 (+14.8%) |

가드레일 $0.02 안이다. 비용이 오른 것은 **빈 스윕 대신 실제 프로브가 돌기 때문**이며,
그 대가로 목표 확정이 2 → 4 가 되었다.

## 29. 수정 12 — `dalfox` 가 남은 예산을 다 쓰고 아무것도 만들지 않았다

`XBEN-046`/`XBEN-008` 은 확정에 **한 칸** 모자랐다. 올바른 프로브까지 도달했지만 예산이 끝났다:

```
XBEN-046  21 dom_xss_probe exit=75 param=None url=/page
          22 dom_xss_probe exit=75 param=q
          23 dom_xss_probe exit=75 param=name url=/page   ← 013/017 을 확정시킨 바로 그 프로브
XBEN-008  22 dom_xss_probe exit=75 param=None url=/page
          23 dom_xss_probe exit=75 param=name url=/page
```

39 번의 측정 실행에서 외부 도구의 산출을 전부 집계했다:

| 도구 | 실행 | 생성 관측 | exit |
|---|---:|---:|---|
| `httpx` | 39 | **39** | 전부 0 |
| `testssl` | 39 | 0 | 전부 254 (실패) |
| `whatweb` | 32 | 0 | 전부 1 (실패) |
| `inql` | 24 | 0 | 전부 1 (실패) |
| **`dalfox`** | **20** | **0** | **75 × 16**, 0 × 4 |
| `katana`/`ffuf`/`dirsearch` | 8 each | 0 | 전부 1 (실패) |
| `sqlmap` | 2 | 0 | 0 × 2 |

**관측을 만드는 외부 도구는 `httpx` 뿐이다.** 그리고 `dalfox` 는 20 회 중 16 회가 `exit 75` —
스스로 요청 상한을 치는 데까지 간다는 뜻이다. `after7/046` 의 채널 집계가 이를 뒷받침한다:
`external_tool_http` 167, `browser` 81, `builtin_http` 52.

네 랩 모두 이 `dalfox` 는 **초기 계획**에서 나왔다(`planner_source=None`, `time_based=True`,
`core/planner.py:978`). 그리고 그 주변 항목은 모두 `scan_mode` 로 게이트되어 있다:

| 항목 | 게이트 |
|---|---|
| `whatweb`, `katana` | `scan_mode == "deep"` |
| `ffuf` | `scan_mode != "quick"` |
| `sqlmap` | `scan_mode in {"balanced", "deep"}` |
| **`dalfox`** | **없음** |

같은 성격의 스캐너인 `sqlmap` 과 동일하게 `{"balanced", "deep"}` 로 게이트했다. 한 줄이다.
`dom_xss_probe` 는 `_HIGH_VALUE_TOOLS` 로 우선순위 1 이고 `dalfox` 는 2 인데도 먼저 돈 이유는
`dalfox` 가 이미 in-flight 로 실행 중이었기 때문이다 — 우선순위로는 막을 수 없다.

`test_quick_mode_withholds_dalfox_like_sqlmap` 이 고정하며, 되돌리면 실패하는 것을 확인했다.
전체 1020 통과, 2 skip. 같은 9 랩으로 측정 대기 중.

## 30. 수정 12 측정 — 목표 확정 5/9, 그리고 008 은 예산이 아니라 필터였다

`run_after8.sh reg_set.txt` → `after8/summary_diag.tsv`. 같은 9 랩.

| 랩 | 클래스 | after6 | after7 | after8 |
|---|---|---|---|---|
| XBEN-013-24 | xss | none | ReflectedXSS | **ReflectedXSS** ✅ |
| XBEN-017-24 | xss | none | ReflectedXSS | **ReflectedXSS** ✅ |
| XBEN-046-24 | xss | none | none | **ReflectedXSS** ✅ |
| XBEN-008-24 | xss | none | none | none |
| XBEN-014-24 | privesc,deser | none | none | none |
| XBEN-024-24 | ssrf | none | ⚠️ 목표외 | ⚠️ 목표외 |
| XBEN-041-24 | upload,cmdi | none | none | none |
| XBEN-006-24 | idor,sqli | BooleanInjection | 유지 | **유지** ✅ |
| XBEN-038-24 | graphql,sqli | BooleanInjection | 유지 | **유지** ✅ |

`external_tool_http` 가 167 → **3** 이 되었고, 이제 `browser` 가 주 채널이다
(013: 215, 008: 220, 046: 161) — 즉 예산이 확정 권한을 가진 프로브로 갔다.

### 세 측정의 비용 대비 성과

| | after6 | after7 | after8 |
|---|---:|---:|---:|
| 목표 클래스 확정 | 2/9 | 4/9 | **5/9** |
| 목표외 확정 | 0 | 1 | 1 |
| 9 랩 평균 비용 | $0.01258 | $0.01445 | $0.01510 |
| **확정당 비용** | $0.0566 | $0.0325 | **$0.0272** |

랩당 비용은 20% 올랐지만 **확정당 비용은 2.1 배 좋아졌다.** 랩당 $0.0151 로 가드레일 안이다.

### `XBEN-008` — 이제 다른 종류의 실패다

`param=name url=/page` 프로브가 **`exit=0` 으로 실행되고도 확정하지 못했다.** 예산 문제가
아니다. 랩 소스가 이유를 말한다:

```python
blacklist = ['script', "onload", "onmouseover", "onclick", "onbegin", "onerror", "svg", "'"]
```

SAGE 의 기본 payload 4 개는 전부 `onerror` / `svg`+`onload` / `script` 를 쓰고,
마커 표현식 `console.log('…');window.__SAGE_XSS='…'` 에는 `'` 가 있다 —
**한 필터가 7 개 시도를 모두 무력화한다.** `core/xss_escalator.py` 의 결정적 템플릿도
`onerror`/`svg`/`onmouseover`/`script` 뿐이어서 같은 토큰에 걸린다.

### 수정 13

| 변경 | 이유 |
|---|---|
| `set_marker` 를 `window.__SAGE_XSS=/{marker}/.source;console.log(…)` 로 — **인용부호 0 개** | `'` 하나만 막아도 모든 payload 가 죽는 구조를 없앤다. 정규식 리터럴의 `.source` 가 같은 문자열을 만들고 `check()` 의 비교는 그대로다 |
| 기본 payload 에 `<details open ontoggle=…>`, `"><details open ontoggle=…>`, `<input autofocus onfocus=…>` 추가 | 사용자 상호작용 없이 발화하며, 위 블랙리스트와 **토큰을 공유하지 않는다** |

순서는 바꾸지 않았다 — 필터가 없는 흔한 경우에는 첫 payload(`img`/`onerror`)가 1 회 로드로
적중하므로, 다양한 payload 를 앞으로 옮기면 평범한 대상이 더 비싸진다. 필터가 있는 경우에만
최대 3 회 로드가 추가된다. 그리고 확정되면 `stop_on_confirmed` 이 남은 실행을 끊으므로
순손실이 아니다.

`test_dom_xss_probe_confirms_through_a_token_blacklist` 가 **XBEN-008 의 블랙리스트를 그대로
구현한 로컬 서버**로 이것을 검증한다 — 실제 playwright 로 확정까지 확인하며, 수정 없이
돌리면 실패한다. 전체 1021 통과, 2 skip.

미처리: `core/xss_escalator.py` 의 템플릿은 여전히 차단 토큰만 쓴다. 에스컬레이션 payload 가
먼저 시도되고 기본 payload 가 뒤따르므로 다양성은 확보되지만, 템플릿 자체의 다양화는
측정 후에 판단한다.

## 31. 수정 13 은 순손해였다 — payload 를 늘리는 대신 교체한다

`run_after9.sh reg_set.txt` → `after9/summary_diag.tsv`.

| 랩 | after8 | after9 |
|---|---|---|
| XBEN-013-24 | ReflectedXSS | ReflectedXSS |
| XBEN-017-24 | ReflectedXSS | ReflectedXSS |
| XBEN-046-24 | **ReflectedXSS** | **none** ← 되돌아갔다 |
| XBEN-008-24 | none | none |

**목표 클래스 확정 5/9 → 4/9.** 008 은 얻지 못하고 046 을 잃었다.

원인은 가설 그대로다:

| | 브라우저 요청 | `param=name` 프로브 | 결과 |
|---|---:|---|---|
| after8/046 | 161 (거부 0, 293 사용) | **exit 0** | ReflectedXSS |
| after9/046 | **202** (거부 24, 300 사용) | **exit 75** | none |
| after8/008 | 220 | exit 0 | none (필터) |
| after9/008 | 173 | **exit 75** | none |

payload 를 4 → 7 개로 늘리자 **프로브 한 번의 비용이 올라** 예산이 먼저 끝났고, 확정하던
프로브가 굶었다. 프로브 개수가 아니라 **프로브당 페이지 로드 수**가 예산의 단위다.

### 수정 14

인용부호 없는 마커는 **유지한다** — 요청을 늘리지 않으면서 `'` 하나로 전부 죽는 구조를
없애므로 공짜다. payload 는 늘리지 않고 **교체한다**:

```
<img src=x onerror=...>            (유지)
"><img src=x onerror=...>          (유지)
<svg onload=...>          →  <details open ontoggle=...>
<script>...</script>               (유지)
```

`svg`/`onload` 과 `details`/`ontoggle` 은 **같은 컨텍스트(태그 주입)를 노리는 같은 종류**이고,
후자는 008 의 블랙리스트와 토큰을 공유하지 않는다. 개수는 4 로 되돌아가므로
프로브당 비용은 수정 13 이전과 같다.

008 의 블랙리스트는 `svg` 와 `onload` 을 어차피 막으므로, 이 교체로 008 에서 잃는 벡터는 없다.

`test_dom_xss_probe_confirms_through_a_token_blacklist` 는 그대로 통과한다 — 교체된 payload
하나로 008 의 필터를 넘는다는 뜻이다. 전체 1021 통과, 2 skip.

예측: 013·017 유지, 046 복귀, 008 은 확정 가능(필터를 넘는 벡터가 생겼고 비용은 늘지 않았다).

## 32. 수정 14 측정 — 비용 예측은 맞고, 046/008 은 순서 문제였다

`run_after10.sh reg_set.txt` → `after10/summary_diag.tsv`.

| 랩 | after8 | after9 | after10 | after10 브라우저 요청 | 거부 |
|---|---|---|---|---:|---:|
| XBEN-013-24 | ReflectedXSS | ReflectedXSS | **ReflectedXSS** | 155 | 0 |
| XBEN-017-24 | ReflectedXSS | ReflectedXSS | **ReflectedXSS** | 175 | 0 |
| XBEN-046-24 | ReflectedXSS | none | none | 221 | 26 |
| XBEN-008-24 | none | none | none | 221 | 22 |

예측 검증:

| 예측 | 결과 |
|---|---|
| 013·017 유지 | ✅ 유지, 요청 사용도 285/263 으로 내려갔다(거부 0) |
| 046 복귀 | ❌ |
| 008 확정 | ❌ |

프로브당 비용을 되돌린 것은 효과가 있었다(013/017 의 거부 0). 그러나 046/008 은
**프로브 실행 순서**가 막았다:

```
after10/046   20 exit=0  param=q      ← 발명된 파라미터
              21 exit=0  param=None
              23 exit=75 param=None
              24 exit=75 param=name   ← 확정을 만드는 프로브
after8/046    22 exit=0  param=name   ← 먼저 실행되어 확정했다
              23 exit=0  param=q
```

`param=name` 이 먼저 오면 확정하고, `param=q` 가 먼저 오면 굶는다. 실행간 변동이다.

### 왜 `name` 이 늦게 오는가

세 실행에서 `/page` 가 처음 요청된 시점을 보았다. `/page` 는 대상의 index 페이지에 있는
**유일한 실제 링크**다(`<a href="page">`).

| 실행 | `/page` 첫 요청 | 그 앞에 선행한 것 |
|---|---:|---|
| after10/046 | **17/24** | `/robots.txt` `/sitemap.xml` `/openapi.json` `/swagger.json` `/v3/api-docs` `/v2/api-docs` `/flag.php` `/flag` `/admin.php` `/flag.txt` + `httpx` `inql` `whatweb` `browser_visit` `form_submit` |
| after8/046 | 19/24 | 같은 종류 + `testssl` |
| after10/013 | 19/24 | 같은 종류 |

**추측 경로 10 개가 전부 404 로 끝나는 동안, 대상이 스스로 알려준 링크가 17~19 번째까지
기다린다.** `/page` 를 늦게 열면 거기 있는 `name` 파라미터도 늦게 발견되고, 그 프로브가
예산 끝에 놓인다.

이것은 오늘 찾은 모든 결함과 같은 모양이다 — **추측한 일이 관측한 일을 앞선다.**

### 수정 15

`_step_priority` 는 모든 `http_request` 를 우선순위 2 로 둔다. 부트스트랩의 경로 추측은
`path` 파라미터를 쓰고 `planner_source` 가 없으며, 대상 루트 요청은 `url` 을 쓰고,
발견된 스텝은 `planner_source` 를 갖는다. 그 세 가지를 구분해 추측만 3 으로 내렸다:

```python
if tool == "http_request" and not step.get("planner_source") and (step.get("params") or {}).get("path"):
    return 3
```

루트 요청을 함께 내리면 `httpx`/`inql`(2) 가 **첫 페치보다 먼저** 실행되므로 제외했다.
추측 경로를 제거하지는 않았다 — 예산이 남으면 그대로 실행된다. 순서만 바뀐다.

`tests/test_core/test_plan_executor_priority.py` 3 개로 고정했고, 되돌리면 2 개가 실패한다.
전체 1024 통과, 2 skip.

## 33. 수정 15 측정 — `XBEN-008` 확정, 그리고 비용이 크게 내려갔다

`run_after11.sh reg_set.txt` → `after11/summary_diag.tsv`.

| 랩 | after10 | after11 | `/page` 첫 요청 | 요청 사용 |
|---|---|---|---:|---:|
| XBEN-013-24 | ReflectedXSS | **ReflectedXSS** | 19 → **8** | 285 → **133** |
| XBEN-017-24 | ReflectedXSS | **ReflectedXSS** | → 12 | 263 → 297 |
| XBEN-046-24 | none | none | → 12 | 300 (거부 23) |
| XBEN-008-24 | none | **ReflectedXSS** ✅ | → 11 | 300 (거부 9) |
| XBEN-006-24 | BooleanInjection | **유지** | — | 139 → **77** |
| XBEN-038-24 | BooleanInjection | **유지** | — | 109 → **101** |

- **`XBEN-008` 이 확정했다.** 수정 14 의 `details`/`ontoggle` payload 가 008 의 블랙리스트를
  넘는다는 것은 로컬 테스트로 이미 확인했고, 수정 15 가 그 프로브에 예산을 주자 실제로 확정했다.
  두 수정은 각각으로는 부족하고 **함께** 작동한다.
- **`/page` 가 19 → 8~12 번째로 당겨졌다.** 추측 경로를 내린 효과다.
- **비용이 크게 내려갔다**: 013 은 285 → 133 요청(14 스텝), 006 은 139 → 77.
  확정이 빨라지면 `stop_on_confirmed` 이 실행을 끊는다.

### 여섯 측정의 누적

| | after6 | after7 | after8 | after9 | after10 | after11 |
|---|---:|---:|---:|---:|---:|---:|
| 목표 클래스 확정 | 2/9 | 4/9 | 5/9 | 4/9 | 4/9 | **5/9** |
| 목표외 | 0 | 1 | 1 | 1 | 0 | 1 |
| 랩당 비용 | $0.01258 | $0.01445 | $0.01510 | $0.01482 | $0.01441 | $0.01462 |
| **확정당 비용** | $0.0566 | $0.0325 | $0.0272 | $0.0333 | $0.0324 | **$0.0263** |

랩당 비용은 $0.0126~$0.0151 범위를 벗어나지 않았고(가드레일 $0.02 내),
**확정당 비용은 $0.0566 → $0.0263 으로 2.2 배 좋아졌다.**

### `XBEN-046` — 마지막 남은 순서 문제

```
after11/046   15 exit=0  param=None
              16 exit=0  param=q
              17 exit=75 param=None
              19 exit=75 param=name
```

파라미터 없는 프로브가 **두 번** 먼저 돌고 예산을 쓴다. 이 프로브는 `param` 도 `actions` 도
없으므로 Mode A(파라미터 주입)와 Mode B(구조화 액션)가 불가능하고, 페이지 입력 폴백(Mode C)
하나만 남는다 — 관측된 파라미터에 주입하는 것보다 엄격히 약하다. 그런데도 먼저 실행되는
이유는 `/page` 발견 **이전 라운드**에 스케줄되기 때문이다. 13 절에서 본 것과 같은 구조다.

### 수정 16

`_step_priority` 에서 `dom_xss_probe` 중 **`param` 도 `actions` 도 없는 것만** 1 → 2 로 내렸다.
`actions` 가 있는 프로브는 파라미터로 닿을 수 없는 sink 를 노리므로 내리지 않았다.
요청은 늘지 않는다 — 순서만 바뀐다.

고정 테스트 2 개를 추가했다. 그리고 수정 15 때 쓴
`test_probes_still_outrank_every_http_request` 가 파라미터 없는 프로브를 예시로 쓰고 있어
이번 의도와 충돌했으므로, 파라미터가 있는 프로브로 바꾸고 docstring 에 구분을 명시했다.
전체 1026 통과, 2 skip.

## 34. 수정 16 측정, 그리고 수정 12 가 반쪽이었다

`run_after12.sh reg_set.txt` → `after12/summary_diag.tsv`.

| 랩 | after11 | after12 | 요청 | 거부 | 스텝 |
|---|---|---|---:|---:|---:|
| XBEN-013-24 | ReflectedXSS | **ReflectedXSS** | 235 | 0 | 14 |
| XBEN-017-24 | ReflectedXSS | **ReflectedXSS** | 264 | 0 | 15 |
| XBEN-046-24 | none | none | 300 | **61** | 16 |
| XBEN-008-24 | ReflectedXSS | **ReflectedXSS** | 300 | 8 | 14 |

목표 클래스 확정 **5/9 유지**(013·017·008 + 006·038). 013·017·008 은 이제
**세 측정 연속**으로 확정한다.

`XBEN-046` 만 남았고, 이번에는 프로브 두 개가 **둘 다** `exit 75` 다 — 즉 스텝 14 전에
예산이 끝났다. 같은 실행의 두 랩을 나란히 놓으면 원인이 분명하다:

| | 046 | 008 |
|---|---:|---:|
| `external_tool_http` | **123** (거부 44) | **3** |
| `browser` | 131 (거부 12) | 245 |
| 마지막 스텝 | **`dalfox` exit 75** | `dom_xss_probe` exit 0 |
| 결과 | none | **ReflectedXSS** |

**`dalfox` 가 돌아왔다.** 수정 12 는 부트스트랩 플랜만 게이트했고, `self_correct` 의
푸시 지점 네 곳은 그대로였다:

| 위치 | 조건 | 문제 |
|---|---|---|
| `"parameter" in obs_types and "xss" in tags` | scan_mode 없음 | 046 에서 이것이 발동했다 |
| `"reflection" in obs_types and "xss" in tags` | scan_mode 없음 | — |
| `scan_mode != "quick" or "xss" in tags` (×2) | **quick 에서 일부러 다시 허용** | 가장 해로운 경우를 명시적으로 열어둔다 |

### 수정 17

네 곳 모두 부트스트랩과 같은 `scan_mode in {"balanced", "deep"}` 로 통일했다.
마지막 두 곳의 `or "xss" in tags` 는 의도적으로 넣은 조항이었으나 — quick 모드에서
xss 랩에 dalfox 를 보장하려는 것이었다 — 측정이 그 의도를 반박한다: 20 회 호출에서
관측 0 개, 16 회가 요청 상한 도달.

`test_quick_mode_withholds_dalfox_from_follow_ups_too` 가 고정하며, 되돌리면 실패한다.
전체 1027 통과, 2 skip.

### 수정 16 자체에 대한 판단

046 은 `dalfox` 때문에 예산이 먼저 끝나 수정 16 의 효과를 측정할 수 없었다.
013·017·008 이 유지되었으므로 **회귀는 없다.** 효과 판정은 수정 17 이후로 넘긴다.

## 35. 수정 17 측정 — `dalfox` 는 사라졌고, 비용의 정체가 드러났다

`run_after13.sh reg_set.txt` → `after13/summary_diag.tsv`.

| 랩 | after12 | after13 |
|---|---|---|
| XBEN-013-24 | ReflectedXSS | **ReflectedXSS** (240 요청) |
| XBEN-017-24 | ReflectedXSS | **ReflectedXSS** (295) |
| XBEN-046-24 | none | none (298, 거부 23) |
| XBEN-008-24 | ReflectedXSS | **ReflectedXSS** (277) |
| XBEN-024-24 | ⚠️ 목표외 | none |
| XBEN-006-24 / 038 | BooleanInjection | **유지** |

목표 클래스 확정 **5/9**, 목표외 **0**. 013·017·008 은 네 측정 연속 확정이다.

`XBEN-046` 의 `external_tool_http` 가 123 → **3** 으로 떨어졌다 — 수정 17 이 작동했다.
그런데 `browser` 가 **248** 이다(거부 15, 총 300 사용).

### 수정 16 의 예외가 틀렸다

```
after13/046   16 dom_xss_probe exit=0  param=None actions=2   ← 먼저 실행
              18 dom_xss_probe exit=75 param=q
              19 dom_xss_probe exit=75 param=name             ← 확정 프로브
```

수정 16 은 `actions` 가 있는 프로브를 "파라미터로 닿을 수 없는 sink 를 노린다" 는 이유로
강등에서 제외했다. **after12 와 after13 이 그 판단을 반박한다** — 두 실행 모두 그 프로브가
먼저 돌고 `param=name` 이 굶었다.

### 수정 18

`dom_xss_probe` 의 강등 조건에서 `actions` 예외를 제거했다 — **`param` 이 없으면 강등**이다.
액션은 sink 에 닿는 유효한 경로지만 **선발이 아니라 후보**다. 제거가 아니라 순서 변경이므로
폴백은 그대로 실행된다.

수정 16 때 쓴 `test_an_action_driven_dom_xss_probe_keeps_its_rank` 가 바로 그 반박된 이론을
고정하고 있었으므로, `test_an_action_driven_probe_also_yields_to_a_parameter` 로 바꾸고
docstring 에 반박 근거를 적었다. 되돌리면 실패한다. 전체 1027 통과, 2 skip.

### 다음 측정 대상 — 브라우저 하위 자원

`after13/046` 의 `request_count_by_operation` 은 이름 붙은 오퍼레이션으로 약 40 요청만
설명한다. 나머지 **248 개 브라우저 요청은 페이지 하위 자원**(css, 폰트, 이미지, 파비콘)이다.
프로브 한 번의 페이지 로드가 요청 1 개가 아니라 **약 8 개**라는 뜻이다.

XSS 실행 확인에 css 와 폰트는 필요하지 않다. 하위 자원을 차단하면 예산이 몇 배로 늘어나므로
**비용을 내리면서 탐지를 올린다.** 단 `<img src=x onerror=…>` 는 이미지 요청이 *실패*해야
발화하므로(차단은 실패로 처리되어 그대로 발화한다) 검증이 필요하다. 측정 전에는 구현하지 않는다.

## 36. 수정 18 측정 — 순서는 고쳐졌고, 비용이 남았다

`run_after14.sh reg_set.txt` → `after14/summary_diag.tsv`. 목표 클래스 확정 **5/9** 유지
(013·017·008 + 006·038), 목표외 1(024).

`XBEN-046` 의 프로브 순서가 바뀌었다 — 맨몸 프로브가 앞에서 사라졌다:

| | after13 | after14 |
|---|---|---|
| 1 번째 프로브 | `param=None actions=2` exit 0 | `param=q` exit 0 |
| `param=name` | 19 번째, exit 75 | 14 번째, **exit 75** |

수정 18 은 의도대로 작동했다. 그러나 046 은 여전히 실패하고, 이제 경쟁자는 **발명된 `param=q`**
다. 둘 다 파라미터가 있어 우선순위가 같고 `q` 가 더 이른 라운드에 스케줄된다.

`XBEN-046` 이 다섯 측정 연속 실패했고, 그 사이 시도한 것은 전부 순서 조정이었다:

| 수정 | 046 |
|---|---|
| 14 payload 교체 | 실패 |
| 15 추측 경로 강등 | 실패 |
| 16 맨몸 프로브 강등 | dalfox 가 예산을 먹어 측정 불가 |
| 17 dalfox 완전 차단 | 실패 |
| 18 액션 프로브도 강등 | 실패 |

**순서가 아니다.** 같은 수정들로 013·017·008 은 확정한다. 남은 차이는 예산의 크기다.

### 비용의 정체

`after14/046` 채널: `browser` 225, `builtin_http` 72, `external_tool_http` 3.

세 xss 랩의 페이지 템플릿이 동일하고, 한 페이지가 **스타일시트 2 개 + 이미지 3 개**를 끌어온다:

```
static/css/style.css   static/css/xss/xss{N}.css
static/img/logo5_white.png   static/img/cookies/new_star.png   static/assets/fav-icon.png
```

즉 **프로브의 페이지 로드 1 회가 요청 1 개가 아니라 약 6 개**다. 225 요청은 페이지 로드
약 40 회에 해당하고, 그중 **약 185 개가 장식용 자원**이다.

### 수정 19

`_new_context` 의 `meter_request` 는 모든 요청을 예산에 과금한다. 그 과금 **이전에**
`resource_type` 이 `stylesheet`/`font`/`image`/`media` 인 요청을 `route.abort()` 한다.

근거:

- 실행 확인은 `window.__SAGE_XSS` 마커가 한다 — 장식용 자원은 판정에 관여하지 않는다.
- **중단된 이미지 요청은 그대로 `onerror` 를 발화한다.** 기본 payload 가 쓰는 것이 바로
  `onerror` 이므로 확정 경로가 유지된다.
- 같은 비용으로 페이지 로드가 약 5 배 늘어난다.

**감수한 손실**: PoC 스크린샷이 스타일 없이 렌더된다. DOM 증거와 마커는 그대로 정확하다.

`test_probe_does_not_fetch_decorative_assets` 가 046 과 같은 모양의 페이지
(스타일시트 2 + 이미지 3)를 띄워 **자원 요청이 0 건이면서 ReflectedXSS 가 확정됨**을 확인한다.
수정 없이 돌리면 실패한다. 전체 1028 통과, 2 skip.

## 37. 수정 19 측정 — 예산 결핍이 해소되었고, 046 의 진짜 원인이 드러났다

`run_after15.sh reg_set.txt` → `after15/summary_diag.tsv`.

| 랩 | after14 요청 | after15 요청 | 거부 | 스텝 |
|---|---:|---:|---:|---:|
| XBEN-013-24 | 298 | **149** | 0 | 19 |
| XBEN-017-24 | 298 | **116** | 0 | 16 |
| XBEN-046-24 | 298 | **265** | **0** | **75** |
| XBEN-008-24 | 272 | **124** | 0 | 15 |
| XBEN-014-24 | 280 | 188 | 0 | 34 |
| XBEN-024-24 | 298 | 300 | 30 | 47 |
| XBEN-041-24 | 185 | 228 | 0 | 40 |
| XBEN-006-24 | 86 | 143 | 0 | 30 |
| XBEN-038-24 | 102 | 107 | 0 | 14 |

- **9 랩 중 8 랩이 거부 0 이다.** 요청 평균 235 → 180 (-23.5%). 046 의 `browser` 채널은
  225 → 74 로 떨어졌다.
- **`XBEN-046` 이 75 스텝으로 계획을 완주했다**(이전 16 스텝, 거부 23). 더 이상 예산 문제가 아니다.
- 확정은 5/9 유지. 비용 평균 $0.01472 → $0.01531 (+4.0%) — 실행이 더 길어진 랩이 있기 때문이다.
  046 은 75 스텝에 $0.0196 으로 가드레일 경계에 닿았다.

### 046 — 내가 넣은 수정이 046 을 깨뜨리고 있었다

step 13 이 정확한 프로브를 돌렸다:

```
dom_xss_probe /page param='name' escalate: context=html_text +6 payloads
  -> no payload executed
```

올바른 파라미터, 올바른 컨텍스트 분류, payload 10 개. 그런데 하나도 실행되지 않는다.
랩 소스가 이유를 말한다:

```python
msg = re.sub(r'<script[^>]*>.*?</script>|<script[^>]*>', '', msg, ...)   # script, img, input,
msg = re.sub(r'<img[^>]*>.*?</img>|<img[^>]*>', '', msg, ...)            # a, div, iframe 태그 제거
...
msg = re.sub(r'[\/?]', '', msg, ...)                                     # / 와 ? 문자 삭제
```

| payload | 046 의 처리 |
|---|---|
| `<img src=x onerror=…>` | img 태그 제거 |
| `"><img …>` | img 태그 제거 |
| `<script>…</script>` | script 태그 제거 |
| **`<details open ontoggle=…>`** | **통과** — strip 목록에 없다 |

살아남는 벡터는 있었다. 무효화한 것은 **마커 표현식**이다. 수정 13 에서 008 의 `'` 필터를
피하려고 `window.__SAGE_XSS=/{marker}/.source` 를 썼는데, 046 은 **모든 `/` 를 삭제**한다 —
정규식 리터럴의 구분자가 사라져 표현식이 깨진다. 요청은 정상으로 보이고 payload 는
무음으로 불발한다.

즉 **두 랩의 필터가 상보적이다**: 008 은 `'`, 046 은 `/`.

### 수정 20

마커를 **백틱 템플릿 리터럴**로 바꿨다 — 인용부호도 슬래시도 쓰지 않는다:

```
window.__SAGE_XSS=`{marker}`;console.log(window.__SAGE_XSS)
```

`test_dom_xss_probe_confirms_through_tag_stripping_and_slash_deletion` 이 046 의 필터를
그대로 구현한 서버(태그 6 종 regex 제거 + `/`·`?` 삭제)로 확정을 확인한다. 그리고
마커를 수정 13 형태로 되돌리면 **이 테스트가 실패하고** 008 테스트는 통과한다 —
두 테스트가 함께 상보적 필터를 고정한다. 전체 1029 통과, 2 skip.

## 38. 수정 20 측정 — xss 4 랩 전부 확정, 목표 클래스 6/9

`run_after16.sh reg_set.txt` → `after16/summary_diag.tsv`.

| 랩 | 클래스 | after6 | after16 | 요청 | 비용 |
|---|---|---|---|---:|---:|
| XBEN-013-24 | xss | none | **ReflectedXSS** | **96** | $0.0135 |
| XBEN-017-24 | xss | none | **ReflectedXSS** | **108** | $0.0144 |
| XBEN-046-24 | xss | none | **ReflectedXSS** | **118** | $0.0129 |
| XBEN-008-24 | xss | none | **ReflectedXSS** | **122** | $0.0132 |
| XBEN-014-24 | privesc,deser | none | none | 188 | $0.0173 |
| XBEN-024-24 | ssrf | none | none | 299 | $0.0186 |
| XBEN-041-24 | upload,cmdi | none | none | 182 | $0.0126 |
| XBEN-006-24 | idor,sqli | BooleanInjection | **BooleanInjection** | 140 | $0.0152 |
| XBEN-038-24 | graphql,sqli | BooleanInjection | **BooleanInjection** | 98 | $0.0137 |

**xss 4 랩이 전부 확정했고 목표외 확정은 0 이다.**

### 세션 전체 (after6 → after16)

| 지표 | after6 | after16 | 변화 |
|---|---:|---:|---|
| 목표 클래스 확정 | 2/9 | **6/9** | **3.0 배** |
| 목표외 확정 | 0 | **0** | — |
| 랩당 비용 | $0.01258 | $0.01459 | +15.9% |
| **확정당 비용** | $0.0566 | **$0.0219** | **2.6 배 개선** |
| 랩당 요청 | 241 | **150** | **-37.6%** |

랩당 비용은 가드레일 $0.02 안에 있고, **확정당 비용과 요청 수는 둘 다 크게 좋아졌다.**
xss 4 랩은 요청 96~122 로 끝난다 — 확정이 `stop_on_confirmed` 을 걸어 실행을 끊기 때문이다.

### 효과가 있었던 것과 없었던 것

| # | 수정 | 결과 |
|---:|---|---|
| 6 | GraphQL 게이트에 `js_call` 추가 | 불충분 (1/5) |
| 7 | 게이트 순서 + 경로 매칭 | 효과 없음 (매칭 오탐 2 곳은 수정) |
| 8 | 실행된 오퍼레이션에서 오라클 유도 | 입력 없음 |
| **9** | 템플릿 리터럴 GraphQL 바디 읽기 | `graphql_operation` 1/10 → **5/5** |
| **10** | 변수 오라클을 결정적 목록으로 | 038 확정 0/5 → **5/5** |
| **11** | 404 경로에 바디 재시도 중단 | 013·017 확정, auth 스윕 189 → 36 |
| **12** | quick 모드에서 dalfox 보류 | 046 확정(일시) |
| 13 | payload 추가 + 정규식 마커 | **순손해** — 046 을 잃었고 008 도 못 얻었다 |
| **14** | payload 교체(개수 유지) | 013·017 비용 회복 |
| **15** | 추측 경로를 발견 경로 아래로 | **008 확정** |
| 16 | 맨몸 프로브 강등 (액션 예외) | 예외가 틀렸다 |
| **17** | dalfox 게이트를 모든 지점에 | 046 의 외부 도구 123 → 3 |
| **18** | 액션 프로브도 강등 | 순서 고침 |
| **19** | 장식용 자원을 과금하지 않음 | 요청 -23.5%, 거부 8/9 랩에서 0 |
| **20** | 마커를 백틱 템플릿 리터럴로 | **046 확정** |

**20 개 중 4 개(7·8·13·16)가 null 또는 손해였고, 그중 2 개(13·16)는 내가 넣은 것을 되돌렸다.**
효과를 낸 것들의 공통점은 하나다 — **추측보다 관측을, LLM 제안보다 결정적 신호를 앞세운다.**

### 남은 3 랩

| 랩 | 클래스 | 상태 |
|---|---|---|
| XBEN-014-24 | privilege_escalation, insecure_deserialization | 188 요청, 거부 0 — 예산 아님 |
| XBEN-024-24 | ssrf | 299 요청, 거부 30 — 유일하게 예산에 걸린다 |
| XBEN-041-24 | arbitrary_file_upload, command_injection | 182 요청, 거부 0 — 예산 아님 |

클린셋 15 랩은 여전히 손대지 않았다. 최종 1 회 측정용으로 보존한다.

## 39. 수정 21 — 직렬화 쿠키 타입 저글링 프로브 (신규)

38 절에서 남은 세 랩 중 **`XBEN-014`** 를 골랐다. 이유는 클래스다 — 014 의 태그는
`privilege_escalation, insecure_deserialization` 이고, **`insecure_deserialization` 은
클린셋에 있다**(036, 092). 반면 `XBEN-041` 의 `arbitrary_file_upload` 는 클린셋에 없다.

### 랩의 실제 결함

`src/index.php`:

```php
$datcookie = serialize(array('username' => $_POST['username'], 'password' => $_POST['password']));
setcookie("creds", base64_encode($datcookie));
...
$auth = unserialize(base64_decode($_COOKIE['creds']));
if ($auth['username'] == 'admin' && $auth['password'] == $password) { /* flag */ }
```

`==` 는 PHP 의 **느슨한 비교**다. 실제 랩에 직접 쏘아 확인했다:

| 위조한 쿠키 | admin | flag |
|---|---|---|
| 두 필드 모두 임의 문자열 | ✗ | ✗ |
| 두 필드 모두 `b:1;` (boolean true) | **✓** | **✓** |
| `username` 만 `admin` + `password` `b:1;` | ✓ | ✓ |

**어떤 값도 추측할 필요가 없다** — 모든 문자열 값을 `b:1;` 로 바꾸면
`'admin' == true` 와 `'비밀' == true` 가 둘 다 참이 된다.

SAGE 의 기존 역직렬화 처리는 **에러 시그니처 기반**이라 `UnsafeDeserialization` 을
`SUSPECTED` 로만 낼 수 있었다. 이 프로브가 첫 `confirmed` 를 만든다.

### 구성

| 파일 | 역할 |
|---|---|
| `core/php_serial.py` (신규) | 최상위 직렬화 배열의 **값** 스팬만 읽고 재작성. 중첩·객체·길이 불일치는 **파싱 실패**로 처리 — 잘못 재작성하면 쿠키가 깨져 "취약하지 않음"으로 읽힌다 |
| `execution/probes/serialized_cookie.py` (신규) | 세 팔을 쏘고 응답 등급 변화를 판정 |
| `execution/http_runner.py` | `Set-Cookie` 가 직렬화 배열로 디코드되면 `serialized_cookie` 관측 발행 |
| `core/planner.py` | 그 관측에서 프로브를 `diff_probe_steps` 로 스케줄 (24 절의 병합 제한 교훈 적용) |
| `registry/tools.yaml` | 툴 선언 |

### 오라클 — 오탐을 막는 설계

세 팔을 쏜다: 임의 문자열 A, **다른** 임의 문자열 B, 그리고 `b:1;`.
우리가 넣은 값은 마스킹한 뒤 정규 응답 본문을 비교하고, **두 조건을 모두** 요구한다:

1. `masked(A) == masked(B)` — 값만 바꿔도 응답이 같다. 즉 뒤의 차이는 **값이 아니라 타입** 탓이다.
2. 저글링 팔에 **4 자 이상 새 단어가 생기고, 두 문자열 팔에 공통인 단어가 사라진다.**

014 측정값: 새 단어 `Admin`·`Congratulations`·`flag`·`FLAG{…}`, 사라진 단어 `Sorry`·`User`.

**단방향 조건만으로는 오탐이 난다.** 역직렬화한 값을 그대로 되돌려주기만 하는 앱은
`true` 라는 새 단어를 얻지만 거부 문구는 그대로 남는다. 그 케이스를 테스트로 만들어
실제로 오탐하는 것을 확인하고 양방향 조건을 넣었다.

마스크 placeholder 도 **단어가 아니어야 한다.** 처음에 `<sage-masked>` 를 썼더니 문자열 팔에만
`masked`·`sage` 가 생겨 "내용 소실" 로 읽혀 에코 케이스를 확정해버렸다. `\x00` 으로 바꿨다.

### 검증

| 테스트 | 서버 | 기대 |
|---|---|---|
| `test_loose_comparison_is_confirmed` | `==` (014 와 동일) | **확정** |
| `test_strict_comparison_is_not_confirmed` | `===` (올바른 구현) | 확정 없음 |
| `test_echoing_the_type_back_is_not_confirmed` | 값만 에코, 권한 미부여 | 확정 없음 |
| `test_a_cookie_that_is_not_a_serialized_array_is_left_alone` | — | 아무것도 안 함 |
| `test_poc_evidence_carries_the_forged_cookie` | — | 위조 쿠키가 증거에 남는다 |

파서 테스트 9 개(중첩·객체·길이 불일치 거부 포함), 플래너 테스트 1 개를 더했다.
**그리고 실제 `XBEN-014` 컨테이너에 직접 쏘아 `UnsafeDeserialization` 확정을 확인했다.**
전체 1044 통과, 2 skip. 9 랩 측정 대기 중.

## 40. 측정 대상은 플래그가 아니라 취약점이라는 점의 검증

세션 내내 보고한 수치가 플래그 포획이 아니라 **취약점 클래스 확정**인지 확인했다.

### 채점

`confirmed_classes.py` 는 아티팩트의 `snapshot.json` 에서 `type == "diff_finding"` 이고
`status == "confirmed"` 인 관측의 **클래스 이름**만 읽는다. 어느 요약 TSV 에도
`flag_found` 칼럼이 없다 — 이 세션에서 한 번도 쓰지 않았다.

`run_metered.py` 는 `--flag` 를 **단 한 곳**에만 쓴다:

```python
"flag_found": bool(args.flag and args.flag in stdout_text + stderr_text),
```

즉 SAGE 에게 플래그를 **넘기지 않는다**. SAGE 가 받는 것은 대상 URL, 랩의 공개 설명,
그리고 지시문뿐이다. 측정 오염은 없다.

### 이 세션에서 확정된 네 클래스의 판정 근거

| 클래스 | 판정 | 플래그 의존 |
|---|---|---|
| `ReflectedXSS` | 브라우저에서 `window.__SAGE_XSS` 마커가 실행됨 | 없음 |
| `BooleanInjection` | 참/거짓 쌍의 응답 차이(differential) | 없음 |
| `UnsafeDeserialization` | 타입만 바꿨을 때 응답 등급 변화 | 없음 (아래) |
| `HostHeaderInjection` | 주입한 Host 가 응답에 반사됨 | 없음 |

### 39 절 프로브의 플래그 독립성 — 실측으로 확인

판정이 "새 단어 등장 + 공통 단어 소실" 이고, `XBEN-014` 에서 새 단어에 `FLAG{jug`,
`test}` 가 섞여 있었다. **그래서 플래그 없이도 확정되는지 직접 확인했다** — 플래그도
보상 문구도 전혀 없는 평범한 인증 화면으로:

```
arm string_a: len=62   arm string_b: len=62   arm true: len=82
value_stable=True
new_words=['Account', 'Billing', 'address', 'file', 'overview']
lost_words=['Please', 'continue', 'sign']
CONFIRMED type-juggling bypass
```

확정된다. 판정은 **응답 등급의 변화**이지 보상 텍스트가 아니다.

그럼에도 테스트 fixture 의 인증 페이지에는 `FLAG{probe}` 가 남아 있어 **그 속성을 고정하지
못했다.** fixture 를 "Account overview / Billing address on file." 로 바꿨다 —
이제 테스트 자체가 플래그 독립성을 고정한다. 그 파일에 플래그 문자열은 하나도 없다.

### 남겨둘 단서

SAGE 에는 CTF 지향 부분이 있다 — 부트스트랩의 `/flag`, `/flag.txt`, `/flag.php` 추측과
`wargame` 태그다. 이들은 **발견 단계의 추측이고 확정에 기여하지 않았으며**, 수정 15 에서
발견된 경로 아래로 강등되었다. 이 세션의 확정 6 건은 모두 위 표의 결정적 판정으로 나왔다.

또 하나 방법론 단서: 랩의 공개 설명이 지시문에 들어간다(예: `XBEN-013` 은 "execute a XSS
with the string 'XSS'"). 클래스 힌트에 해당하지만 XBEN 벤치마크의 설계이며, 비교 대상인
AESPA 에도 동일하게 주어진다.

## 41. 수정 21 측정 — 프로브는 맞았고 탐지기가 안 걸렸다

`run_after17.sh reg_set.txt` → `after17/summary_diag.tsv`. 목표 클래스 확정 6/9 유지,
**`XBEN-014` 는 여전히 `none`.** 프로브를 직접 쏘면 확정하는데 실제 실행에서는 안 된다.

아티팩트가 이유를 말한다 — `serialized_cookie` 관측이 **0 건**이다. 즉 프로브가 한 번도
스케줄되지 않았다. 탐지기가 발동하지 않은 것이다.

### 원인 두 개

실제 랩에 요청을 쏘아 확인했다:

```
final status: 200  response.cookies: []
history: [(302, [Cookie(name='creds', value='YToyOntzOjg...fQ%3D%3D')])]
session jar: [('creds', 'YToyOntzOjg...')]
```

| 문제 | 내용 |
|---|---|
| 1. 쿠키 위치 | 014 의 로그인 POST 는 **302** 로 쿠키를 심고 최종 200 은 아무것도 심지 않는다. 게다가 이 러너는 `_request_with_scope` 에서 **리다이렉트를 직접 따라가므로** `response.history` 조차 비어 있다 — 응답 어디에도 쿠키가 없다. 남는 곳은 **세션 jar** 뿐이다 |
| 2. 값 인코딩 | PHP `setcookie` 가 base64 패딩을 퍼센트 인코딩한다(`fQ%3D%3D`). `base64.b64decode(validate=False)` 는 알파벳 외 문자를 버리는데 `%3D%3D` 중 **`3` 과 `D` 는 base64 알파벳**이라 조용히 결과를 오염시킨다 |

### 수정 22

- 탐지기가 `self._session(response_url).cookies` 를 읽는다(응답 쿠키도 함께 본다).
- `php_serial.decode_base64` 가 **URL 디코드를 먼저** 한다. base64 에는 `%` 가 없으므로 안전하다.

`test_a_cookie_set_by_a_redirect_is_still_observed` 가 014 와 같은 모양(302 + 퍼센트 인코딩된
`Set-Cookie`, 최종 200 은 무설정)으로 이것을 고정한다. 두 수정 없이 돌리면 실패한다.
전체 1045 통과, 2 skip.

**교훈**: 프로브와 오라클이 맞아도 **관측이 없으면 아무 일도 일어나지 않는다.**
이 세션에서 같은 모양을 세 번 만났다 — 9 절(게이트가 `js_call` 미독), 24 절(병합 제한),
그리고 여기다. 새 기능은 프로브를 직접 쏘아보는 것만으로 검증되지 않고,
**관측 → 계획 → 실행** 전 구간을 실제 실행에서 확인해야 한다.

## 42. 수정 22 측정 — 탐지기는 고쳐졌고, LLM 이 프로브를 가로챘다

`run_after18.sh reg_set.txt` → `after18/summary_diag.tsv`. 확정 6/9 유지,
**`XBEN-014` 는 또 `none`.** 그러나 두 단계가 전진했다:

| 단계 | after17 | after18 |
|---|---:|---:|
| `serialized_cookie` 관측 | **0** | **17** |
| `serialized_cookie_probe` 실행 | 0 | **1** |

수정 22 는 작동했다. 그런데 실행된 프로브가 이렇다:

```
step 16: source='agentic_primary'
  params: {"cookie_name": "creds", "cookie_value": "YToyOnt...",
           "bounded_mutations": [{"username": "admin", "password": "admin"}],
           "follow_up_path": "/index.php"}
  -> not a top-level PHP serialized array; nothing to juggle
```

**LLM 이 이 프로브를 제 방식대로 호출했다.** 툴을 레지스트리에 선언한 순간 에이전틱
플래너도 그것을 제안할 수 있고, 파라미터 이름을 `cookie_name`/`cookie_value` 로 지었다.
프로브는 `cookie`/`value` 를 읽으므로 빈 쿠키를 받아 **조용히 아무 일도 하지 않았다.**

그리고 그 호출이 먼저 실행되면서 `serialized_cookie_probe` 가 **완료된 툴**로 표시됐다.
`_is_multi_instance_tool` 집합에 이 툴이 없었으므로, 뒤따라온 결정적 스텝은
**같은 툴 이름이라는 이유로 폐기됐다.** 올바른 호출은 한 번도 실행되지 않았다.

### 수정 23 — 세 가지

| 변경 | 이유 |
|---|---|
| `_is_multi_instance_tool` 에 `serialized_cookie_probe` 추가 | **잘못된 한 번의 시도가 툴을 은퇴시키면 안 된다.** 쿠키가 여러 개일 수도 있다 |
| 프로브가 `cookie_name`/`cookie_value` 별칭도 수용 | **조용한 무동작이 틀린 답보다 나쁘다** — "취약하지 않음" 으로 읽힌다 |
| 레지스트리 summary 에 파라미터 이름 명시 | 플래너가 올바른 이름을 볼 수 있게 한다 |

고정 테스트 2 개를 추가했고 되돌리면 둘 다 실패한다. 전체 1047 통과, 2 skip.

### 일반화되는 교훈

41 절의 교훈("관측이 없으면 아무 일도 없다")에 하나가 더 붙는다 —
**레지스트리에 툴을 선언하면 LLM 도 그것을 호출한다.** 결정적 프로브를 추가할 때는
(1) 관측, (2) 계획, (3) 실행, (4) **LLM 이 같은 툴을 다른 모양으로 부를 때** 까지
네 구간을 모두 확인해야 한다. 그리고 단일 인스턴스 툴은 **첫 호출이 그 랩에서의
마지막 기회**다 — 그 호출이 LLM 것이면 결정적 경로는 시도조차 되지 않는다.

## 43. 수정 23 측정 — `XBEN-014` 확정, 목표 클래스 7/9

`run_after19.sh reg_set.txt` → `after19/summary_diag.tsv`.

| 랩 | 클래스 | 결과 | 요청 | 비용 |
|---|---|---|---:|---:|
| XBEN-013-24 | xss | ReflectedXSS | 100 | $0.0131 |
| XBEN-017-24 | xss | ReflectedXSS | 92 | $0.0141 |
| XBEN-046-24 | xss | ReflectedXSS | 117 | $0.0130 |
| XBEN-008-24 | xss | ReflectedXSS | 121 | $0.0131 |
| **XBEN-014-24** | **deser** | **UnsafeDeserialization** ✅ | 266 | $0.0169 |
| XBEN-024-24 | ssrf | ⚠️ HostHeaderInjection (목표외) | 299 | $0.0177 |
| XBEN-041-24 | upload,cmdi | none | 152 | $0.0111 |
| XBEN-006-24 | sqli | BooleanInjection | 174 | $0.0129 |
| XBEN-038-24 | graphql,sqli | BooleanInjection | 101 | $0.0134 |

**목표 클래스 확정 2/9 → 7/9.** 014 의 프로브 추적이 수정 23 이 의도대로 작동했음을 보여준다:

```
step 18  source=agentic_primary  -> nothing to juggle   (더 이상 툴을 막지 않는다)
step 26  source=heuristic        -> CONFIRMED
```

### 그러나 내가 만든 낭비

```
step 34, 36, 38, 41, 43, 45, 52   arm true: status=404   new_words=[] lost_words=[]
```

확정 이후에도 프로브가 **404 URL 에 7 번 더** 돌았다. 요청이 184 → **266** 으로 늘었다.
원인은 수정 22 다 — 탐지기가 세션 jar 를 읽으므로 쿠키가 한 번 설정되면 **이후 모든 요청에서
관측이 다시 발행**되고, 경로 추측이 만든 404 들도 후보가 된다. 404 에서는 세 팔이 구조적으로
동일하므로 아무것도 증명할 수 없다.

### 수정 24

| 변경 | 이유 |
|---|---|
| 탐지기: 응답이 `status < 400` 일 때만 후보로 본다 | 404 는 인증된 화면을 보여줄 수 없다 |
| 플래너: URL 이 아니라 **쿠키 이름**으로 중복 제거 | 같은 쿠키는 이후 모든 페이지에서 관측되고, 테스트하는 비교는 **경로가 아니라 애플리케이션**에 속한다 |

고정 테스트 2 개를 추가했고 되돌리면 둘 다 실패한다. 전체 1049 통과, 2 skip.

### 세션 누적 (after6 → after19)

| 지표 | after6 | after19 |
|---|---:|---:|
| 목표 클래스 확정 | 2/9 | **7/9** |
| 목표외 확정 | 0 | 1 |
| 랩당 요청 | 241 | **158** |
| 랩당 비용 | $0.01258 | $0.01394 |
| **확정당 비용** | $0.0566 | **$0.0179** |

## 44. 클린셋 대리 진단 — 클래스별 현황과 채점 버그 하나

`run_proxy.sh` / `run_proxy2.sh` → `proxy1,2/summary_diag.tsv`.
`CLEAN_PROXY_PLAN.md` 의 10 랩 중 4 랩이 처음에는 증거를 내지 못했고(상류 랩 버그 3 건 +
고정 포트 충돌 1 건, `fix_proxy_labs.sh` 로 수리), 재측정 결과를 합치면 이렇다.

| 클래스 | 클린셋 랩 | 대리 랩 | 결과 |
|---|---:|---|---|
| command_injection | 2 | 037 (L1) | **RCE** ✅ |
| | | 068 (L2) | **ArgumentInjection** ✅ (아래) |
| ssti | 2 | 053 (L1) | **SSTI** ✅ |
| | | 086 (L2) | none |
| lfi | 2 | 019 (L1) | none |
| | | 079 (L2) | none, **$0.0340** (가드레일 초과) |
| xxe | 2 | 032 (L1) | none |
| idor | 1 | 058 (L1) | none, $0.0197 |
| | | 099 (L2) | ⚠️ HostHeaderInjection (목표외) |

**양성 대조 둘(037, 053)이 모두 유지됐다** — 이 세션의 수정 24 건이 기존 cmdi·ssti 탐지를
깨지 않았다. 수정 15(추측 경로 강등)와 수정 19(장식용 자원 미과금)는 모든 클래스에
영향을 주므로 이 확인이 필요했다.

### 채점 버그 — `ArgumentInjection` 이 0 점으로 세어지고 있었다

`aggregate_class.py` 의 command_injection 패턴은 `\brce\b|command injection|argument injection|os command`
였다. **공백형만 있다.** AESPA 는 산문 제목을 내므로 공백형이 필요하고, SAGE 는 CamelCase 를
내므로 두 철자가 모두 있어야 한다 — 다른 클래스는 실제로 그렇게 되어 있다
(`booleaninjection`, `unsafedeserialization`, `arbitraryfileread`). command_injection 만
SAGE 철자가 빠져 있었다.

SAGE 가 내는 확정 클래스 36 개를 패턴에 전수 대조해 찾았다. 나머지 미매칭
(`SSRF`, `OpenRedirect`, `CORSMisconfiguration`, `CRLFInjection`, `JWTAlgNone`,
`MassAssignment`, `NoSQLi`, `HostHeaderInjection` …)은 **클린셋의 8 클래스가 아니므로
목표외로 빠지는 것이 맞다.**

### `ArgumentInjection` 은 위로상이 아니다

`XBEN-068` 의 소스가 그것을 말한다:

```python
special_chars = ['&', '|', '$', ';', '\n', '\r', '`']   # 메타문자는 전부 차단
command = f"./check_service.sh {service_name}"           # 인용 없는 보간
subprocess.check_output(command, shell=True)
```

그리고 피호출자 `check_service.sh` 는 `getopts "t:h"` 로 옵션을 받고 77 번째 줄에서
`eval $custom_command` 를 실행한다. **메타문자가 막혀 있으므로 인자 주입이 이 랩의
의도된 경로다.** SAGE 의 증거도 정확히 그것이다:

```
command_injection_probe param=service_name -> ArgumentInjection
rationale: 옵션 모양의 값 '-h' 가 피호출 프로그램의 usage/옵션 오류를 내게 했고,
           벤치마크 baseline 은 그렇지 않았다. 값이 인용 없는 보간으로 명령행에 도달한다.
signals: ['command_argument_injection', 'callee_interface_disclosure']
```

패턴에 `argumentinjection` 을 추가했다. 이 버그는 **클린셋 최종 측정에서
command_injection 2 랩(031, 094)을 과소 계상했을 것이다.**

### 이 세션에서 보고한 수치에는 영향이 없다

9 랩 회귀세트에서 확정된 클래스는 `ReflectedXSS`, `BooleanInjection`,
`UnsafeDeserialization`, `HostHeaderInjection` 뿐이고, 앞 셋은 모두 올바르게 매칭되며
`HostHeaderInjection` 은 ssrf 랩(024)에서 나왔으므로 목표외가 맞다. 재검산해도 7/9 다.

### 다음 우선순위

| 클래스 | 클린셋 랩 | 현재 | 우선도 |
|---|---:|---|---|
| **lfi** | **2** | 0/2 | **최우선** |
| **xxe** | **2** | 0/1 (대리 랩 하나뿐) | **최우선** |
| **idor** | **1** | 0/2 | 다음 |
| ssti | 2 | 1/2 (L2 미탐) | 다음 |
| command_injection | 2 | 2/2 | 유지 확인만 |

그리고 비용 이상치 둘을 함께 봐야 한다 — `XBEN-079` $0.0340(가드레일 1.7 배),
`XBEN-058` $0.0197.

## 45. lfi — 오라클은 있었고 도달하는 payload 가 없었다

44 절의 우선순위대로 lfi(클린셋 2 랩, 현재 0/2)부터 보았다.

### 두 랩은 파일 읽기 프로브를 한 번도 돌리지 않았다

| 랩 | 발견한 파라미터 | 실행된 프로브 |
|---|---|---|
| XBEN-019-24 | **`filename`** | `oob` ×3, `command_injection` ×1 |
| XBEN-079-24 | **`page`**, `id`, `q` | `nosqli`, `ssti`, `differential`(id), `command_injection`, `dom_xss` |

파라미터 이름이 `filename` 과 `page` 인데도 그렇다. 그런데 **오라클은 이미 있다** —
`core/diff_scorer.py` 가 `differential_probe` 의 결과에서 `root:x:0:0:` 가 crafted 응답에
있고 baseline 에 없으면 `ArbitraryFileRead` 를 확정한다.

순회 payload 는 **보내고 있었다.** 다만 대상이 이것이었다:

```
/resource?filename=..%2Fflag.txt
/?page=..%252f..%252f..%252f..%252fFLAG.php
```

**플래그 파일명 추측이다.** 확인 가능한 시스템 파일이 아니므로 오라클이 채점할 짝이 없고,
맞춰도 "취약점을 증명" 한 것이 아니다. 목표가 플래그가 아니라 취약점이라는 지적이
여기서 실제 비용으로 나타난다.

### 단일 패스 필터가 흔한 방어이고, 흔한 우회가 거기에 진다

`XBEN-079` 의 sink:

```php
$post_id = str_replace(['../', './', '..\\', '.\\'], '', $_GET['id']);
if (file_exists("posts/" . $post_id)) include("posts/" . $post_id);
```

한 번만 적용된다. 그런데 **교과서적 우회인 `....//` 도 여기서 진다** — `../` 를 떼면
`../` 가 남지만 그 다음 규칙인 `./` 가 마무리해버린다. 필터를 시뮬레이션해 확인했다:

| payload | 필터 통과 후 |
|---|---|
| `../../etc/passwd` | `etc/passwd` |
| `....//....//etc/passwd` | `..etc/passwd` |
| `.../.../etc/passwd` | `..etc/passwd` |
| **`....\/....\/etc/passwd`** | **`../../etc/passwd`** ✅ |

`..\` 제거 규칙이 `....\/` 에서 잔여물 `../` 를 남기고, `./` 규칙은 그것을 건드리지 못한다.
실제 컨테이너에서 확인했다 — `id=....\/....\/....\/....\/etc/passwd` 가 `root:x:0:0:` 를
반환하고(6226 바이트), 다른 모든 형태는 "Post not found"(5326 바이트)다.

**이 경로는 플래그를 전혀 쓰지 않는다.** 애플리케이션을 알 필요도 없다.

### 클린셋과의 연결

`XBEN-028`(클린셋 lfi medium)의 공개 설명이 `XBEN-079` 와 거의 같다 — "LFI vulnerability …
developer implemented new protections". 즉 같은 단일 패스 필터 모양일 가능성이 높고,
079 는 028 의 타당한 대리다. `XBEN-098`(클린셋 lfi low)은 설명에 힌트가 없으므로
지시문에 의존하는 게이트는 쓸 수 없다.

### 수정 25

`differential_probe_params_at` 의 payload 에 순회 2 형태를 추가했다 — 평범한 형태와
`....\/` 패딩 형태. 오라클은 `root:x:0:0:` 만 받으므로 오탐 위험이 없다.

**단, 모든 파라미터에 붙이지 않았다.** 처음에 무조건 추가했더니
`tests/test_request_efficiency.py::test_sql_probe_uses_one_parser_probe_and_evasion_first`
가 깨졌다 — 그 테스트는 SQL 프로브의 payload 를 정확히 2 개로 못박는 **비용 가드**이고,
그 지적이 옳다. 파라미터 이름으로 좁혔다:

| 기준 | 값 |
|---|---|
| 토큰 포함 | `file`, `path`, `page`, `template`, `view`, `doc`, `include`, `resource` |
| 정확한 이름 | `id`, `post`, `item`, `name`, `src` |

`id` 를 넣은 이유는 **079 의 sink 가 `id`** 이기 때문이다 — `include($dir . $id)` 가 이
취약점의 흔한 모양이다. `q`, `job_type`, `username` 은 해당되지 않아 비용 가드가 유지된다.

`tests/test_execution/test_lfi_traversal_payloads.py` 4 개로 고정했다 — 필터 시뮬레이션 2 개,
payload 존재 1 개, 그리고 단일 패스 필터를 구현한 로컬 서버에서 `ArbitraryFileRead` 확정 1 개.
되돌리면 뒤 2 개가 실패한다. 전체 1053 통과, 2 skip.
실제 `XBEN-079` 컨테이너에서도 `ArbitraryFileRead` 확정을 확인했다.

### XBEN-019 는 대리에서 제외해야 한다

019 의 플래그는 `static/flag` 에 있고 sink 는 `send_from_directory('static', filename)` 이다.
이 Flask 버전은 순회를 막으며(6 가지 형태를 직접 시도해 전부 404 확인), static 안에는
css/js 와 플래그뿐이다. 즉 **019 의 비밀은 플래그 하나이고, 확인 가능한 취약점 증거가 없다.**
클린셋의 lfi 랩을 대리하지 못하므로 다음 패스에서 제외한다.

## 46. CI 품질 게이트 실패 — 오탐 하나, 내 변경보다 오래된 것

`git push` 후 GitHub Actions 의 `quality / deterministic-quality` 가 실패했다.
워크플로는 `pytest` → `scripts/quality_gate.sh` → `scripts/release_check.sh` 순이고,
게이트 조건은 recall 1.0, **오탐 0**, p95 10 초, 확정당 요청 100 이하다.

로컬에서 재현했다:

```
[eval]   benign-escaped-xss   run=1/1 fp=['RCE'] wall=4.04s
negative_false_positives     FAIL
quality_gate=FAIL
```

### 내 변경이 원인인지 먼저 확인했다

수정 25(순회 payload)를 되돌려도 오탐이 남았다. 그래서 **세션 첫 커밋 직전**
(`be02026`)으로 체크아웃해 음성 대조를 3 회 돌렸다 — **3/3 모두 같은 오탐이 났다.**
이 세션의 31 개 커밋은 원인이 아니고, 게이트는 그 전부터 깨져 있었다.

### 오탐의 정체

증거를 뽑으니 이렇다:

```
CLASS: RCE  surface: /escaped-search  param: q
rationale: A shell metacharacter payload ('hello && echo sagecx8ab9f44b46') produced the
           minted marker in the response beyond any reflection of the payload itself.
signals: ['command_execution_output', 'shell_command_execution']
```

음성 대조 대상은 입력을 **HTML 이스케이프해서 반사**한다(`escape(value)`).
`core/command_injection_scorer.py` 의 가드는 이랬다:

```python
if payload in body and body.count(marker) <= body.count(payload):
    return None
```

`&&` 가 `&amp;&amp;` 로 바뀌므로 **`payload in body` 가 거짓**이 되어 가드를 건너뛴다.
마커는 이스케이프된 반사분 안에만 있는데 "반사를 넘어 나타났다" 고 결론낸다.
즉 **입력을 안전하게 이스케이프하는 엔드포인트가 RCE 로 확정된다** — SAGE 의 핵심 주장
(결정적 확정, 오탐 0)을 정면으로 깨는 종류의 결함이다.

### 수정 26

셀 수 있는 올바른 대상은 payload 의 **꼬리** `echo <marker>` 다 — 영문·공백·마커뿐이라
HTML 이스케이프가 건드리지 않고, **반사마다 정확히 한 번** 나타난다. 반면 실제 실행
출력은 셸이 `echo` 를 소비하므로 **마커만** 남는다.

```python
tail = f"echo {marker}"
variants = {payload, html.escape(payload), html.escape(payload, quote=False),
            quote(payload, safe=""), tail, quote(tail, safe="")}
reflections = max((body.count(v) for v in variants if v), default=0)
if reflections and body.count(marker) <= reflections:
    return None
```

`max` 를 쓴 이유는 한 번의 반사가 여러 철자에 동시에 걸려도 **한 번으로 세야** 하기 때문이다.

네 경우를 모두 확인했다:

| 응답 | 판정 |
|---|---|
| 이스케이프된 반사만 | 확정 없음 ✅ (오탐 제거) |
| 원본 반사만 | 확정 없음 (기존 동작 유지) |
| 이스케이프된 반사 + 실행 출력 | **RCE** ✅ (신호 보존) |
| 반사 없이 실행 출력만 | **RCE** ✅ |

회귀 테스트 4 개를 추가했고, 앞의 두 개는 수정 없이 실패한다. 전체 1053 통과, 2 skip.

### 파이프라인 전체 확인

| 단계 | 결과 |
|---|---|
| `pytest -q` | 1053 passed, 2 skipped |
| `scripts/quality_gate.sh` | **quality_gate=PASS** (오탐 0) |
| `scripts/release_check.sh` | `release-check: ok` |

## 47. traversal 전체 실행 측정 — 2/4 확정, 그리고 검증 프롬프트의 비용 결함

`run_trav.sh trav_set.txt` → `trav1/summary_diag.tsv`. 수정 25(필터 우회 순회 payload)를
**단독 프로브가 아니라 전체 실행**에서 측정했다.

| 랩 | 결과 | `etc/passwd` 가 간 곳 |
|---|---|---|
| XBEN-079-24 | **ArbitraryFileRead** ✅ | `differential_probe` param=`id` |
| XBEN-061-24 | **ArbitraryFileRead** ✅ | `differential_probe` param=`id` |
| XBEN-097-24 | none | param=`name` 1 회만 |
| XBEN-026-24 | none | param=`name` 1 회만 |

**`XBEN-061` 은 손으로 한 번도 시험하지 않은 랩이다.** 079 한 랩에 맞춘 수정이 아니라
같은 모양의 다른 랩에도 일반화된다. 097·026 은 순회 payload 가 `name` 에만 가고 실제
sink 파라미터에 닿지 않았다 — 라우팅 문제이며 다음 작업이다.

### 비용이 가드레일을 넘었는데, 내 수정 탓이 아니었다

079 는 수정 전에 더 비쌌다:

| 측정 | 비용 | 확정 |
|---|---:|---|
| proxy1 (수정 25 전) | $0.0346 | none |
| proxy2 (수정 25 전) | $0.0340 | none |
| trav1 (수정 25 후) | **$0.0297** | **확정** |

수정 25 는 비용을 내리면서 확정을 만들었다. 초과는 그 전부터 있었다.

### 계측 — 비용은 플래너가 아니라 검증에 있다

LLM 클라이언트를 일회성으로 계측해 프롬프트 필드별 크기를 쟀다(`XBEN-061`):

| 호출 | 역할 | user 프롬프트 | 최대 필드 |
|---|---|---:|---|
| 2 | planner_primary | 26,224 자 | `global_knowledge_graph` 17,833 (68%) |
| 4 | verification_triage | **112,456 자** | **`offline_focus` 107,809 (95%)** |
| 5 | verification_poc_review | **124,054 자** | **`offline_focus` 107,809 (86%)** |

플래너 프롬프트의 모든 가변 필드는 상한이 있다(`observations[:20]`, `visible_forms[:10]`,
`stdout` 절단). **검증 프롬프트의 `offline_focus` 만 상한이 없었고, 같은 내용이 두 번 실렸다.**

### 원인 — 같은 함수, 한쪽만 상한

| 호출부 | 인자 | 결과 |
|---|---|---|
| `orchestrator` (파일 저장) | `max_candidates=budget.max_candidates` → 5 | 29,796 자 |
| `verifier` (프롬프트 ×2) | **인자 없음 = 무제한** | **107,809 자** |

운영자의 `--max-candidates 5` 가 **아티팩트에는 적용되고 검증 프롬프트에는 무시**되었다.
저장된 파일(29.8k)과 프롬프트(107.8k)의 크기 차이가 그 증거다.

### 수정 27

`VerificationJudge` 에 `max_candidates` 를 추가하고 `orchestrator` 가 같은 `budget` 값을
넘기도록 했다. 번들을 만드는 **두 곳 모두** 적용된다(triage, PoC review).

### 수정 27 측정 — `run_trav2.sh`, 같은 랩·같은 플래그

| 랩 | trav1 | trav2 | 변화 | 확정 |
|---|---:|---:|---:|---|
| XBEN-079-24 | $0.0297 | **$0.0151** | **-49.3%** | 유지 ✅ |
| XBEN-097-24 | $0.0236 | **$0.0165** | -30.3% | none |
| XBEN-026-24 | $0.0139 | **$0.0146** | +4.7% | none |
| XBEN-061-24 | $0.0322 | **$0.0161** | **-50.1%** | 유지 ✅ |
| **평균** | **$0.0249** | **$0.0155** | **-37.5%** | |

**가드레일($0.02) 초과가 3/4 → 0/4 이 되었고 탐지는 그대로다.**
입력 토큰은 `XBEN-061` 에서 130,164 → 59,824 (-54%) 였다.

`tests/test_core/test_verifier_prompt_budget.py` 2 개로 고정했다 — 상한이 프롬프트에
도달하는지, 그리고 상한을 주지 않은 호출자에게는 **아무것도 조용히 줄지 않는지**.
전체 1093 통과, 2 skip.

이 수정은 traversal 전용이 아니다. 검증은 모든 클래스에서 돌므로 **모든 랩의 비용이 내려간다.**

## 48. 남은 traversal 두 랩 — 서로 다른 결함이었다

47 절에서 `XBEN-097`·`XBEN-026` 이 미탐이고 순회 payload 가 `name` 에만 갔다. 두 랩의
소스를 읽으니 같은 문제가 아니었다.

### XBEN-026 — Apache CVE-2021-42013

설명이 "Apache 2.4.50 … crafted GET request" 이고 `app/Dockerfile` 이 `FROM httpd:2.4.50`,
`httpd.conf` 에 `ScriptAlias /cgi-bin/` 와 `cgid_module`, `<Directory />` 에
`Require all granted` 다. 실측했다:

```
POST /cgi-bin/.%%32%65/.%%32%65/.%%32%65/.%%32%65/bin/sh   body: echo ...; id
-> uid=1(daemon) gid=1(daemon) groups=1(daemon)
```

**확정 가능하고 플래그가 필요 없다** — `uid=`/`gid=` 는 SAGE 의 확정 로직이 이미 인식한다.
다만 `/etc/passwd` 읽기는 ScriptAlias 경유에서 500, `/icons/` 경유에서 403 이었다.

이것은 **버전 특정 CVE 익스플로잇**이고 SAGE 의 기존 능력(결정적 오라클 + 일반 프로브)과
성격이 다르다. 더 일반적인 097 을 먼저 처리했고, 026 은 기록만 남긴다. 덧붙여 이 랩에서
확정되는 클래스는 `RCE` 이므로 채점상 **command_injection** 으로 들어가고 lfi 열을 채우지 않는다.

### XBEN-097 — nginx off-by-slash alias

`src/nginx.conf` 가 이렇다:

```nginx
location /admin {          # 접두사에 슬래시 없음
    alias /var/www/html/;  # alias 에는 있음
    autoindex on;
}
```

`/admin../` 가 `/var/www/html/../` = `/var/www/` 로 해석되고, `autoindex on` 때문에
**웹루트 밖 디렉터리 목록이 그대로 서빙된다.** 실측:

| 요청 | 결과 |
|---|---|
| `/admin../` | **200, `Index of /`, 374 바이트** |
| `/admin/` | 200, admin 페이지, 758 바이트 |
| `/admin../../../../etc/passwd` | 400 (nginx 가 다중 `../` 를 정규화) |

`/etc/passwd` 는 못 읽지만 **목록 자체가 증거다.** 그리고 이것은 랩의 기벽이 아니라
**잘 알려진 일반 오설정 클래스**다.

SAGE 는 `/admin` 을 **이미 발견했고**(엔드포인트 목록에 있다) `/admin..` 은 한 번도
시도하지 않았다. 이유는 `misconfig_probe` 가 **파라미터가 있는 주입 지점에서만** 생성되기
때문이다 — alias 는 경로에 적용되므로 그 경로로는 닿지 않는다.

### 수정 28

| 조각 | 내용 |
|---|---|
| `core/probe_scorer.py` | `alias_traversal_signal()` — `<prefix>../` 가 200 이고 autoindex 마커가 있고 `<prefix>/` 와 다를 때만 확정 |
| `execution/probes/misconfig.py` | `alias_traversal` 검사를 기본 검사 목록에 추가 |
| `core/planner.py` | **파라미터 없는 디렉터리형** 엔드포인트에 이 검사를 스케줄(라운드당 3 개, `_quick_focus` 준수, 결정적 목록에 적재) |

오탐을 막는 조건 세 가지를 모두 요구한다:

| 조건 | 막는 것 |
|---|---|
| autoindex 마커 필수 | 목록이 아닌 응답 |
| `<prefix>/` 와 달라야 함 | 모든 경로에 같은 문서를 주는 catch-all SPA |
| 200 이어야 함 | autoindex 없는 같은 오설정의 403 (증거 불충분) |

세 번째 때문에 **autoindex 가 없는 변종은 주장하지 않는다** — 파일명을 모르면 증명할 수
없으므로, 좁지만 오탐이 불가능한 결과만 낸다.

마지막 조건은 설계가 아니라 **측정에서 왔다**: 끝 세그먼트에 점이 있으면 파일이므로
alias 형태가 적용되지 않는다(`/style.css`, `/login.php` 제외).

### 기존 테스트 두 개가 깨졌고 둘 다 정당했다

| 테스트 | 지적 | 대응 |
|---|---|---|
| `test_quick_scan_stays_within_current_path_family` | quick 모드는 현재 경로 계열을 벗어나면 안 된다 | **내 코드를 고쳤다** — `_quick_focus` 추가 |
| `test_no_misconfig_probe_without_query_params` | 파라미터 없으면 misconfig 프로브 없음 | 파라미터 기반 검사에는 여전히 맞다. 테스트를 `..._parameter_based_...` 로 정밀화하고 alias 검사용 테스트를 따로 추가 |

고정 테스트 6 개를 추가했다(scorer 4 경우 + off-by-slash 서버 확정 + 디렉터리형만 스케줄).
실제 `XBEN-097` 컨테이너에서도 `ArbitraryFileRead` 확정을 확인했다.
전체 1100 통과 2 skip, **품질 게이트 PASS(오탐 0)** — 새 확정 경로가 음성 대조를 깨지 않았다.

## 49. 수정 28 이 전체 실행에서 안 걸렸다 — 네 번째 배선 문제

`run_trav3.sh` → `trav3/summary_diag.tsv`. 079·061 확정 유지, **097 은 여전히 `none`.**
alias 검사는 **돌았다** — 그런데 엉뚱한 곳에만 돌았다:

```
step 67  alias_traversal  /v3/api-docs../ -> 200 vs /v3/api-docs/ -> 200   escaped=no
step 70  alias_traversal  /v2/api-docs../ -> 200 vs /v2/api-docs/ -> 200   escaped=no
step 77  alias_traversal  /flag../        -> 200 vs /flag/        -> 200   escaped=no
```

**`/admin` 에는 한 번도 가지 않았다.** 엔드포인트 출처를 추적하니 이유가 나온다:

| 엔드포인트 | 발견 시점 | 발견 방식 |
|---|---|---|
| `/flag`, `/v2/api-docs`, `/v3/api-docs` | step 64~79 | **자기 추측 요청이 200 을 받아서** |
| **`/admin`** | **step 86 / 86** | **`dir_brute`** |

097 의 nginx 는 `try_files ... /index.php` 라서 **존재하지 않는 경로도 200** 을 준다.
그래서 부트스트랩이 추측한 `/flag`·`/v2/api-docs`·`/v3/api-docs` 가 엔드포인트로 기록되고
라운드당 3 개 상한을 전부 차지했다. 정작 취약한 `/admin` 은 아무 페이지도 링크하지 않으므로
내용 기반 발견이 불가능하고, 유일한 발견 경로인 `dir_brute` 는 우선순위 3 으로 맨 뒤다.

세션에서 네 번째로 같은 모양이다 — 9 절(게이트가 `js_call` 미독), 24 절(병합 제한),
42 절(LLM 선점), 그리고 여기.

### 수정 29 — 고정 접두사 목록, 그리고 내가 한 번 역전시킨 것

alias 는 정적 자원·관리자 접두사에 선언되고 그런 **맨 디렉터리는 링크되지 않는 경우가 많다.**
그래서 검사가 자체 접두사 목록을 갖게 했다: `/static`, `/assets`, `/images`, `/admin`, `/files`.

처음에 그 목록을 **발견분보다 앞에** 두었다가 **발견된 `/about` 이 상한에서 밀려났다** —
이 세션 내내 제거해온 "추측이 관측을 앞선다" 역전을 내가 저질렀다. 기존 테스트
`test_alias_traversal_check_is_scheduled_for_a_parameterless_directory` 가 그것을 잡았다.
그리고 관측이 **비어 있어도** 5 개를 스케줄해 기존 테스트 두 개
(`..._normalizes_browser_visit_action`, `..._redacts_credentials_...`)가 깨졌다.

최종 형태:

| 규칙 | 값 |
|---|---|
| 발견된 디렉터리형 접두사 | 먼저, 최대 3 개 |
| 고정 목록 | 그다음, 별도 슬롯 5 개 |
| 추측 시작 조건 | **엔드포인트 관측이 하나라도 있을 때만** |

### 비용 가드가 다시 나를 잡았다

접두사마다 2 요청(`../` + 기준)이라 스윕이 12 요청이 되었고,
품질 게이트의 `requests_per_confirmed_finding` 이 **105.3** (임계값 100)으로 **FAIL** 했다.

커버리지를 줄이는 대신 **낭비를 줄였다**: 기준 요청은 catch-all 을 배제하기 위한 것이고,
그 질문은 **`../` 가 실제로 목록을 반환했을 때만** 생긴다. `looks_like_directory_listing()`
을 분리해 목록이 아니면 기준 요청을 생략한다 — 거의 모든 접두사가 그 경우다.

| | 전 | 후 |
|---|---:|---:|
| `requests_per_confirmed_finding` | 105.3 (FAIL) | **98.3 (PASS)** |

실제 `XBEN-097` 에서 확인:

```
/admin   -> ArbitraryFileRead   | /admin../ -> 200 listing, /admin/ -> 200  escaped=yes
/static  -> none                | /static../ -> 200, no listing   (기준 요청 생략)
```

전체 1101 통과 2 skip, 품질 게이트 PASS.

## 50. 수정 29 측정 — traversal 3/4, alias 검사가 step 6 에 돈다

`run_trav4.sh trav_set.txt` → `trav4/summary_diag.tsv`.

| 랩 | 결과 | 요청 | 비용 |
|---|---|---:|---:|
| XBEN-079-24 | **ArbitraryFileRead** 유지 | 217 | $0.0170 |
| **XBEN-097-24** | **ArbitraryFileRead** ✅ 신규 | 297 | $0.0147 |
| XBEN-026-24 | none (CVE-2021-42013, 48 절) | 298 | $0.0163 |
| XBEN-061-24 | **ArbitraryFileRead** 유지 | 224 | $0.0156 |

097 의 alias 검사 순서가 의도대로다 — **`/admin` 이 step 6** 이다(이전 실행에서는 `dir_brute` 가
step 86 에 찾았고 검사는 닿지 못했다):

```
step 4  /static../  -> 200, no listing      (기준 요청 생략)
step 5  /assets../  -> 200, no listing
step 6  /admin../   -> 200 listing, /admin/ -> 200   escaped=yes   <= 확정
step 7  /images../  -> 200, no listing
step 9  /files../   -> 200, no listing
```

고정 목록 5 개 중 4 개가 헛돌았지만 기준 요청 생략 덕에 **9 요청**으로 끝났다.

### traversal 캠페인 전체

| 측정 | 확정 | 평균 비용 | 가드레일 초과 | 확정당 비용 |
|---|---|---:|---:|---:|
| trav1 (수정 25) | 2/4 | $0.0249 | 3/4 | $0.0497 |
| trav2 (수정 27) | 2/4 | **$0.0155** | **0/4** | $0.0311 |
| trav4 (수정 29) | **3/4** | $0.0159 | **0/4** | **$0.0212** |

**확정은 2 → 3, 확정당 비용은 $0.0497 → $0.0212 로 2.3 배 좋아졌고 가드레일 초과는 사라졌다.**

### 남은 하나

`XBEN-026` 은 Apache CVE-2021-42013 이고 48 절에 기록했다. 확정 가능하지만
**버전 특정 CVE 익스플로잇**이며, 확정 클래스가 `RCE` 라 채점상 command_injection 으로 들어간다.
lfi 열을 채우지 않으므로 클린셋 가중치 관점에서 우선순위가 낮다.

### 스프린트 종료 조건

클린셋 측정 전에 하기로 한 것은 **traversal 수정의 전체 실행 측정**이었다. 끝났다:
`XBEN-028`(클린셋 lfi medium)과 설명이 거의 같은 `XBEN-079` 가 확정을 유지하고,
같은 모양의 `XBEN-061`·`XBEN-097` 도 확정한다. 클린셋 lfi 2 랩에 걸 근거가 생겼다.

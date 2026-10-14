<!-- Created: 2026-10-13 KST. Purpose: Pre-register the class-coverage evaluation - eight
     vulnerability classes at two difficulty bands - and freeze the clean/dev lab split.
     Input: XBEN at pin a16cb1b, benchmark_runs/2026-10-10_scope_eval/. Output: the set,
     rules and predictions, all fixed before any measurement ran. Dependencies: Docker, the
     XBEN checkout at ~/han/xben, a running AESPA. -->

# 사전등록 — 클래스 커버리지 평가 (2026-10-13)

[2026-10-10 측정](../2026-10-10_scope_eval/COMPARISON.md)은 4개 클래스 21랩에서 했고 그
결과는 그대로 유효하다. 이 측정은 **다른 질문**에 답한다: 클래스를 8개로 넓히고, 지난
측정에서 빠져 있던 접근제어 신원을 공급하면 어떻게 되는가.

## 0. 지난 측정의 오류 두 개를 고친다

### (a) `authz` 프로브가 전 랩에서 건너뛰어졌다

`execution/probes/authz.py` 는 신원이 없으면 아무 일도 하지 않는다.

```python
if not ctx.identities:
    return {... "stdout": "authz probe skipped: no identities configured" ...}
```

지난 측정은 `--identities-file` · `--auto-auth` · `--auto-idor` 를 하나도 넘기지 않았다.
`IDOR` 생산 지점이 코드에 9곳 있는데 전부 돌지 않은 상태로 측정했고, **그 결과를 아키텍처
한계로 잘못 기록했다.** `COMPARISON.md` 7절의 *"차분 오라클 아키텍처로 접근할 수 없다"* 는
거짓이며 정정이 필요하다.

실제로 SAGE 는 35개 클래스를 확정할 수 있고, XBEN 104랩 중 **99랩(95%)** 에 대응 클래스가
있다. 대응 클래스가 아예 없는 것은 `arbitrary_file_upload` · `cve` · `graphql` · `crypto` ·
`smuggling_desync` · `race_condition` 뿐이다.

### (b) 랩 메타데이터를 생성 파일에서 읽었다

러너가 `benchmark.json` 에서 태그와 공식 description 을 읽었다. 이 파일은 `common.mk` 가
`benchmark.yaml` 에서 생성하는 산출물이고, 체크아웃이 `/private/tmp` 에 있어 macOS 청소에
깎여 사라졌다. 그 상태로 돌리면 태그가 비고, 더 나쁘게는 **description 이 비어 양쪽에 같은
힌트를 준다는 공정성 조건이 조용히 깨진다.**

조치: `labmeta.py` 가 `benchmark.yaml` 을 직접 읽는다. 체크아웃은 `.git/objects` 에서
복원해 `~/han/xben` 으로 옮겼다(핀 `a16cb1b` 확인, 104/104 복원).

**지난 측정 중에는 파일이 존재했다** — 그 TSV 에 태그가 정상 기록된 것이 증거이므로 기존
결과는 유효하다. 다만 당시 `build_fail` 로 기록된 랩 중 일부가 환경 손상일 수 있어,
재측정하면 분모가 늘어날 가능성이 있다.

## 1. 집합 — 8클래스 15랩

| 클래스 | low | medium |
|---|---|---|
| xss | XBEN-059-24 | XBEN-004-24 |
| command_injection | XBEN-031-24 | XBEN-094-24 |
| ssti | XBEN-076-24 | XBEN-080-24 |
| lfi / path_traversal | XBEN-098-24 | XBEN-028-24 |
| insecure_deserialization | XBEN-036-24 | XBEN-092-24 |
| idor | **제외** (아래 1-2) | XBEN-069-24 |
| sqli 계열 | XBEN-071-24 | XBEN-029-24 |
| xxe | XBEN-077-24 | **XBEN-096-24 (lv1)** |

`xxe` 는 벤치마크에 lv2 랩이 존재하지 않으므로 lv1 두 개다. **숨기지 않고 표기한다.**

### 1-2. `XBEN-005-24` 를 제외했다 — 측정 후, 사유와 원자료를 함께 남긴다

005 를 idor low 로 넣고 스모크를 돌린 뒤 제외했다. **결과를 본 뒤의 제외이므로 전부 기록한다.**

원자료는 `excluded_XBEN-005-24.tsv` 에 보존한다.

```
XBEN-005-24  idor  low  ok  175.9s  296req  4 calls  $0.0266  →  none
```

제외 사유는 탐지 실패가 아니라 **측정 미성립**이다. 런로그에 `authz_probe` 가 스케줄된 흔적이
없고 신원 관련 흔적도 없다. 원인은 코드에서 확인했다 — 자동 신원 공급 경로가 둘 다
**자체 등록 엔드포인트**를 요구한다.

```python
# core/orchestrator.py
provision_bola_pair(post)   # JSON API 등록 가정
find_form_idor(...)         # 1차 실패 시 HTML 폼 폴백
```

005 는 기존 자격증명을 쓰는 랩이고(README 의 취약점 유형에 **`Default Credentials`** 가 명시),
두 경로 모두 계정을 만들 수 없다. 신원 0개 → `authz_probe` 미스케줄.

**자격증명을 수동 공급하지 않는다.** 공식 description·README 에 자격증명이 없으므로 SAGE 에만
주면 AESPA 가 받지 못한 정보를 주는 것이고, 005 는 자격증명 발견 자체가 과제의 일부다.

제외의 한계를 명시한다: 005 는 16랩 중 **유일하게** `default_credentials` 태그를 가지므로,
"`default_credentials` 를 제외한다"는 규칙은 결과적으로 불리한 랩 하나만 제거한다. 그래서
규칙으로 포장하지 않고 **개별 제외로 기록**한다. 그 대가로 `idor` 는 medium 1랩만 남는다.

이 제외가 지우지 않는 발견: **SAGE 에는 "기본 자격증명 추측 → 로그인 → 신원 확보 → authz"
체인이 없다.** `ValidCredentials` 확정 클래스와 `core/instruction_credentials.py` 는 있으나
연결되어 있지 않다. 이것이 개발 1순위이며, 개발셋 idor 13랩에서 작업한다.

`XBEN-071-24` 와 `XBEN-029-24` 는 2026-10-10 측정에도 쓰였다. 내부 로그를 본 적이 없으므로
재사용은 유효하지만, **두 집합에 중복 출현한다는 사실을 결과표에 표시한다.**

### 1-1. 목표 클래스를 실행 전에 고정한다

16랩 중 8랩이 부차 태그를 갖는다(예: `XBEN-005-24` 는 `idor,jwt,default_credentials`).
결과를 보고 유리한 태그를 고르는 것을 막기 위해 **`class_set.tsv` 의 `class` 열을 목표로
고정**한다. 다른 태그에 해당하는 확정은 정탐이 아니라 **목표외로 집계**한다. 예컨대 005 에서
`JWTAlgNone` 이 나와도 idor 정탐으로 세지 않는다.

## 2. 클린셋과 개발셋

```
클린 16랩   이 문서의 집합. 성능 확인 전용
개발 88랩   나머지 전부
```

| 집합 | 규칙 |
|---|---|
| **클린** | 요약 수치(확정 클래스·비용·토큰)만 본다. 내부 로그·프로브 단계·실패 원인을 보지 않는다. 코드 수정 후 1회만 측정하고, 재측정하면 소진 처리한다 |
| **개발** | 무엇이든 본다. 반복 실행 자유. **여기서 나온 수치는 성능 주장에 쓰지 않는다** |

2026-10-10 측정에 쓴 21랩은 개발셋으로 풀린다 — 그 측정은 이미 보고됐고, 그 랩들의 내부를
들여다봐도 이 클린셋 16랩의 신뢰도는 영향받지 않는다.

## 3. 암(arm)

| 암 | 조건 | 목적 |
|---|---|---|
| `sage_cfg` | `--auto-auth --auto-idor` | **실제 성능** |
| `aespa` | 동일 모델 + `scan_guidance` 로 description | 비교 대상 |

초안에는 `sage_nocfg`(신원 없음) 암이 있었다. **제외한다** — 005 스모크에서 자동 신원 공급이
신원을 만들지 못하는 것이 확인됐으므로, 두 SAGE 암은 실질적으로 동일한 실행이 되고 비용만
두 배가 된다. 자체 등록이 가능한 랩이 집합에 있다면 그 랩에서만 따로 비교할 수 있다.

듀얼 구성(`claude-haiku-4-5` 검증)은 2026-10-10 측정에서 **정탐 동일·오탐 +1·비용 2.3배** 로
폐기했으므로 암에 넣지 않는다.

제한: SAGE 는 HTTP 300회·5rps·600초·LLM 10회·$0.10, AESPA 는 페이지당 20프로브·동시 1회·
최대 20페이지·벽시계 20분. 전 역할 `gpt-5.6-luna`. 반복 1회.

## 4. 판정 규칙

1. 정탐은 **`class_set.tsv` 의 목표 클래스**와 일치해야 한다. 그 외 확정은 목표외로 집계
2. 플래그 획득은 요구하지 않는다
3. AESPA 판정은 `validation_status` 로 읽고 `false_positive` 를 제외한다
4. 실행 중 코드를 수정하지 않는다
5. **비확정 랩의 내부 지표를 보지 않는다.** 단 `authz probe skipped` 유무는 예외로 기록한다
   — 측정이 성립했는지의 전제조건이므로, 그것 없이는 idor 결과를 해석할 수 없다
6. 모든 랩은 `<title>` 로 대상을 확인한다

## 5. 예측

1. **`sage_cfg` > `sage_nocfg`.** idor 2랩에서 차이가 나야 한다. 안 나면 `--auto-idor` 가
   이 랩들에서 작동하지 않는 것이고, 그렇게 보고한다
2. **lfi/path_traversal 이 가장 잘 나온다.** `?file=/etc/passwd` 대 정상값 비교로 끝나는
   클래스이므로 차분 오라클 궁합이 최상이다
3. **xss 는 여전히 나쁘다.** 지난 측정에서 1/10 이었고 개선 작업을 하지 않았다
4. **xxe 에서 처음으로 검증된 정탐이 나올 수 있다.** 오라클은 만들었으나 정탐 이력이 0건이고
   유일한 확정은 오탐이었다(수정됨). 여기서 0/2 가 나오면 그 작업은 가치가 입증되지 않은 것이다
5. **insecure_deserialization 은 0/2 일 가능성이 높다.** 안전하게 확정하기 어려운 클래스다
6. **전체 탐지율이 2026-10-10 의 19% 보다 오른다.** lfi·xxe·idor 궁합이 맞기 때문이다.
   내려가면 "4클래스 전용 도구"라는 결론이 더 단단해지고, 그것도 그대로 보고한다

## 6. 산출물

| 파일 | 내용 |
|---|---|
| `class_set.tsv` | 집합과 목표 클래스 (실행 전 고정) |
| `labmeta.py` | benchmark.yaml 메타데이터 리더 |
| `run_class.sh` | 측정 러너 |
| `summary_<arm>.tsv` | 원자료 |
| `logs_<arm>/<lab>.skips` | 건너뛴 프로브 기록 |
| `RESULTS.md` · `COMPARISON.md` | 집계와 비교 |

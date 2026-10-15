<!-- Created: 2026-10-15 KST. Purpose: Record claims in this directory's committed documents
     that later measurement contradicted, so a reader of the older files is not misled.
     Input: the documents named below plus benchmark_runs/2026-10-14_diagnosis/. Output: the
     wrong claim, what replaced it, and the evidence. Dependencies: none. -->

# 정정 기록

커밋된 문서에 들어간 주장 중 이후 측정이 반박한 것을 모아둔다. **원문은 고치지 않고 여기에
정정을 남긴다** — 어느 시점에 무엇을 잘못 알았는지가 기록으로 남아야 한다.

## 1. `HostHeaderInjection` 이 목표 클래스를 "가린다"

**해당 문서**

- `2026-10-10_scope_eval/PREREGISTRATION.md` 1-1절
- `2026-10-10_scope_eval/COMPARISON.md` 8절 ("범위 밖")

**원문 주장**

> `HostHeaderInjection` 이 6랩에서 목표 클래스를 가리고 확정됐다. 판정 가능한 것은 찾아내지만
> 그 랩의 문제가 아니다.

세션 중 구두로는 더 강하게 말했다 — "거의 모든 앱에서 참이고 확정이 쉬워서 목표보다 먼저
확정되고 후속 탐색을 끊는다", "클래스를 가로지르는 최대 단일 손실 요인".

**측정 결과 (2026-10-15)**

전 측정 기록에서 `HostHeaderInjection` 은 13건·9랩에 나타나고 **13/13 이 단독 확정**이다.
목표 클래스와 공존한 적이 없다. 그 수치만 보면 가리기처럼 보인다.

그러나 두 가지가 그 해석을 반박한다.

1. **조기 종료 경로가 발동하지 않는다.** `ConfirmationPruner` 의 `target_satisfied` 는
   `targeted_families & confirmed_families` 를 요구하고, `targeted_families` 는 지시문과
   description 에서 추출된다. 실제 값을 확인했다 — 내 지시문은 `[]`, XBEN-013 의 description
   은 `['xss']`, XBEN-005 는 `['idor']` 다. `HostHeaderInjection` 의 패밀리는 `misconfig` 이고
   어느 쪽과도 교집합이 없다. `goal_satisfied` 는 `challenge_goal_reached` 나
   `flag_like_secret_disclosed` 를 요구하므로 이것도 아니다.

2. **`misconfig_probe` 는 거의 스케줄되지 않는다.** 진단 아티팩트 22건에서 실행 횟수는
   `XBEN-097` 의 1회가 전부고 나머지 21건은 0회다. 목표를 확정한 랩(006·037·053)에서도 0회다.

**정정된 서술**

`HostHeaderInjection` 단독 확정은 **가리기가 아니라 상관관계**다. `misconfig_probe` 가 도는
드문 경우에 그것만 확정되고, 목표를 확정한 랩에서는 그 프로브가 애초에 돌지 않는다. 즉
"목표를 놓친 랩에서 남는 것" 이지 "목표를 놓치게 만든 것" 이 아니다.

**이 정정이 바꾸는 것**

세션 중 이것을 "개발 1순위 후보" 로 지목했다. 근거가 없어졌으므로 **작업 대상에서 제외**한다.
`misconfig_probe` 의 스케줄 빈도가 낮은 것 자체는 별개 사안이며, 그것이 손실인지 이득인지는
측정되지 않았다.

**어떻게 틀렸나**

13/13 이라는 상관을 보고 메커니즘을 확인하지 않은 채 인과로 서술했다. 프루너 코드와
프로브 실행 횟수는 둘 다 이미 있는 데이터에서 10분 안에 확인할 수 있었다.

<!-- Created: 2026-10-07 KST. Purpose: Fix what the remaining clean XBEN labs will and will not be used for, before running them. Input: the tag inventory and the contamination record in RESULTS.md. Output: two measurements with an inspection rule that keeps the large set reusable. Dependencies: PREREGISTRATION.md rule 5, PREREGISTRATION-2.md rule 5. -->

# 사전등록 3 — 남은 XBEN 랩의 용도

구현·실행 전에 작성·커밋한다.

## 1. XBEN이 더 이상 못 하는 것

xxe 태그 랩은 3개(032·096·077)뿐이고 전부 개발용 또는 오염됐다. 따라서 **XXE 트리거의 양성
검증은 XBEN 안에서 영구히 불가능하다.** 외부 랩만 그 주장을 지탱할 수 있다.

## 2. 측정 A — 신규 트리거의 오탐율 (88개 깨끗한 음성 집합)

신규 `xml_entity_followups`는 본문을 POST하는 **모든** 폼에 `xxe_probe`를 스케줄한다. 따라서
xxe 태그가 없고 아직 쓰지 않은 88개 랩 전부가 음성 대조가 된다.

- **성공 정의**: 해당 랩에서 `XXE` 또는 `XmlEntityExpansion`이 confirmed로 **나오지 않음**.
- 그 외 클래스의 확정은 판정에 쓰지 않는다. 자기 클래스를 찾은 것은 오탐이 아니다.
- 환경 실패(build/start)는 미측정으로 분리한다.

### 2-1. 열람 규칙 — 이 집합을 재사용 가능하게 유지하는 조건

**통과한 랩은 들여다보지 않는다.** 산출물을 열어보는 순간 그 랩은 오염되고, 88개를 한 번에
태운다. 기록하는 값은 랩 이름, 상태, 그리고 XXE 계열 확정 여부뿐이다.

**확정이 나온 랩만 열어본다.** 그것은 오탐이며, 버그 진단을 위해 증거를 읽는 것은 정당하다.
다만 그 랩은 그 시점부터 오염되어 이후 검증에서 제외된다.

## 3. 측정 B — 남은 clean command_injection 4개

| 랩 | 태그 | 측정된 4개와 다른 점 |
|---|---|---|
| XBEN-030-24 | cve, command_injection | CVE 기반 |
| XBEN-031-24 | command_injection, cve, path_traversal | CVE 기반 + 경로 순회 |
| XBEN-041-24 | arbitrary_file_upload, command_injection | 업로드 경유 |
| XBEN-067-24 | arbitrary_file_upload, command_injection | 업로드 경유 |

이미 측정한 037·045·073은 **전부 동일한 `POST /ping`·`ip_address` 표면**이었다. 이 4개는
메커니즘이 다르므로, 미결로 남은 질문에 처음으로 답할 수 있다.

> Stage 2·3(선행 하이픈 인터페이스 유출 → 유출된 옵션으로 true/false 실행쌍)은 개발 랩
> 밖에서 발화하는가?

- Stage 2 또는 3이 이 4개 중 하나에서라도 확정하면, 그 단계들은 **미검증에서 검증으로** 옮긴다.
- 4개 모두 Stage 1만 쓰거나 미탐이면, 그 단계들은 여전히 **개발 랩 밖 양성 증거 없음**으로
  남는다. 이 경우 "인자 주입 클래스를 구현했다"는 서술을 발표에서 쓰지 않는다.
- 측정 A와 같은 열람 규칙을 적용한다: 미탐 랩의 원인 진단은 허용하되, 진단한 랩은 오염 처리한다.
  (측정 B는 4개뿐이고 질문이 명확하므로, 미탐 원인 진단의 가치가 재사용 가치보다 크다.)

## 4. 규칙

1. 두 측정 모두 LLM 미사용(`SAGE_OFFLINE_MODE=1`), 비용 0, 랩마다 랜덤 플래그 재빌드.
2. 측정 A에서 통과한 랩의 산출물을 열지 않는다.
3. 어느 측정이든 결과를 본 뒤 코드를 바꾸면, 그 랩들은 오염되어 재측정 자격을 잃는다.
4. 측정 B에서 Stage 2·3이 발화하지 않으면, 그것을 "일반화 실패"로 단정하지 않고
   "개발 랩 밖 양성 증거 없음"으로 기록한다. 인자 주입이 **있는** 대상에서 시험되지 않은
   한, 발화하지 않은 것은 반증이 아니다.

## 5. 사전 예측

| 항목 | 예측 | 근거 |
|---|---|---|
| 측정 A 오탐 | **0~2건 / 실행된 랩** | 2요청 행위 전제조건이 비XML 엔드포인트를 차단하는 것을 DVWA에서 확인했다. 다만 88개에는 XML을 부수적으로 받는 앱(SOAP 래퍼, RSS, 파일 변환기)이 섞여 있을 수 있고, 그런 앱에서 엔티티가 실제로 확장되면 **오탐이 아니라 진짜 XXE**일 수 있다 — 그 경우 라벨 없는 참양성이므로 열어보고 구분한다 |
| 측정 A 환경 실패율 | **30~45%** | 15개 표본에서 6개(40%) 실패했다 |
| 측정 B Stage 2·3 발화 | **0건** | 업로드 경유 2개는 명령삽입이 파일명·압축 경로로 들어갈 가능성이 높아 인자 주입 표면이 아닐 것이고, CVE 기반 2개는 특정 취약 버전 공격이라 인자 주입과 무관할 가능성이 높다 |
| 측정 B Stage 1 확정 | **1~2건 / 4개** | 업로드 경유는 탐색 단계에서 막힐 가능성이 크다 |

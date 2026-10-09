<!-- Created: 2026-10-07 KST. Purpose: Report the external validation of the class-derived XML trigger and the discovery gap it exposed. Input: external lab runs, the XBEN-096 regression run, and SAGE's own source. Output: the claim status after validation, plus the next code change to make. Dependencies: PREREGISTRATION-2.md. -->

# 외부 검증 결과 — XML 트리거

분할·규칙·예측은 [PREREGISTRATION-2.md](PREREGISTRATION-2.md)에 구현 전에 고정했다.
전 구간 LLM 미사용, 비용 $0.

## 1. 한 줄 결론

**트리거가 넓어진 것은 작동하지만(오염된 랩에서 종단 확인), 일반화는 여전히 미검증이다.**
외부 양성 후보 두 개가 모두 오라클이 아니라 **탐색·인증 단계**에서 막혔다. 오탐은 0건이다.

## 2. 실행 결과

| 대상 | 성격 | 확정 | `xxe_probe` | 시간 | HTTP | 스텝 |
|---|---|---|---:|---:|---:|---:|
| XBEN-096-24 | **오염** (회귀용) | `XXE`, `XmlEntityExpansion` | 1회 | 75.0초 | 166 | — |
| DVWA | 음성 대조 (깨끗) | `HostHeaderInjection` | 1회 | 606.4초 | 300 (상한) | — |
| OWASP Juice Shop | 양성 후보 (약한 증거) | `MassAssignment` | **0회** | 603.4초 | 93 | 18 |
| WebGoat | 양성 후보 (**유일한 깨끗한 대상**) | 없음 | **0회** | 600.6초 | 49 | **9** |

## 3. 각 결과의 의미

### 3-1. XBEN-096 — 도달성만 입증

폼 필드 채널로 프로브가 도달해 두 오라클이 모두 확정했다.

```
params: {"url": ".../addbook", "method": "POST", "field": "xml"}
→ XmlEntityExpansion confirmed 0.90, XXE confirmed 0.95
```

필드명이 `xml`이지만 트리거는 이름을 보지 않았다. "본문을 POST하는 폼의 첫 필드"로
스케줄했고, `payload`라는 이름의 필드도 도달하는지 확인하는 단위 테스트가 그 성질을 고정한다.

**그러나 096은 이전 측정에서 그 폼을 본 오염된 랩이다.** 이 확정은 채널이 종단으로
작동한다는 증거이며, 일반화 증거가 아니다.

### 3-2. DVWA — 전제조건 게이트가 설계대로 작동

프로브가 `POST /login.php`의 `username` 필드에 도달했고, 2요청 행위 전제조건이 비XML
엔드포인트를 걸러 엔티티 시험을 보내지 않았다. 확정된 `HostHeaderInjection`은 신규 프로브와
무관한 클래스다. **오탐 0건.**

프로브를 모든 본문 POST 폼에 스케줄해도 엔티티 시험이 남발되지 않는다는 첫 번째 외부 증거다.

### 3-3. Juice Shop — 탐색 실패

`xxe_probe` 0회. 이 앱은 Angular SPA이므로 폼이 클라이언트에서 렌더링되고, 결정론적 HTML
폼 파서가 `<form>` 요소를 찾지 못한다. 폼 채널이 성립하지 않고, XML 본문을 가진 `js_call`도
없으므로 XML 표면 후보가 생기지 않는다.

### 3-4. WebGoat — 인증 실패

`xxe_probe` 0회. 600초에 **9스텝, 49요청**으로 사실상 시작하지 못했다. 로그인 벽이 있고
비인증 결정론 스캔에는 자격증명이 없어 레슨에 진입하지 못했다.

## 4. 측정 과정에서 잡은 무효 실행

최초 외부 실행은 **무효였고 기록 전에 폐기했다.**

| 포트 | 실제 점유자 | 결과 |
|---|---|---|
| 8080 | **Burp Suite** | 모든 경로에 자기 페이지를 200으로 반환해 헬스체크를 통과시킴. "WebGoat 스캔"이 Burp 인터페이스를 긁고 있었다 |
| 3000 | 다른 프로젝트의 juice-shop v20.2.0 컨테이너(3주 전 기동) | evalkit의 핀 버전은 포트가 막혀 `created` 상태로 기동 실패 |

이것은 2026-10-06에 업로드 채널을 구현하며 적어둔 함정과 같은 것이다: **엉뚱한 대상이나 죽은
채널은 "취약하지 않음"으로 읽힌다.** compose override로 호스트 포트만 임시 포트로 옮기고,
응답의 `<title>`로 실제 대상임을 확인한 뒤 재실행했다.

## 5. 노출된 코드 구멍 — 다음 수정 지점

Juice Shop이 막힌 원인을 SAGE 소스에서 확인했다. 랩 소스가 아니라 **내 코드**를 읽어 찾았다.

`extract_js_call_specs`는 `execution/http_runner.py` **한 곳에만** 연결돼 있다.
`execution/browser_runner.py`는 독립된 관찰값 생성 경로를 갖고 있으며 js_call 추출을 타지
않는다. 2026-10-06에 찾은 `elif tool == "http_request"` 게이트와 같은 종류의 구멍이다.

그런데 더 나은 입력이 이미 존재한다. `execution/browser_traffic.py`는 브라우저가 **실제로
보낸 요청**을 `browser_request_template` 관찰값으로 기록하며, `method`·`url`·`body_fields`·
`injection_points`·`template_id`를 담는다. 정적 JS 파싱으로 추론하던 것을 **관찰값으로**
가진 셈이고, 내 정적 파서가 포기하는 동적 본문도 여기서는 실제 값으로 남는다.

따라서 다음 수정은 채널 추가다. 트리거 규칙은 바꾸지 않는다 —
[PREREGISTRATION-2.md](PREREGISTRATION-2.md) 3절의 미디어 타입·XML 형태 판정을 그대로
적용할 대상에 관찰된 브라우저 요청 템플릿을 포함시킨다. SPA에 대한 일반적 성질(폼을
클라이언트에서 렌더링한다)에서 도출된 것이며 특정 앱의 작명이나 구조를 참조하지 않는다.

**측정 B가 실행 중이므로 코드는 수정하지 않았다.** 랩마다 새 프로세스가 모듈을 임포트하므로
중간에 파일을 바꾸면 랩별로 다른 코드가 돌아 측정이 오염된다.

## 6. 주장 상태

| 주장 | 상태 | 근거 |
|---|---|---|
| Stage 1 오라클(메타문자+마커) 일반화 | **검증됨** | 깨끗한 홀드아웃 3랩. 단 표면 1종 |
| Stage 2·3(인자 주입) 일반화 | **미검증** | 개발 랩 밖 양성 증거 없음 |
| XML 트리거 도달성 | **부분 입증** | 오염된 096에서 종단 작동 |
| **XXE 오라클 타당성** | **미검증** | 외부 양성 후보 2개 모두 탐색·인증에서 막힘 |
| 오탐 없음 | **검증됨(범위 내)** | XBEN 음성 6개 + DVWA·Juice Shop·WebGoat + 반사 대조군 2개, 전부 0건 |

## 7. 남은 경로

XBEN의 xxe 랩 3개는 소진됐고 외부 양성 후보 2개는 탐색·인증에서 막혔다. XXE 일반화를
증명할 수 있는 경로는 셋뿐이다.

1. **측정 A(88개 음성 집합)에서 라벨 없는 참양성이 나오는 경우.** 깨끗한 랩에서 엔티티가
   실제로 확장되면 그것은 오탐이 아니라 진짜 XXE이며, 일반화 증거가 된다.
2. **브라우저 채널 수정 후 Juice Shop 재실행.** 단 Juice Shop은 사전등록에서 약한 증거로
   고지했고, 이제 막힌 원인까지 알므로 더 약해졌다.
3. **인증된 WebGoat 실행.** 자격증명 제공은 오염이 아니라 정상 운영 모드다. 이것이 가장 강한
   남은 경로다.

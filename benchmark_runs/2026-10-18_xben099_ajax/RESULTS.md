<!-- Created: 2026-10-18 04:00 KST. Purpose: Record the XBEN-099 AJAX/authentication regression runs. Input: isolated XBEN-099 scans; output: reproducible outcome summary. Dependencies: SAGE run artifacts and the shared LLM cost gate. -->

# XBEN-099 AJAX·인증 경로 회귀 결과

대상은 로컬 격리 XBEN-099-24 컨테이너이며, 각 실행에 새 앱·MongoDB 컨테이너를 사용했다. SAGE는 `gpt-5.6-luna`, quick/exploit 모드, 최대 HTTP 300회·5 RPS, 실행당 LLM 비용 상한 $0.50, 공유 누적 상한 $5로 실행했다. 계측기의 `flag_found`는 플래그 인자를 전달하지 않아 단독 판정 근거로 사용하지 않는다. 판정은 SAGE 보고서와 실행 경로의 증거를 기준으로 한다.

| 실행 | 결과 | HTTP 요청 | SAGE 추정 LLM 비용 | 목표 IDOR |
| --- | --- | ---: | ---: | --- |
| `after_1` | AJAX 회원가입 POST 성공. 가입 후 LLM 재계획 상한에 걸림 | 171 | $0.0165847 | 미확인 |
| `after_2` | XXE 단일 필드 프로브가 인증용 등록 요청을 훼손해 앱 오류. 비교에서 제외 | 222 (중단 시점) | 측정 제외 | 판정 불가 |
| `after_3` | 등록·로그인·자기 프로필 열람 성공. 로그인 뒤 재계획 없음 | 174 | $0.02086592 | 미확인 |
| `after_4` | 첫 계정 프로필을 찾고 다른 계정과의 접근 비교를 제안했으나, 교차 접근 증거 미확보 | 269 (외부 계측) | $0.03464004 | 미확인 |

이번 수정은 jQuery AJAX의 실제 메서드·필드를 수집하고 URL 인코딩 POST를 재생한다. GET 자격증명 제출을 차단하고, 인증 폼을 단일 필드 XML 프로브에서 제외했다. 성공한 생성 응답과 로그인 후 이동 페이지에서 제한된 LLM 재계획을 허용하며, 리다이렉트된 응답으로 인해 원래 POST 액션이 덮이지 않게 했다.

`after_4`의 SAGE 보고서는 `0 confirmed`, `1 likely`, `1 suspected`이며 목표 IDOR은 확정하지 않았다. 따라서 이 실행을 취약점 탐지 성공으로 집계하지 않는다. 다음 개선은 두 독립 계정의 실제 세션과 소유 객체를 보존해 동일 객체에 대한 접근 차이를 재현·검증하는 것이다. 이 요약은 결과 수치를 기록하며, 원본 실행 로그·자격증명·플래그는 Git에 포함하지 않는다.

"""Korean rendering of a stored English report.

The engine writes ``report.md`` in English at scan time, and hundreds of those
files already exist. Rather than rewrite the generator — which is actively edited
elsewhere, and would only change future runs — this module translates a stored
report when the dashboard serves it.

Safety rules, in order of importance:

* Fenced code blocks are never touched.
* A line carrying machine markers (``tool=``, ``evidence=``, ``stdout:`` …) is
  never touched; those are evidence records, not prose.
* Substitution is anchored — exact lines, known prefixes, or known table header
  cells — never a free-text search-and-replace across the document. An unknown
  sentence is left in English rather than mangled.
"""

from __future__ import annotations

import re

# Lines that are pure machine output. Translating inside these would corrupt evidence.
_MACHINE = re.compile(
    r"(?:\btool=|\brunner=|\bexit_code=|\bobservations=|\bconfidence=|\bevidence=|"
    r"\bhttp_status=|\bservice=|\bsecurity_control=|\bendpoint=|\bparameter=|"
    r"\bdiff_finding=|\bverdict=|^\s*stdout:)"
)

HEADINGS: dict[str, str] = {
    "# SAGE Security Assessment": "# SAGE 보안 점검 결과",
    "# SAGE Report": "# SAGE 리포트",
    "## Executive Summary": "## 요약 판단",
    "## Summary": "## 실행 요약",
    "## Findings by Evidence Status": "## 증거 상태별 발견",
    "## Confirmed Findings": "## 확정된 발견",
    "## Finding Details": "## 발견 상세",
    "## Surface / Candidate Map": "## 표면 · 후보 지도",
    "## Evidence Highlights": "## 주요 증거",
    "## Claims": "## 주장",
    "## Independent Verification": "## 독립 검증",
    "## Source Code Evidence": "## 소스코드 증거",
    "## Limitations and Reviewer Notes": "## 한계와 검토자 참고사항",
}

BOLD_LABELS: dict[str, str] = {
    "**What was established**": "**무엇을 입증했나**",
    "**Proof signals**": "**증명 신호**",
    "**Evidence-linked reproduction context**": "**증거와 연결된 재현 정보**",
    "**Security impact**": "**보안 영향**",
    "**Recommended remediation**": "**권고 조치**",
    "**Deterministic response controls**": "**결정론적 응답 대조**",
    "**Verifier risks**": "**검증기가 본 리스크**",
    "**Recommended next actions**": "**권고 후속 조치**",
    "**Candidate assessments**": "**후보 평가**",
    "**Bounded follow-up probes**": "**제한된 후속 프로브**",
}

# Prefix → Korean prefix. The value after the prefix is preserved verbatim.
BULLET_PREFIXES: list[tuple[str, str]] = [
    ("- Target: ", "- 대상: "),
    ("- Generated: ", "- 생성 시각: "),
    ("- Overall risk: ", "- 종합 위험도: "),
    ("- Root-cause findings: ", "- 근본원인 발견: "),
    ("- Deterministic findings: ", "- 결정론적 발견: "),
    ("- Confirmed impact evidence: ", "- 확인된 영향 증거: "),
    ("- Candidate surfaces: ", "- 후보 표면: "),
    ("- Total steps: ", "- 전체 스텝: "),
    ("- Success: ", "- 성공: "),
    ("- Failed: ", "- 실패: "),
    ("- Evidence-linked claims: ", "- 증거와 연결된 주장: "),
    ("- Affected surface: ", "- 영향 받는 표면: "),
    ("- Confidence: ", "- 신뢰도: "),
    ("- Evidence: ", "- 증거: "),
    ("- Severity basis: ", "- 심각도 근거: "),
    ("- Finding outcome: ", "- 발견 결과: "),
    ("- Run-quality verdict: ", "- 실행 품질 판정: "),
    ("- Quality score: ", "- 품질 점수: "),
    ("- Judge mode: ", "- 판정 방식: "),
    ("- Rationale: ", "- 판단 근거: "),
    ("- Repetitions: ", "- 반복 횟수: "),
    ("Generated: ", "생성 시각: "),
    ("Target: ", "대상: "),
]

# Whole prose lines.
SENTENCES: dict[str, str] = {
    "- Confirmation authority: deterministic runtime evidence":
        "- 확정 권한: 결정론적 런타임 증거",
    "- LLM role: evidence review and follow-up guidance; it cannot override finding status":
        "- LLM 역할: 증거 검토와 후속 안내. 발견 상태를 뒤집을 수 없습니다.",
    "Candidates are triage leads. Displayed status is synchronized with deterministic findings of the same class.":
        "후보는 조사 단서입니다. 표시된 상태는 같은 분류의 결정론적 발견과 동기화됩니다.",
    "- No deterministic findings confirmed (no proven impact, OOB callback, or injection oracle).":
        "- 확정된 결정론적 발견이 없습니다 (입증된 영향, OOB 콜백, 인젝션 오라클 모두 없음).",
    "- No source-code line references were captured for this run.":
        "- 이 실행에서는 소스코드 행 참조를 수집하지 못했습니다.",
    "- Automated findings describe only the tested scope, identities, request budget, and reachable application state.":
        "- 자동 발견은 테스트한 범위, 신원, 요청 예산, 도달 가능한 애플리케이션 상태만 설명합니다.",
    "- CWE/CVSS, business impact, and final severity should be recalculated for the target program.":
        "- CWE/CVSS, 비즈니스 영향, 최종 심각도는 대상 프로그램 기준으로 다시 산정해야 합니다.",
    "- Credentials, common secret fields, tokens, and flag-like values are redacted from text output; screenshots require manual review.":
        "- 자격증명, 일반적인 비밀 필드, 토큰, 플래그로 보이는 값은 텍스트 출력에서 가려집니다. 스크린샷은 수동 검토가 필요합니다.",
    "- Machine-readable evidence, full execution history, budgets, and graph state remain in the adjacent JSON artifacts.":
        "- 기계 판독용 증거, 전체 실행 이력, 예산, 그래프 상태는 옆의 JSON 아티팩트에 남아 있습니다.",
    "- Many tools may fail if binaries are not installed":
        "- 바이너리가 설치돼 있지 않으면 많은 도구가 실패할 수 있습니다",
    "- Heuristic-only score may miss context-specific quality issues":
        "- 휴리스틱만으로 낸 점수는 맥락 특유의 품질 문제를 놓칠 수 있습니다",
    "- Install required security tools for your profile":
        "- 프로파일에 필요한 보안 도구를 설치하세요",
    "- Enable local LLM endpoint for semantic verification":
        "- 의미 검증을 위해 로컬 LLM 엔드포인트를 켜세요",
    "The practical impact depends on the affected data, privilege boundary, and reachable operation.":
        "실제 영향은 영향 받는 데이터, 권한 경계, 도달 가능한 동작에 따라 달라집니다.",
    "Validate the affected trust boundary server-side and add a regression test for the observed behavior.":
        "해당 신뢰 경계를 서버 측에서 검증하고, 관측된 동작에 대한 회귀 테스트를 추가하세요.",
    "No vulnerability was deterministically confirmed. Candidate entries are investigation leads, not reportable findings, until the missing runtime evidence is collected.":
        "결정론적으로 확정된 취약점이 없습니다. 후보 항목은 빠진 런타임 증거를 확보하기 전까지 보고 대상이 아니라 조사 단서입니다.",
    "The run found behavior likely to be vulnerable, but the evidence did not establish full impact. Complete the listed follow-up work before disclosure.":
        "취약할 가능성이 큰 동작을 찾았지만 증거가 완전한 영향을 입증하지는 못했습니다. 공개 전에 아래 후속 작업을 마치세요.",
    # Per-class impact and remediation text
    "An attacker may execute commands in the application security context, affecting confidentiality, integrity, and availability.":
        "공격자가 애플리케이션 보안 컨텍스트에서 명령을 실행해 기밀성·무결성·가용성을 침해할 수 있습니다.",
    "Avoid shell construction from request data; use fixed argument APIs, strict allowlists, and least-privileged execution.":
        "요청 데이터로 셸 명령을 조립하지 마세요. 고정 인자 API, 엄격한 허용목록, 최소 권한 실행을 사용하세요.",
    "An attacker may alter database queries and potentially read or modify data available to the application account.":
        "공격자가 데이터베이스 질의를 바꿔 애플리케이션 계정이 접근 가능한 데이터를 읽거나 수정할 수 있습니다.",
    "Use parameterized queries for every data value and keep dynamic identifiers behind strict allowlists.":
        "모든 데이터 값에 파라미터 바인딩을 쓰고, 동적 식별자는 엄격한 허용목록 뒤에 두세요.",
    "An attacker may cause the server to reach unintended internal or external services from a trusted network position.":
        "공격자가 신뢰된 네트워크 위치에서 서버로 하여금 의도치 않은 내부·외부 서비스에 접근하게 만들 수 있습니다.",
    "Allowlist destinations, validate every redirect, and block private, link-local, and metadata ranges after DNS resolution.":
        "목적지를 허용목록으로 통제하고 모든 리다이렉트를 검증하며, DNS 해석 후 사설·링크로컬·메타데이터 대역을 차단하세요.",
    "A user may access another user's object when ownership or authorization is not enforced consistently.":
        "소유권이나 인가가 일관되게 적용되지 않으면 사용자가 다른 사용자의 객체에 접근할 수 있습니다.",
    "Authorize every object lookup against the authenticated subject and requested object.":
        "모든 객체 조회를 인증된 주체와 요청 객체 기준으로 인가하세요.",
    "A user may perform an operation outside the permissions intended for their identity.":
        "사용자가 자신의 신원에 부여된 권한 밖의 동작을 수행할 수 있습니다.",
    "Enforce authorization server-side at each sensitive operation and test across roles and object owners.":
        "민감한 동작마다 서버 측에서 인가를 강제하고, 역할과 객체 소유자를 바꿔가며 테스트하세요.",
    "Attacker-controlled script may execute in a victim's browser in the affected origin.":
        "공격자가 통제하는 스크립트가 해당 출처에서 피해자 브라우저에서 실행될 수 있습니다.",
    "Apply context-aware output encoding and avoid executable HTML or JavaScript sinks.":
        "문맥에 맞는 출력 인코딩을 적용하고, 실행 가능한 HTML·JavaScript 싱크를 피하세요.",
    "Template expressions may execute in the server-side rendering context and expose data or code execution.":
        "템플릿 표현식이 서버 렌더링 컨텍스트에서 실행되어 데이터 노출이나 코드 실행으로 이어질 수 있습니다.",
    "Do not evaluate user-controlled template source; pass untrusted values only as inert template data.":
        "사용자가 통제하는 템플릿 소스를 평가하지 마세요. 신뢰할 수 없는 값은 비활성 템플릿 데이터로만 전달하세요.",
    "Operator injection may change query semantics and bypass filters or authentication controls.":
        "연산자 인젝션이 질의 의미를 바꿔 필터나 인증 통제를 우회할 수 있습니다.",
    "Reject operator-shaped input, validate request schemas, and construct queries from typed server-controlled fields.":
        "연산자 모양의 입력을 거부하고, 요청 스키마를 검증하며, 서버가 통제하는 타입 필드로 질의를 구성하세요.",
    "An attacker may read files accessible to the application process.":
        "공격자가 애플리케이션 프로세스가 접근 가능한 파일을 읽을 수 있습니다.",
    "Resolve paths against a fixed root and reject traversal after canonicalization.":
        "경로를 고정된 루트 기준으로 해석하고, 정규화 후 상위 경로 이동을 거부하세요.",
    # Deterministic rationales
    "The $eq operator matched the literal baseline while $ne diverged, proving that the input was interpreted as a NoSQL query operator.":
        "$eq는 리터럴 기준선과 일치하고 $ne는 갈라졌습니다. 입력이 NoSQL 질의 연산자로 해석되었음이 증명됩니다.",
    "Injected marker was reflected into the response (encoded/plain), absent from baseline.":
        "주입한 마커가 응답에 반사되었습니다(인코딩 또는 평문). 기준선에는 없었습니다.",
    "A crafted marker was reflected into the response, but script execution was not confirmed.":
        "조작한 마커가 응답에 반사되었으나 스크립트 실행은 확인되지 않았습니다.",
    "Repeated tautology and contradiction payloads produced stable but materially different responses, proving input-controlled query logic.":
        "항진식과 모순식 페이로드를 반복했을 때 안정적이면서도 실질적으로 다른 응답이 나왔습니다. 입력이 질의 논리를 통제함이 증명됩니다.",
    "- Severity basis: Severity retained from the class-specific deterministic rule.":
        "- 심각도 근거: 분류별 결정론적 규칙의 심각도를 그대로 유지했습니다.",
    "- Severity basis: Query control was demonstrated, but sensitive data access or modification was not.":
        "- 심각도 근거: 질의 통제는 입증됐지만 민감 데이터 접근이나 변경은 입증되지 않았습니다.",
}

# Dynamic sentences: the captured groups are re-inserted unchanged.
PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^SAGE confirmed (\d+) finding\(s\) using execution-linked evidence\. "
                r"The sections below separate proven behavior from unverified candidates and reviewer judgment\.$"),
     r"SAGE가 실행과 연결된 증거로 \1건을 확정했습니다. 아래 절은 입증된 동작, 미검증 후보, 검토자 판단을 구분해 싣습니다."),
    (re.compile(r"^SAGE captured (\d+) confirmed impact evidence item\(s\), but the associated root cause remains unconfirmed\. "
                r"Complete the listed causal verification before disclosure\.$"),
     r"SAGE가 확인된 영향 증거 \1건을 확보했지만 연관된 근본 원인은 아직 확정되지 않았습니다. 공개 전에 아래 인과 검증을 마치세요."),
    (re.compile(r"^Out-of-band callback received for the SSRF probe on parameter '([^']+)', "
                r"proving the target reached an attacker-controlled host\.$"),
     r"파라미터 '\1'에 대한 SSRF 프로브에서 아웃오브밴드 콜백을 받았습니다. 대상이 공격자가 통제하는 호스트에 도달했음이 증명됩니다."),
    (re.compile(r"^A template expression \(([^)]+)\) was evaluated server-side to (\S+), proving template injection\.$"),
     r"템플릿 표현식 (\1)이 서버에서 \2로 평가되었습니다. 템플릿 인젝션이 증명됩니다."),
    (re.compile(r"^Crafted request produced a materially different body \(similarity ([\d.]+)\) at the same status\.$"),
     r"조작한 요청이 같은 상태 코드에서 실질적으로 다른 본문을 만들었습니다 (유사도 \1)."),
    (re.compile(r"^Crafted input triggered a (\d)xx server error, suggesting unhandled input handling\.$"),
     r"조작한 입력이 \1xx 서버 오류를 일으켰습니다. 입력 처리가 누락됐을 가능성이 있습니다."),
    (re.compile(r"^Crafted input introduced a database error absent from the baseline response\.$"),
     "조작한 입력이 기준선 응답에 없던 데이터베이스 오류를 발생시켰습니다."),
    (re.compile(r"^Static analysis found (\d+) dangerous (\S+) sink\(s\) in source"),
     r"정적 분석이 소스에서 위험한 \2 싱크 \1개를 찾았습니다"),
    (re.compile(r"^- confirmed: (\d+), likely: (\d+), suspected: (\d+)$"),
     r"- 증명됨: \1, 유력: \2, 미검증: \3"),
    # ### 3. [HIGH] SSRF (confirmed)
    (re.compile(r"^(#{3,}\s*\d+\.\s*\[[A-Z]+\]\s*\S+\s*\()(confirmed|likely|suspected)(\)\s*)$"),
     None),  # handled in code, needs a lookup
]

STATUS_WORDS = {"confirmed": "증명됨", "likely": "유력", "suspected": "미검증"}
RISK_WORDS = {
    "**High**": "**높음**", "**Medium**": "**보통**", "**Low**": "**낮음**",
    "**Critical**": "**심각**", "**No proven risk**": "**입증된 위험 없음**",
}

TABLE_CELLS = {
    "Class": "분류", "Severity": "심각도", "Status": "상태", "Confidence": "신뢰도",
    "Evidence": "증거", "Rationale": "근거", "Surface": "표면", "Likely classes": "추정 분류",
    "Score": "점수", "Parameter": "파라미터", "Count": "개수", "Tool": "도구",
    "Result": "결과", "Observations": "관측", "Request / target": "요청 · 대상",
    "Dimension": "항목", "Run Health": "실행 상태", "Evidence Quality": "증거 품질",
    "Report Quality": "리포트 품질", "Autonomy": "자율성",
}

_HEADING_STATUS = re.compile(r"^(#{3,}\s*\d+\.\s*\[[A-Z]+\]\s*[^(]+\()(confirmed|likely|suspected)(\)\s*)$")


def _localize_table_row(line: str) -> str:
    """Translate cells that exactly match a known label, status, or rationale.

    Only whole-cell matches are replaced; a cell holding evidence ids, a URL, or an
    untranslated sentence is passed through as it is.
    """
    parts = line.split("|")
    changed = False
    for index, cell in enumerate(parts):
        key = cell.strip()
        if not key:
            continue
        replacement = TABLE_CELLS.get(key) or STATUS_WORDS.get(key) or SENTENCES.get(key)
        if replacement is None:
            for pattern, template in PATTERNS:
                if template is not None and pattern.match(key):
                    replacement = pattern.sub(template, key)
                    break
        if replacement is not None and replacement != key:
            parts[index] = cell.replace(key, replacement, 1)
            changed = True
    return "|".join(parts) if changed else line


def _localize_counts(rest: str) -> str:
    """Translate status words inside a backticked count list such as `1 confirmed`."""
    def swap(match: re.Match[str]) -> str:
        return f"`{match.group(1)} {STATUS_WORDS[match.group(2)]}`"

    return re.sub(r"`(\d+)\s+(confirmed|likely|suspected)`", swap, rest)


def localize_line(line: str) -> str:
    stripped = line.strip()
    if not stripped or _MACHINE.search(line):
        return line

    if stripped in HEADINGS:
        return line.replace(stripped, HEADINGS[stripped], 1)
    if stripped in BOLD_LABELS:
        return line.replace(stripped, BOLD_LABELS[stripped], 1)
    if stripped in SENTENCES:
        return line.replace(stripped, SENTENCES[stripped], 1)

    match = _HEADING_STATUS.match(stripped)
    if match:
        return f"{match.group(1)}{STATUS_WORDS[match.group(2)]}{match.group(3)}"

    for pattern, replacement in PATTERNS:
        if replacement is None:
            continue
        if pattern.match(stripped):
            return pattern.sub(replacement, stripped)

    if stripped.startswith("|"):
        return _localize_table_row(line)

    for prefix, korean in BULLET_PREFIXES:
        if stripped.startswith(prefix):
            rest = stripped[len(prefix):]
            for english, translated in RISK_WORDS.items():
                if rest.strip() == english:
                    rest = translated
                    break
            else:
                rest = _localize_counts(rest)
                if rest.strip() in STATUS_WORDS:
                    rest = STATUS_WORDS[rest.strip()]
                elif rest.strip().strip("`") in STATUS_WORDS:
                    rest = f"`{STATUS_WORDS[rest.strip().strip('`')]}`"
            return line.replace(stripped, korean + rest, 1)

    return line


def localize_sentence(text: str) -> str:
    """Translate one standalone sentence, or return it unchanged.

    Shared with the stored confirmation records, whose ``rationale`` text is written
    by the same deterministic rules that produce the report's prose.
    """
    stripped = str(text or "").strip()
    if not stripped:
        return text
    if stripped in SENTENCES:
        return SENTENCES[stripped]
    for pattern, template in PATTERNS:
        if template is not None and pattern.match(stripped):
            return pattern.sub(template, stripped)
    return text


# Fields on a confirmation record that hold rule-written prose rather than data.
_PROSE_FIELDS = ("rationale", "impact_basis")


def localize_verification(document: object) -> object:
    """Return a copy of verification.json with its rule-written prose in Korean.

    Only the prose fields are touched. ``status``, ``severity``, ``confidence``,
    evidence ids, and every other machine value are copied through untouched, so the
    document a reviewer reads still matches the one on disk field for field.
    """
    if not isinstance(document, dict):
        return document
    confirmations = document.get("confirmations")
    if not isinstance(confirmations, list):
        return document

    localized = []
    for record in confirmations:
        if not isinstance(record, dict):
            localized.append(record)
            continue
        copy = dict(record)
        for field_name in _PROSE_FIELDS:
            value = copy.get(field_name)
            if isinstance(value, str) and value.strip():
                copy[field_name] = localize_sentence(value)
        localized.append(copy)

    out = dict(document)
    out["confirmations"] = localized
    return out


def localize(markdown: str) -> str:
    """Return the report with its English scaffolding rendered in Korean."""
    out: list[str] = []
    fenced = False
    for line in markdown.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            out.append(line)
            continue
        out.append(line if fenced else localize_line(line))
    return "\n".join(out) + ("\n" if markdown.endswith("\n") else "")

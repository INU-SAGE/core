from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields, is_dataclass
from datetime import datetime, timezone
from typing import Any, Literal


ScopeStatus = Literal["in_scope", "out_of_scope", "unknown"]
Risk = Literal["info", "low", "medium", "high", "critical"]
TriState = Literal[True, False, "unknown"]

TARGET_TYPES = {"web", "repo", "api", "wordpress_plugin", "mcp", "unknown"}
SCOPE_STATUSES = {"in_scope", "out_of_scope", "unknown"}
RISKS = {"info", "low", "medium", "high", "critical"}
VULN_CLASSES = {
    "XSS",
    "SQLi",
    "NoSQLi",
    "SSTI",
    "LFI",
    "SSRF",
    "IDOR",
    "AuthZ",
    "CSRF",
    "RCE",
    "InfoLeak",
    "Other",
}
DECISIONS = {"confirmed", "likely", "inconclusive", "unlikely", "rejected"}
POC_RESULTS = {"confirmed", "not_reproduced", "blocked", "inconclusive"}
APPROVAL_STATUSES = {"approved", "needs_approval", "blocked"}
POC_PRIORITIES = {"low", "medium", "high"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _require_choice(name: str, value: str, choices: set[str]) -> None:
    if value not in choices:
        raise ValueError(f"{name} must be one of {sorted(choices)}, got {value!r}")


def _require_confidence(value: float) -> None:
    if not 0.0 <= float(value) <= 1.0:
        raise ValueError("confidence must be between 0.0 and 1.0")


def _coerce_dataclass(value: Any, cls: type) -> Any:
    if isinstance(value, cls):
        return value
    if isinstance(value, dict):
        return cls(**value)
    raise TypeError(f"expected {cls.__name__} or dict")


def _coerce_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def to_plain_data(value: Any) -> Any:
    if is_dataclass(value):
        return {field.name: to_plain_data(getattr(value, field.name)) for field in fields(value)}
    if isinstance(value, list):
        return [to_plain_data(item) for item in value]
    if isinstance(value, dict):
        return {str(key): to_plain_data(item) for key, item in value.items()}
    return value


@dataclass
class AffectedSurface:
    route: str | None = None
    method: str | None = None
    file: str | None = None
    function: str | None = None
    parameter: str | None = None
    auth_required: bool | str = "unknown"
    role_required: str | None = None
    trigger_condition: str | None = None


@dataclass
class FlowEndpoint:
    type: str = "unknown"
    location: str = "unknown"


@dataclass
class FlowTransform:
    location: str = "unknown"
    operation: str = "unknown"


@dataclass
class FlowSanitizer:
    present: bool | str = "unknown"
    name: str | None = None
    sufficient: bool | str = "unknown"


@dataclass
class DataFlow:
    source: FlowEndpoint = field(default_factory=FlowEndpoint)
    transforms: list[FlowTransform] = field(default_factory=list)
    sanitizer: FlowSanitizer = field(default_factory=FlowSanitizer)
    sink: FlowEndpoint = field(default_factory=FlowEndpoint)

    def __post_init__(self) -> None:
        self.source = _coerce_dataclass(self.source, FlowEndpoint)
        self.transforms = [_coerce_dataclass(item, FlowTransform) for item in _coerce_list(self.transforms)]
        self.sanitizer = _coerce_dataclass(self.sanitizer, FlowSanitizer)
        self.sink = _coerce_dataclass(self.sink, FlowEndpoint)


@dataclass
class SecurityControl:
    present: bool | str = "unknown"
    notes: str = "unknown"


@dataclass
class SecurityControls:
    authn: SecurityControl = field(default_factory=SecurityControl)
    authz: SecurityControl = field(default_factory=SecurityControl)
    csrf: SecurityControl = field(default_factory=SecurityControl)
    validation: SecurityControl = field(default_factory=SecurityControl)
    sanitization: SecurityControl = field(default_factory=SecurityControl)
    escaping: SecurityControl = field(default_factory=SecurityControl)

    def __post_init__(self) -> None:
        for name in ("authn", "authz", "csrf", "validation", "sanitization", "escaping"):
            setattr(self, name, _coerce_dataclass(getattr(self, name), SecurityControl))


@dataclass
class EvidenceRef:
    id: str
    type: Literal["code", "request", "response", "log", "screenshot", "tool_output"]
    summary: str
    path: str | None = None
    line_start: int | None = None
    line_end: int | None = None


@dataclass
class FindingCandidate:
    id: str
    target_type: str
    target: str
    scope_status: ScopeStatus
    confidence: float
    risk_guess: Risk
    vuln_class: str
    affected_surface: AffectedSurface
    data_flow: DataFlow
    security_controls: SecurityControls
    evidence: list[EvidenceRef]
    why_vulnerable: str
    why_false_positive: str
    missing_evidence: list[str]
    validation_questions: list[str]
    recommended_next_checks: list[str]
    do_not_do: list[str]
    handoff_type: str = "finding_candidate"
    stage: str = "recon"
    created_by: str = "codex"
    status: str = "needs_validation"
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        if self.handoff_type != "finding_candidate" or self.stage != "recon" or self.created_by != "codex":
            raise ValueError("FindingCandidate has fixed handoff_type/stage/created_by values")
        _require_choice("target_type", self.target_type, TARGET_TYPES)
        _require_choice("scope_status", self.scope_status, SCOPE_STATUSES)
        _require_choice("risk_guess", self.risk_guess, RISKS)
        _require_choice("vuln_class", self.vuln_class, VULN_CLASSES)
        _require_confidence(self.confidence)
        if self.status != "needs_validation":
            raise ValueError("FindingCandidate.status must be needs_validation")
        self.affected_surface = _coerce_dataclass(self.affected_surface, AffectedSurface)
        self.data_flow = _coerce_dataclass(self.data_flow, DataFlow)
        self.security_controls = _coerce_dataclass(self.security_controls, SecurityControls)
        self.evidence = [_coerce_dataclass(item, EvidenceRef) for item in _coerce_list(self.evidence)]
        self.missing_evidence = [str(item) for item in _coerce_list(self.missing_evidence)]
        self.validation_questions = [str(item) for item in _coerce_list(self.validation_questions)]
        self.recommended_next_checks = [str(item) for item in _coerce_list(self.recommended_next_checks)]
        self.do_not_do = [str(item) for item in _coerce_list(self.do_not_do)]

    def to_dict(self) -> dict[str, Any]:
        return to_plain_data(self)


@dataclass
class ExploitabilityConditions:
    required_authentication: str = "unknown"
    required_role: str = "unknown"
    required_configuration: str = "unknown"
    required_user_interaction: str = "unknown"
    required_environment: str = "unknown"
    required_version: str = "unknown"
    browser_or_client_condition: str = "unknown"
    network_condition: str = "unknown"


@dataclass
class RecommendedPocPlan:
    safe_poc_goal: str = "unknown"
    minimal_test_steps: list[str] = field(default_factory=list)
    suggested_payload_class: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.minimal_test_steps = [str(item) for item in _coerce_list(self.minimal_test_steps)]
        self.suggested_payload_class = [str(item) for item in _coerce_list(self.suggested_payload_class)]


@dataclass
class SafetyConstraints:
    max_request_count: int | None = None
    rate_limit: str | None = None
    allowed_methods: list[str] = field(default_factory=list)
    disallowed_methods: list[str] = field(default_factory=list)
    data_access_limit: str = "Do not access sensitive data."
    stop_conditions: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.allowed_methods = [str(item).upper() for item in _coerce_list(self.allowed_methods)]
        self.disallowed_methods = [str(item).upper() for item in _coerce_list(self.disallowed_methods)]
        self.stop_conditions = [str(item) for item in _coerce_list(self.stop_conditions)]


@dataclass
class FinalRecommendation:
    poc_priority: Literal["low", "medium", "high"]
    proceed: bool
    human_review_needed: bool
    notes: str = "unknown"

    def __post_init__(self) -> None:
        _require_choice("poc_priority", self.poc_priority, POC_PRIORITIES)


@dataclass
class ValidationDecision:
    id: str
    input_finding_id: str
    decision: str
    confidence: float
    risk: Risk
    poc_allowed: bool
    requires_human_approval: bool
    reasoning_summary: str
    exploitability_conditions: ExploitabilityConditions
    non_exploitability_conditions: list[str]
    missing_evidence: list[str]
    recommended_poc_plan: RecommendedPocPlan
    safety_constraints: SafetyConstraints
    expected_evidence_from_poc: list[str]
    final_recommendation: FinalRecommendation
    handoff_type: str = "validation_decision"
    stage: str = "validation"
    created_by: str = "claude"
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        if self.handoff_type != "validation_decision" or self.stage != "validation" or self.created_by != "claude":
            raise ValueError("ValidationDecision has fixed handoff_type/stage/created_by values")
        _require_choice("decision", self.decision, DECISIONS)
        _require_choice("risk", self.risk, RISKS)
        _require_confidence(self.confidence)
        self.exploitability_conditions = _coerce_dataclass(self.exploitability_conditions, ExploitabilityConditions)
        self.recommended_poc_plan = _coerce_dataclass(self.recommended_poc_plan, RecommendedPocPlan)
        self.safety_constraints = _coerce_dataclass(self.safety_constraints, SafetyConstraints)
        self.final_recommendation = _coerce_dataclass(self.final_recommendation, FinalRecommendation)
        self.non_exploitability_conditions = [str(item) for item in _coerce_list(self.non_exploitability_conditions)]
        self.missing_evidence = [str(item) for item in _coerce_list(self.missing_evidence)]
        self.expected_evidence_from_poc = [str(item) for item in _coerce_list(self.expected_evidence_from_poc)]

    def to_dict(self) -> dict[str, Any]:
        return to_plain_data(self)

    @classmethod
    def inconclusive_from_parse_failure(cls, finding_id: str, reason: str) -> "ValidationDecision":
        return cls(
            id=f"{finding_id}-VALIDATION",
            input_finding_id=finding_id,
            decision="inconclusive",
            confidence=0.0,
            risk="info",
            poc_allowed=False,
            requires_human_approval=True,
            reasoning_summary="Validation response could not be parsed into the handoff schema.",
            exploitability_conditions=ExploitabilityConditions(),
            non_exploitability_conditions=[],
            missing_evidence=[reason],
            recommended_poc_plan=RecommendedPocPlan(),
            safety_constraints=SafetyConstraints(stop_conditions=["Do not run PoC until validation is repaired."]),
            expected_evidence_from_poc=[],
            final_recommendation=FinalRecommendation(
                poc_priority="low",
                proceed=False,
                human_review_needed=True,
                notes="Parse failure requires manual review.",
            ),
        )


@dataclass
class PocPreconditions:
    target: str
    environment: str
    auth_context: str
    test_account: str | None = None
    required_role: str | None = None
    version: str | None = None
    feature_flag_or_config: str | None = None


@dataclass
class PocPlan:
    id: str
    finding_id: str
    based_on_validation: str
    scope_status: ScopeStatus
    approval_status: str
    risk: Risk
    objective: str
    preconditions: PocPreconditions
    baseline_request: str
    expected_baseline: str
    test_request: str
    marker: str
    evidence_to_collect: list[str]
    safety_guardrails: list[str]
    success_criteria: list[str]
    failure_criteria: list[str]
    vuln_class: str = "Other"
    proof_strategy: str = "generic_marker_diff"
    execution_tool: str = "http_request"
    execution_params: dict[str, Any] = field(default_factory=dict)
    reproduction_commands: list[str] = field(default_factory=list)
    handoff_type: str = "poc_plan"
    stage: str = "poc_planning"
    created_by: str = "codex"
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        if self.handoff_type != "poc_plan" or self.stage != "poc_planning" or self.created_by != "codex":
            raise ValueError("PocPlan has fixed handoff_type/stage/created_by values")
        _require_choice("scope_status", self.scope_status, SCOPE_STATUSES)
        _require_choice("approval_status", self.approval_status, APPROVAL_STATUSES)
        _require_choice("risk", self.risk, RISKS)
        self.preconditions = _coerce_dataclass(self.preconditions, PocPreconditions)
        self.evidence_to_collect = [str(item) for item in _coerce_list(self.evidence_to_collect)]
        self.safety_guardrails = [str(item) for item in _coerce_list(self.safety_guardrails)]
        self.success_criteria = [str(item) for item in _coerce_list(self.success_criteria)]
        self.failure_criteria = [str(item) for item in _coerce_list(self.failure_criteria)]
        self.execution_params = dict(self.execution_params or {})
        self.reproduction_commands = [str(item) for item in _coerce_list(self.reproduction_commands)]

    def to_dict(self) -> dict[str, Any]:
        return to_plain_data(self)


@dataclass
class TestContext:
    target: str
    environment: str
    timestamp: str
    auth_context: str
    test_account_role: str | None
    version: str | None
    tool_used: str


@dataclass
class BaselineObservation:
    request: str
    response_summary: str


@dataclass
class TestObservation:
    request: str
    response_summary: str
    marker_location: str | None = None


@dataclass
class ImpactAnalysis:
    confidentiality: str = "unknown"
    integrity: str = "unknown"
    availability: str = "unknown"
    required_privilege: str = "unknown"
    user_interaction: str = "unknown"
    attack_complexity: str = "unknown"


@dataclass
class PocResult:
    id: str
    finding_id: str
    result: str
    confidence: float
    risk: Risk
    result_summary: str
    test_context: TestContext
    baseline_observation: BaselineObservation
    test_observation: TestObservation
    diff: str
    evidence_refs: list[str]
    impact_analysis: ImpactAnalysis
    limitations: list[str]
    recommended_fix: list[str]
    next_steps: list[str]
    proof_type: str = "generic_marker_diff"
    observed_signals: list[str] = field(default_factory=list)
    reproduction_commands: list[str] = field(default_factory=list)
    handoff_type: str = "poc_result"
    stage: str = "poc_result"
    created_by: str = "codex"
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        if self.handoff_type != "poc_result" or self.stage != "poc_result" or self.created_by != "codex":
            raise ValueError("PocResult has fixed handoff_type/stage/created_by values")
        _require_choice("result", self.result, POC_RESULTS)
        _require_choice("risk", self.risk, RISKS)
        _require_confidence(self.confidence)
        self.test_context = _coerce_dataclass(self.test_context, TestContext)
        self.baseline_observation = _coerce_dataclass(self.baseline_observation, BaselineObservation)
        self.test_observation = _coerce_dataclass(self.test_observation, TestObservation)
        self.impact_analysis = _coerce_dataclass(self.impact_analysis, ImpactAnalysis)
        self.evidence_refs = [str(item) for item in _coerce_list(self.evidence_refs)]
        self.limitations = [str(item) for item in _coerce_list(self.limitations)]
        self.recommended_fix = [str(item) for item in _coerce_list(self.recommended_fix)]
        self.next_steps = [str(item) for item in _coerce_list(self.next_steps)]
        self.observed_signals = [str(item) for item in _coerce_list(self.observed_signals)]
        self.reproduction_commands = [str(item) for item in _coerce_list(self.reproduction_commands)]

    def to_dict(self) -> dict[str, Any]:
        return to_plain_data(self)

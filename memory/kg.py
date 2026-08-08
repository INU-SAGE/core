from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import json

from sage.memory.evidence_store import redact_sensitive_text


@dataclass
class KnowledgeGraph:
    nodes: dict = field(default_factory=dict)
    edges: list = field(default_factory=list)
    _edge_keys: set[tuple[str, str, str]] = field(default_factory=set, init=False, repr=False)

    def __post_init__(self) -> None:
        for edge in self.edges:
            if not isinstance(edge, dict):
                continue
            self._edge_keys.add(
                (
                    str(edge.get("source", "")),
                    str(edge.get("target", "")),
                    str(edge.get("relation", "")),
                )
            )

    @staticmethod
    def _observation_key(obs: dict) -> str:
        return f"{obs.get('type')}:{obs.get('value')}"

    def _add_edge(self, source: str, target: str, relation: str, **metadata) -> None:
        if not source or not target or not relation:
            return
        key = (source, target, relation)
        if key in self._edge_keys:
            return
        edge = {"source": source, "target": target, "relation": relation}
        edge.update({key: value for key, value in metadata.items() if value not in (None, "", [])})
        self.edges.append(edge)
        self._edge_keys.add(key)

    def apply_observations(self, observations: list[dict]) -> None:
        for obs in observations:
            key = self._observation_key(obs)
            incoming_conf = float(obs.get("confidence", 0.5))
            source_tool = obs.get("source_tool", "unknown")
            existing = self.nodes.get(key)
            if not existing:
                self.nodes[key] = {
                    **obs,
                    "confidence": incoming_conf,
                    "support_count": 1,
                    "sources": [source_tool],
                }
                continue

            old_conf = float(existing.get("confidence", 0.5))
            support_count = int(existing.get("support_count", 1))
            new_sources = list(existing.get("sources", []))
            source_bonus = 0.0
            if source_tool not in new_sources:
                new_sources.append(source_tool)
                source_bonus = 0.05

            merged_conf = min(0.99, ((old_conf * support_count) + incoming_conf) / (support_count + 1) + source_bonus)
            self.nodes[key] = {
                **existing,
                **obs,
                "confidence": round(merged_conf, 3),
                "support_count": support_count + 1,
                "sources": new_sources,
            }

    def apply_evidence(self, evidence: dict) -> None:
        """Add an execution-backed attack-graph slice while preserving legacy signal nodes.

        The graph direction is intentional: cited evidence motivates a hypothesis, the
        hypothesis is tested by a probe, and that probe produces new evidence which supports
        observations.  This makes multi-step chains auditable without storing command bodies or
        credential-bearing request values in graph metadata.
        """

        evidence_id = str(evidence.get("evidence_id", "") or "").strip()
        if not evidence_id:
            return
        step = evidence.get("step", {}) if isinstance(evidence.get("step"), dict) else {}
        observations = [item for item in evidence.get("observations", []) or [] if isinstance(item, dict)]
        self.apply_observations(observations)

        evidence_node = f"evidence:{evidence_id}"
        probe_node = f"probe:{evidence_id}"
        tool = str(step.get("tool", "") or "unknown")
        target = redact_sensitive_text(step.get("target", ""))[:500]
        source = str(step.get("planner_source", "bootstrap") or "bootstrap")
        raw_refs = step.get("evidence_refs", []) if isinstance(step.get("evidence_refs"), list) else []
        evidence_refs = [
            str(ref).strip()
            for ref in raw_refs
            if str(ref).strip() and f"evidence:{str(ref).strip()}" in self.nodes
        ][:20]
        raw_preconditions = step.get("preconditions", [])
        raw_expected = step.get("expected_observations", [])
        preconditions = (
            [redact_sensitive_text(item)[:300] for item in raw_preconditions[:10]]
            if isinstance(raw_preconditions, list)
            else []
        )
        expected = (
            [redact_sensitive_text(item)[:300] for item in raw_expected[:10]]
            if isinstance(raw_expected, list)
            else []
        )

        self.nodes[probe_node] = {
            "type": "probe",
            "value": tool,
            "tool": tool,
            "target": target,
            "planner_source": source,
            "preconditions": preconditions,
            "expected_observations": expected,
            "evidence_refs": evidence_refs,
        }
        self.nodes[evidence_node] = {
            "type": "evidence",
            "value": evidence_id,
            "evidence_id": evidence_id,
            "tool": tool,
            "target": target,
            "runner": str(evidence.get("runner", "unknown") or "unknown"),
            "exit_code": evidence.get("exit_code"),
            "observation_types": sorted({str(item.get("type", "")) for item in observations if item.get("type")}),
        }

        rationale = redact_sensitive_text(
            step.get("hypothesis") or step.get("planner_rationale") or ""
        )[:1_000].strip()
        hypothesis_node = ""
        if rationale:
            fingerprint = json.dumps(
                {"tool": tool, "target": target, "rationale": rationale},
                sort_keys=True,
                ensure_ascii=True,
            )
            hypothesis_node = f"hypothesis:{sha256(fingerprint.encode('utf-8')).hexdigest()[:16]}"
            try:
                hypothesis_confidence = max(0.0, min(float(step.get("hypothesis_confidence", 0.5) or 0.5), 1.0))
            except (TypeError, ValueError):
                hypothesis_confidence = 0.5
            self.nodes[hypothesis_node] = {
                "type": "hypothesis",
                "value": rationale,
                "confidence": hypothesis_confidence,
                "preconditions": preconditions,
                "expected_observations": expected,
            }

        for ref in evidence_refs:
            parent = f"evidence:{ref}"
            if hypothesis_node:
                self._add_edge(parent, hypothesis_node, "supports_hypothesis", evidence_id=ref)
            else:
                self._add_edge(parent, probe_node, "motivated", evidence_id=ref)
        if hypothesis_node:
            self._add_edge(hypothesis_node, probe_node, "tested_by")
        self._add_edge(probe_node, evidence_node, "produced", evidence_id=evidence_id)

        by_type: dict[str, list[str]] = {}
        for obs in observations:
            obs_key = self._observation_key(obs)
            by_type.setdefault(str(obs.get("type", "")), []).append(obs_key)
            self._add_edge(
                evidence_node,
                obs_key,
                "supports",
                confidence=float(obs.get("confidence", 0.5) or 0.5),
            )

        for endpoint in by_type.get("endpoint", []):
            for parameter in by_type.get("parameter", []):
                self._add_edge(endpoint, parameter, "accepts_parameter", evidence_id=evidence_id)
            for form in by_type.get("form", []):
                self._add_edge(endpoint, form, "exposes_form", evidence_id=evidence_id)
        for source_node in by_type.get("source_hint", []) + by_type.get("risky_symbol", []):
            for finding in (
                by_type.get("vuln", [])
                + by_type.get("diff_finding", [])
                + by_type.get("candidate_signal", [])
            ):
                self._add_edge(source_node, finding, "suggests", evidence_id=evidence_id)

    def to_dict(self) -> dict:
        return {"nodes": self.nodes, "edges": self.edges}

    def summary(self) -> dict:
        """Returns a summarized version of the graph for LLM context."""
        high_signal_types = {"endpoint", "form", "vuln", "privesc_hint", "exposure", "credential", "api_finding", "parameter", "source_hint", "secret"}
        important_nodes = []
        for key, node in self.nodes.items():
            if node.get("type") in high_signal_types or float(node.get("confidence", 0.0)) > 0.8:
                important_nodes.append({
                    "type": node.get("type"),
                    "value": node.get("value"),
                    "confidence": node.get("confidence")
                })
        important_nodes.sort(key=lambda x: x["confidence"], reverse=True)
        recent_evidence = [
            {
                "evidence_id": node.get("evidence_id"),
                "tool": node.get("tool"),
                "target": node.get("target"),
                "exit_code": node.get("exit_code"),
                "observation_types": node.get("observation_types", []),
            }
            for node in self.nodes.values()
            if node.get("type") == "evidence" and node.get("evidence_id")
        ][-50:]
        hypotheses = [
            {
                "node_id": key,
                "value": node.get("value"),
                "confidence": node.get("confidence", 0.5),
                "preconditions": node.get("preconditions", []),
                "expected_observations": node.get("expected_observations", []),
            }
            for key, node in self.nodes.items()
            if node.get("type") == "hypothesis"
        ][-20:]
        return {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "top_findings": important_nodes[:50],
            "evidence_ids": [item["evidence_id"] for item in recent_evidence],
            "recent_evidence": recent_evidence,
            "attack_graph": {
                "hypotheses": hypotheses,
                "recent_edges": self.edges[-80:],
            },
        }

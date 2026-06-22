from sage.handoff.step_schema import ExecutionStepPacket


def test_execution_step_packet_from_step_has_fixed_shape():
    packet = ExecutionStepPacket.from_step(
        step_id="step-0001",
        step={
            "tool": "http_request",
            "target": "http://example.com",
            "params": {"method": "GET"},
            "time_based": True,
        },
        actor="codex",
        purpose="validate reflected marker",
        status="completed",
    )

    payload = packet.to_dict()

    assert payload["id"] == "step-0001"
    assert payload["actor"] == "codex"
    assert payload["tool"] == "http_request"
    assert payload["params"]["method"] == "GET"
    assert payload["safety"]["time_based"] is True
    assert payload["status"] == "completed"

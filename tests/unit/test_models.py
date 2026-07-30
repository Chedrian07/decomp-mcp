from __future__ import annotations

from decomp_mcp.models import DecompileRequest, IdaArtifactOptions, IdaRequest


def test_decompile_request_uses_profile_timeout_defaults() -> None:
    request = DecompileRequest(binary_path="/input/hello", profile="deep")

    assert request.effective_total_timeout_sec() == 3600
    assert request.effective_function_timeout_sec() == 120


def test_decompile_request_explicit_timeouts_override_profile_defaults() -> None:
    request = DecompileRequest(
        binary_path="/input/hello",
        profile="fast",
        total_timeout_sec=90,
        function_timeout_sec=7,
    )

    assert request.effective_total_timeout_sec() == 90
    assert request.effective_function_timeout_sec() == 7


def test_ida_request_shares_the_ghidra_profile_timeouts() -> None:
    # Both native engines answer the same question, so a profile means the same thing
    # in either tool.
    for profile in ("fast", "default", "deep"):
        ida = IdaRequest(binary_path="/rev/hello", profile=profile)
        ghidra = DecompileRequest(binary_path="/rev/hello", profile=profile)
        assert ida.effective_total_timeout_sec() == ghidra.effective_total_timeout_sec()


def test_ida_request_clamps_an_absurd_timeout() -> None:
    assert IdaRequest(binary_path="/rev/hello", total_timeout_sec=0).effective_total_timeout_sec() == 1
    assert (
        IdaRequest(binary_path="/rev/hello", total_timeout_sec=10**9).effective_total_timeout_sec()
        == 24 * 60 * 60
    )


def _ida_options(**overrides) -> IdaArtifactOptions:
    base = {
        "ida_version": "9.0.240925",
        "decomp_mcp_version": "0.1.0",
        "script_sha256": "abc",
        "profile": "default",
        "include_autonamed": True,
        "filter_regex": None,
        "min_function_size": 0,
        "max_functions": None,
        "single_file": False,
        "max_function_size": 0,
        "run_auto_analysis": True,
    }
    base.update(overrides)
    return IdaArtifactOptions(**base)


def test_ida_hash_payload_is_engine_tagged_so_artifacts_cannot_collide() -> None:
    # Ghidra and IDA share one artifact root; the engine tag is what keeps identical
    # option sets from resolving to the same artifact_id.
    assert _ida_options().to_hash_payload()["engine"] == "ida"


def test_ida_hash_payload_tracks_options_that_change_the_output() -> None:
    baseline = _ida_options().to_hash_payload()
    for field, value in (
        ("ida_version", "9.3.0"),
        ("script_sha256", "def"),
        ("include_autonamed", False),
        ("filter_regex", "^main$"),
        ("max_functions", 10),
        ("max_function_size", 4096),
        ("run_auto_analysis", False),
    ):
        assert _ida_options(**{field: value}).to_hash_payload() != baseline, field


def test_keep_idb_is_not_part_of_the_ida_cache_key() -> None:
    # Retaining the .i64 does not change the decompiled output, so it must not fork
    # the cache into two artifacts.
    assert "keep_idb" not in _ida_options().to_hash_payload()

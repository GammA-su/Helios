from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.append(str(Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

import enforce_runtime
import engine
import governance
import curriculum
import ir
import metamorphic
import registry
import sandbox_container
import taint
import ledger
import promote


def _base_pins() -> dict:
    return {
        "schema_version": "0",
        "uv_lock_hash": "sha256:" + ("0" * 64),
        "deps": {"uv_lock_sha256": "sha256:" + ("0" * 64)},
        "git": {"repo": "example", "commit": "0" * 40},
        "containers": {
            "sandbox_b": {
                "image": "example",
                "digest": "sha256:" + ("0" * 64),
            }
        },
        "allowlisted_tools": ["builtin:echo"],
        "network_egress": False,
        "profiles": {
            "inference_4090": {
                "gpu_name": "RTX 4090",
                "vram_gb": 24,
                "certified_profile_hash": "sha256:" + ("0" * 64),
            },
            "learning_h200": {
                "gpu_name": "H200 SXM",
                "min_count": 2,
                "frameworks": ["CUDA"],
            },
        },
        "signing": {
            "required_signers": ["signer1"],
            "threshold": 1,
            "pubkeys": {
                "signer1": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            },
        },
        "far_budget": {"max_far": 0.002, "max_far_upper_ci": 0.002},
    }


def _write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")))


def test_pins_commit_format_enforced(tmp_path: Path) -> None:
    pins = _base_pins()
    pins["git"]["commit"] = "not-a-commit"
    pins_path = tmp_path / "pins.lock.json"
    _write_json(pins_path, pins)
    with pytest.raises(governance.GovernanceError):
        governance.load_pins(str(pins_path))


def test_verify_uv_lock_hash_matches(tmp_path: Path) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text("test")
    uv_hash = "sha256:" + governance.sha256_hex(uv_lock.read_bytes())

    pins = _base_pins()
    pins["uv_lock_hash"] = uv_hash
    pins["deps"]["uv_lock_sha256"] = uv_hash
    pins_path = tmp_path / "pins.lock.json"
    _write_json(pins_path, pins)

    loaded = governance.load_pins(str(pins_path))
    governance.verify_uv_lock_hash(loaded, str(uv_lock))

    pins["uv_lock_hash"] = "sha256:" + ("1" * 64)
    _write_json(pins_path, pins)
    loaded = governance.load_pins(str(pins_path))
    with pytest.raises(governance.GovernanceError):
        governance.verify_uv_lock_hash(loaded, str(uv_lock))


def _canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _write_canonical(path: Path, obj: dict) -> None:
    path.write_text(_canonical_json(obj))


def _build_signing_keys() -> dict:
    keys = []
    for seed in (b"\x01" * 32, b"\x02" * 32, b"\x03" * 32):
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        keys.append((priv, base64.b64encode(pub).decode("ascii")))
    return {
        "signer1": keys[0],
        "signer2": keys[1],
        "signer3": keys[2],
    }


def _build_pins_with_keys(keys: dict) -> dict:
    pins = _base_pins()
    pins["signing"]["required_signers"] = ["signer1", "signer2", "signer3"]
    pins["signing"]["threshold"] = 2
    pins["signing"]["pubkeys"] = {
        signer: keys[signer][1] for signer in pins["signing"]["required_signers"]
    }
    return pins


def _build_cert(expected: dict, pins: dict, keys: dict, signers: list[str]) -> dict:
    cert = {
        "cert_version": "0",
        "model_hashes": expected["model_hashes"],
        "adapter_hashes": expected["adapter_hashes"],
        "eval_hashes": expected["eval_hashes"],
        "far_report_hash": expected["far_report_hash"],
        "pins_hash": expected["pins_hash"],
        "profile": expected["profile"],
        "signing": {
            "threshold": pins["signing"]["threshold"],
            "signers": signers,
            "signatures": {},
        },
    }
    payload = enforce_runtime._canonical_cert_payload(cert)
    signatures = {}
    for signer in signers:
        priv = keys[signer][0]
        sig = priv.sign(payload)
        signatures[signer] = base64.b64encode(sig).decode("ascii")
    cert["signing"]["signatures"] = signatures
    return cert


def test_cert_verify_success(tmp_path: Path) -> None:
    keys = _build_signing_keys()
    pins = _build_pins_with_keys(keys)
    pins_path = tmp_path / "pins.json"
    _write_canonical(pins_path, pins)
    pins_loaded = governance.load_pins(str(pins_path))

    expected = {
        "model_hashes": ["sha256:" + "1" * 64],
        "adapter_hashes": [],
        "eval_hashes": ["sha256:" + "2" * 64],
        "far_report_hash": "sha256:" + "3" * 64,
        "pins_hash": pins_loaded.digest,
        "profile": {
            "name": "inference_4090",
            "certified_profile_hash": pins["profiles"]["inference_4090"][
                "certified_profile_hash"
            ],
        },
    }
    expected_path = tmp_path / "expected.json"
    _write_canonical(expected_path, expected)

    cert = _build_cert(expected, pins, keys, ["signer1", "signer2"])
    cert_path = tmp_path / "cert.json"
    _write_canonical(cert_path, cert)

    cert_hash = governance.sha256_hex(governance.canonical_json_bytes(cert))
    entry = registry.build_entry(registry.ZERO_HASH, cert_hash)
    registry_path = tmp_path / "registry.jsonl"
    registry_path.write_text(_canonical_json(entry) + "\n")

    attest = {
        "gpu_name": "RTX 4090",
        "vram_gb": 24,
        "count": 1,
        "profile_hash": pins["profiles"]["inference_4090"]["certified_profile_hash"],
    }
    attest_path = tmp_path / "attest.json"
    _write_canonical(attest_path, attest)

    enforce_runtime.verify_or_die(
        str(cert_path),
        str(pins_path),
        str(expected_path),
        str(attest_path),
        str(registry_path),
    )


def test_cert_verify_insufficient_signatures(tmp_path: Path) -> None:
    keys = _build_signing_keys()
    pins = _build_pins_with_keys(keys)
    pins_path = tmp_path / "pins.json"
    _write_canonical(pins_path, pins)
    pins_loaded = governance.load_pins(str(pins_path))

    expected = {
        "model_hashes": ["sha256:" + "1" * 64],
        "adapter_hashes": [],
        "eval_hashes": ["sha256:" + "2" * 64],
        "far_report_hash": "sha256:" + "3" * 64,
        "pins_hash": pins_loaded.digest,
        "profile": {
            "name": "inference_4090",
            "certified_profile_hash": pins["profiles"]["inference_4090"][
                "certified_profile_hash"
            ],
        },
    }
    expected_path = tmp_path / "expected.json"
    _write_canonical(expected_path, expected)

    cert = _build_cert(expected, pins, keys, ["signer1"])
    cert_path = tmp_path / "cert.json"
    _write_canonical(cert_path, cert)

    cert_hash = governance.sha256_hex(governance.canonical_json_bytes(cert))
    entry = registry.build_entry(registry.ZERO_HASH, cert_hash)
    registry_path = tmp_path / "registry.jsonl"
    registry_path.write_text(_canonical_json(entry) + "\n")

    attest = {
        "gpu_name": "RTX 4090",
        "vram_gb": 24,
        "count": 1,
        "profile_hash": pins["profiles"]["inference_4090"]["certified_profile_hash"],
    }
    attest_path = tmp_path / "attest.json"
    _write_canonical(attest_path, attest)

    with pytest.raises(governance.GovernanceError):
        enforce_runtime.verify_or_die(
            str(cert_path),
            str(pins_path),
            str(expected_path),
            str(attest_path),
            str(registry_path),
        )


def test_registry_chain_verify(tmp_path: Path) -> None:
    entry = registry.build_entry(registry.ZERO_HASH, "0" * 64)
    registry.verify_chain([entry])

    broken = dict(entry)
    broken["prev_hash"] = "1" * 64
    with pytest.raises(registry.RegistryError):
        registry.verify_chain([broken])


def test_registry_missing_cert(tmp_path: Path) -> None:
    keys = _build_signing_keys()
    pins = _build_pins_with_keys(keys)
    pins_path = tmp_path / "pins.json"
    _write_canonical(pins_path, pins)
    pins_loaded = governance.load_pins(str(pins_path))

    expected = {
        "model_hashes": ["sha256:" + "1" * 64],
        "adapter_hashes": [],
        "eval_hashes": ["sha256:" + "2" * 64],
        "far_report_hash": "sha256:" + "3" * 64,
        "pins_hash": pins_loaded.digest,
        "profile": {
            "name": "inference_4090",
            "certified_profile_hash": pins["profiles"]["inference_4090"][
                "certified_profile_hash"
            ],
        },
    }
    expected_path = tmp_path / "expected.json"
    _write_canonical(expected_path, expected)

    cert = _build_cert(expected, pins, keys, ["signer1", "signer2"])
    cert_path = tmp_path / "cert.json"
    _write_canonical(cert_path, cert)

    missing_entry = registry.build_entry(registry.ZERO_HASH, "0" * 64)
    registry_path = tmp_path / "registry.jsonl"
    registry_path.write_text(_canonical_json(missing_entry) + "\n")

    attest = {
        "gpu_name": "RTX 4090",
        "vram_gb": 24,
        "count": 1,
        "profile_hash": pins["profiles"]["inference_4090"]["certified_profile_hash"],
    }
    attest_path = tmp_path / "attest.json"
    _write_canonical(attest_path, attest)

    with pytest.raises(governance.GovernanceError):
        enforce_runtime.verify_or_die(
            str(cert_path),
            str(pins_path),
            str(expected_path),
            str(attest_path),
            str(registry_path),
        )


def test_replay_verdict_hash_stable(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    engine_path = repo / "src" / "engine.py"
    pins_path = repo / "pins.lock.json"
    task_count = 50

    def run_once(run_dir: Path) -> tuple[str, list[str], dict, dict, dict]:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(repo / "src")
        env["PYTHONHASHSEED"] = "0"
        result = subprocess.run(
            [
                sys.executable,
                str(engine_path),
                "--out",
                str(run_dir),
                "--pins",
                str(pins_path),
                "--n",
                str(task_count),
                "--seed",
                "0",
            ],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        bundle_hash = result.stdout.strip().splitlines()[-1]
        bundle_path = run_dir / "objects" / bundle_hash
        bundle = json.loads(bundle_path.read_text())
        tasks = bundle["tasks"]
        task_ids = [entry["task_id"] for entry in tasks]
        receipt_hashes = {
            entry["task_id"]: entry["artifacts"]["receipt"] for entry in tasks
        }
        metamorphic_hashes = {
            entry["task_id"]: entry["artifacts"]["metamorphic"] for entry in tasks
        }
        far_hashes = {
            entry["task_id"]: entry["artifacts"]["far_report"] for entry in tasks
        }
        assert len(task_ids) == task_count
        return bundle_hash, task_ids, receipt_hashes, metamorphic_hashes, far_hashes

    task_id_runs = []
    receipt_hash_runs = []
    metamorphic_hash_runs = []
    far_hash_runs = []
    bundle_hashes = []
    for idx in range(3):
        bundle_hash, task_ids, receipt_hashes, metamorphic_hashes, far_hashes = run_once(
            tmp_path / f"run_{idx}"
        )
        bundle_hashes.append(bundle_hash)
        task_id_runs.append(task_ids)
        receipt_hash_runs.append(receipt_hashes)
        metamorphic_hash_runs.append(metamorphic_hashes)
        far_hash_runs.append(far_hashes)

    assert bundle_hashes[0] == bundle_hashes[1] == bundle_hashes[2]
    assert task_id_runs[0] == task_id_runs[1] == task_id_runs[2]
    assert receipt_hash_runs[0] == receipt_hash_runs[1] == receipt_hash_runs[2]
    assert metamorphic_hash_runs[0] == metamorphic_hash_runs[1] == metamorphic_hash_runs[2]
    assert far_hash_runs[0] == far_hash_runs[1] == far_hash_runs[2]


def test_compileall_clean() -> None:
    repo = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-m", "compileall", "-q", "src"],
        cwd=repo,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_container_missing_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = sandbox_container.ContainerConfig(
        image="example",
        image_digest="sha256:" + ("0" * 64),
        allowlist=("container:echo",),
    )
    runner = sandbox_container.ContainerRunner(cfg)
    monkeypatch.setenv("PATH", "")
    with pytest.raises(sandbox_container.SandboxError):
        runner.run("container:echo", args=["ping"])


def test_container_allowlist_enforced() -> None:
    cfg = sandbox_container.ContainerConfig(
        image="example",
        image_digest="sha256:" + ("0" * 64),
        allowlist=(),
    )
    runner = sandbox_container.ContainerRunner(cfg)
    with pytest.raises(sandbox_container.SandboxError):
        runner.run("container:echo", args=["ping"])


def test_container_digest_validation() -> None:
    with pytest.raises(sandbox_container.SandboxError):
        sandbox_container.ContainerRunner(
            sandbox_container.ContainerConfig(
                image="example", image_digest="not-a-digest", allowlist=()
            )
        )


def test_container_build_command_image_ref_single_token(tmp_path: Path) -> None:
    image = "example"
    digest = "sha256:" + ("0" * 64)
    image_ref = sandbox_container._image_ref(image, digest)
    cfg = sandbox_container.ContainerConfig(
        image=image,
        image_digest=digest,
        allowlist=(),
    )
    caps = sandbox_container._caps_for_config(cfg)
    cmd = sandbox_container._build_command(
        "docker",
        image_ref,
        "echo",
        ["ping"],
        {},
        tmp_path,
        caps,
        [],
    )
    assert sum(1 for token in cmd if token == image_ref) == 1


def test_container_run_id_uses_image_ref() -> None:
    image = "example"
    digest = "sha256:" + ("1" * 64)
    image_ref = sandbox_container._image_ref(image, digest)
    run_id = sandbox_container._run_id(
        tool="container:echo",
        args=["ping"],
        env={},
        stdin_bytes=b"",
        stdin_present=False,
        image_ref=image_ref,
    )
    expected_payload = {
        "tool": "container:echo",
        "args": ["ping"],
        "env": {},
        "stdin_hash": governance.sha256_hex(b""),
        "stdin_present": False,
        "image_ref": image_ref,
    }
    expected = governance.sha256_hex(governance.canonical_json_bytes(expected_payload))
    assert run_id == expected


def test_container_caps_serialized() -> None:
    cfg = sandbox_container.ContainerConfig(
        image="example",
        image_digest="sha256:" + ("0" * 64),
        allowlist=(),
        cpu_ms_limit=250,
        mem_mb_limit=64,
    )
    caps = sandbox_container._caps_for_config(cfg)
    assert caps["cpu_ms_limit"] == 250
    assert caps["mem_mb_limit"] == 64
    assert caps["cpu_period_us"] == 100000
    assert caps["cpu_quota_us"] == 25000
    assert caps["wall_ms_limit"] == 250


def test_container_caps_validation() -> None:
    cfg = sandbox_container.ContainerConfig(
        image="example",
        image_digest="sha256:" + ("0" * 64),
        allowlist=(),
        cpu_ms_limit=-1,
        mem_mb_limit=0,
    )
    with pytest.raises(sandbox_container.SandboxError):
        sandbox_container._caps_for_config(cfg)


def test_curriculum_novelty_rejection_deterministic() -> None:
    config = curriculum.CurriculumConfig(seed=3, count=12, allow_toy=True, pool_size=3)
    batch_a = curriculum.generate_tasks(config)
    batch_b = curriculum.generate_tasks(config)
    assert batch_a.log == batch_b.log
    assert any(
        entry["decision"] == "reject" and entry["reason"] == "duplicate"
        for entry in batch_a.log["decisions"]
    )


def test_curriculum_family_distribution_deterministic() -> None:
    config = curriculum.CurriculumConfig(seed=9, count=20, allow_toy=True, pool_size=4)
    batch_a = curriculum.generate_tasks(config)
    batch_b = curriculum.generate_tasks(config)
    def family_counts(batch: curriculum.CurriculumBatch) -> dict:
        counts: dict[str, int] = {}
        for task in batch.tasks:
            counts[task.family] = counts.get(task.family, 0) + 1
        return counts

    assert family_counts(batch_a) == family_counts(batch_b)


def test_curriculum_log_hash_wired_deterministically(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    engine_path = repo / "src" / "engine.py"
    pins_path = repo / "pins.lock.json"

    def run_once(run_dir: Path) -> tuple[str, str, str]:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(repo / "src")
        env["PYTHONHASHSEED"] = "0"
        result = subprocess.run(
            [
                sys.executable,
                str(engine_path),
                "--out",
                str(run_dir),
                "--pins",
                str(pins_path),
                "--n",
                "5",
                "--seed",
                "0",
            ],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        bundle_hash = result.stdout.strip().splitlines()[-1]
        bundle_path = run_dir / "objects" / bundle_hash
        bundle = json.loads(bundle_path.read_text())

        run_manifest_hash = bundle["run_manifest"]
        run_manifest = json.loads((run_dir / "objects" / run_manifest_hash).read_text())
        curriculum_log_hash = run_manifest["curriculum_log_hash"]
        assert bundle["curriculum_log"] == curriculum_log_hash

        first_task_id = bundle["tasks"][0]["task_id"]
        receipt_path = run_dir / "receipts" / f"{first_task_id}.json"
        receipt = json.loads(receipt_path.read_text())
        chain = receipt.get("chain", [])
        entries = {entry["label"]: entry["hash"] for entry in chain}
        assert entries.get("curriculum_log") == curriculum_log_hash
        return curriculum_log_hash, run_manifest_hash, bundle["curriculum_log"]

    run_a = run_once(tmp_path / "run_a")
    run_b = run_once(tmp_path / "run_b")
    assert run_a == run_b


def test_merkle_root_deterministic_across_replays(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    engine_path = repo / "src" / "engine.py"
    pins_path = repo / "pins.lock.json"

    def run_once(run_dir: Path) -> str:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(repo / "src")
        env["PYTHONHASHSEED"] = "0"
        result = subprocess.run(
            [
                sys.executable,
                str(engine_path),
                "--out",
                str(run_dir),
                "--pins",
                str(pins_path),
                "--n",
                "5",
                "--seed",
                "0",
            ],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        ledger_path = run_dir / "ledger.json"
        ledger_obj = json.loads(ledger_path.read_text())
        return ledger_obj["merkle_root"]

    roots = [run_once(tmp_path / f"run_{idx}") for idx in range(3)]
    assert roots[0] == roots[1] == roots[2]


def test_merkle_inclusion_proof_and_tamper() -> None:
    receipts = ["0" * 64, "1" * 64, "2" * 64, "3" * 64]
    root = ledger.compute_merkle_root(receipts)
    proof = ledger.build_inclusion_proof(receipts, "1" * 64)
    ledger.verify_inclusion_proof("1" * 64, proof, root)
    with pytest.raises(ledger.LedgerError):
        ledger.verify_inclusion_proof("2" * 64, proof, root)


def test_promote_issue_deterministic_and_runtime_verify(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    engine_path = repo / "src" / "engine.py"
    pins_path = repo / "pins.lock.json"
    out_dir = tmp_path / "bundle"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo / "src")
    env["PYTHONHASHSEED"] = "0"
    result = subprocess.run(
        [
            sys.executable,
            str(engine_path),
            "--out",
            str(out_dir),
            "--pins",
            str(pins_path),
            "--n",
            "3",
            "--seed",
            "0",
        ],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    bundle_hash = result.stdout.strip().splitlines()[-1]

    pins = governance.load_pins(str(pins_path))
    attest = {
        "gpu_name": pins.data["profiles"]["inference_4090"]["gpu_name"],
        "vram_gb": pins.data["profiles"]["inference_4090"]["vram_gb"],
        "count": 1,
        "profile_hash": pins.data["profiles"]["inference_4090"]["certified_profile_hash"],
    }
    attest_path = tmp_path / "attest.json"
    attest_path.write_text(governance.canonical_json(attest))

    registry_a = tmp_path / "registry_a.jsonl"
    registry_b = tmp_path / "registry_b.jsonl"
    out_a = tmp_path / "promote_a"
    out_b = tmp_path / "promote_b"

    cert_hash_a, entry_hash_a = promote.issue_promotion(
        bundle_hash=bundle_hash,
        bundle_dir=out_dir,
        pins_path=pins_path,
        registry_path=registry_a,
        attest_path=attest_path,
        out_dir=out_a,
    )
    cert_hash_b, entry_hash_b = promote.issue_promotion(
        bundle_hash=bundle_hash,
        bundle_dir=out_dir,
        pins_path=pins_path,
        registry_path=registry_b,
        attest_path=attest_path,
        out_dir=out_b,
    )

    assert cert_hash_a == cert_hash_b
    assert entry_hash_a == entry_hash_b

    enforce_runtime.verify_or_die(
        str(out_a / "cert.json"),
        str(pins_path),
        str(out_a / "expected.json"),
        str(attest_path),
        str(registry_a),
    )


def test_taint_blocks_bundle_export_allows_aggregate(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    engine_path = repo / "src" / "engine.py"
    pins_path = repo / "pins.lock.json"
    out_dir = tmp_path / "proof_bundle"

    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo / "src")
    env["PYTHONHASHSEED"] = "0"
    result = subprocess.run(
        [
            sys.executable,
            str(engine_path),
            "--out",
            str(out_dir),
            "--pins",
            str(pins_path),
            "--n",
            "5",
            "--seed",
            "0",
            "--taint",
            taint.TAINT_HOLDOUT,
        ],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    aggregate_hash = result.stdout.strip().splitlines()[-1]
    aggregate_path = out_dir / "holdout_aggregate.json"
    assert aggregate_path.exists()
    aggregate = json.loads(aggregate_path.read_text())
    assert aggregate.get("taint") == taint.TAINT_HOLDOUT
    assert aggregate_hash == governance.sha256_hex(
        governance.canonical_json_bytes(aggregate)
    )
    assert not (out_dir / "objects").exists()
    assert not (out_dir / "receipts").exists()


def test_taint_blocks_raw_export_in_toy_loop(tmp_path: Path) -> None:
    pins = governance.load_pins(
        str(Path(__file__).resolve().parents[1] / "pins.lock.json")
    )
    store = engine.ArtifactStore(tmp_path / "proof_bundle")
    with pytest.raises(governance.GovernanceError):
        engine.run_toy_loop(
            store, pins, seed=0, task_count=1, taint_mode=taint.TAINT_HOLDOUT
        )


def test_ir_unknown_action_fails() -> None:
    bad_action = {"action_type": "UNKNOWN", "payload": {}, "evidence_hash": "x"}
    with pytest.raises(ValueError):
        ir.validate_trace([bad_action])


def test_ir_missing_evidence_hash_fails() -> None:
    bad_action = {"action_type": "WRITE_TOOL", "payload": {}}
    with pytest.raises(ValueError):
        ir.validate_trace([bad_action])


def test_trace_hash_mismatch_fails_closed(tmp_path: Path) -> None:
    store = engine.ArtifactStore(tmp_path / "proof_bundle")
    action = {"action_type": "WRITE_TOOL", "payload": {"x": 1}, "evidence_hash": "abc"}
    ir.validate_trace([action])
    trace_hash = store.write_jsonl("trace.jsonl", [action])
    trace_path = store.objects_dir / trace_hash
    trace_path.write_text("corrupted\n", encoding="utf-8")
    with pytest.raises(governance.GovernanceError):
        store.verify_object_hash(trace_hash)


def test_verifier_disagreement_triggers_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pins = governance.load_pins(
        str(Path(__file__).resolve().parents[1] / "pins.lock.json")
    )
    store = engine.ArtifactStore(tmp_path / "proof_bundle")
    task_spec = {
        "kind": "toy.echo",
        "input": "ping",
        "expected": "ping",
        "family": "plain",
        "difficulty": "easy",
        "metadata": {"schema_version": "0"},
    }
    output = "ping\n"
    monkeypatch.setattr(
        metamorphic,
        "run_suite",
        lambda *_args, **_kwargs: {"schema_version": "0", "suite_pass": True, "results": []},
    )
    with pytest.raises(governance.GovernanceError):
        engine.verify_task(task_spec, output, store, pins, lambda text: text)

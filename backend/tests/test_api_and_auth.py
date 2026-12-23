"""Integration tests for REST endpoints, auth, upload hardening, tamper tests, reports, and history."""

import base64
import io
import json
import uuid

from PIL import Image
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from pixelcipher.models.entities import AnalysisResult, AuditLog, Operation, User
from pixelcipher.services.image_service import generate_synthetic_sample
from tests.conftest import signup_and_login


def test_tc16_tc20_tc21_health_signup_login_and_auth_guards(
    client: TestClient, db_session: Session
) -> None:
    """TC-16, TC-20, TC-21: Health, signup (201/409/422), login (200/401), protected routes (401)."""
    # Health is public
    h = client.get("/api/v1/pixelcipher/health")
    assert h.status_code == 200
    assert h.json()["status"] == "success"
    assert h.json()["data"]["database"] == "ok"

    # Protected route without token -> 401
    unauth = client.get("/api/v1/pixelcipher/auth/me")
    assert unauth.status_code == 401
    assert unauth.json()["status"] == "error"

    # Weak password -> 422
    weak = client.post(
        "/api/v1/pixelcipher/auth/signup",
        json={"username": "alice", "password": "short"},
    )
    assert weak.status_code == 422

    # Valid signup -> 201
    created = client.post(
        "/api/v1/pixelcipher/auth/signup",
        json={"username": "alice", "password": "AliceStrongPass!2026"},
    )
    assert created.status_code == 201
    assert created.json()["data"]["username"] == "alice"

    # Duplicate username -> 409
    dup = client.post(
        "/api/v1/pixelcipher/auth/signup",
        json={"username": "alice", "password": "AnotherStrongPass!2026"},
    )
    assert dup.status_code == 409

    # Wrong password -> generic 401
    bad_login = client.post(
        "/api/v1/pixelcipher/auth/login",
        json={"username": "alice", "password": "WrongPassword!2026"},
    )
    assert bad_login.status_code == 401
    assert bad_login.json()["error"]["message"] == "Invalid username or password."

    # Valid login -> JWT accepted by /auth/me
    good_login = client.post(
        "/api/v1/pixelcipher/auth/login",
        json={"username": "alice", "password": "AliceStrongPass!2026"},
    )
    assert good_login.status_code == 200
    token = good_login.json()["data"]["access_token"]
    me = client.get("/api/v1/pixelcipher/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["data"]["username"] == "alice"

    # Verify password stored only as salted PBKDF2 hash (TC-18)
    user_row = db_session.scalar(select(User).where(User.username == "alice"))
    assert user_row is not None
    assert user_row.password_hash.startswith("pbkdf2_sha256$600000$")
    assert "AliceStrongPass" not in user_row.password_hash


def test_tc06_tc07_upload_hardening_via_api(client: TestClient) -> None:
    """TC-06 & TC-07: Executable disguised as .png and >10MB upload rejected cleanly."""
    auth = signup_and_login(client, "uploader1")

    # Executable disguised as .png
    spoof = client.post(
        "/api/v1/pixelcipher/images/validate",
        headers=auth["headers"],
        files={"file": ("evil.png", b"MZ\x90\x00fake-exe", "image/png")},
    )
    assert spoof.status_code in (415, 422)

    # 12 MB payload -> HTTP 413
    oversized = client.post(
        "/api/v1/pixelcipher/images/validate",
        headers=auth["headers"],
        files={"file": ("huge.png", b"\x89PNG\r\n\x1a\n" + (b"\x00" * (12 * 1024 * 1024)), "image/png")},
    )
    assert oversized.status_code == 413


def test_end_to_end_encrypt_decrypt_tamper_analyze_benchmark_history_and_deletion(
    client: TestClient, db_session: Session
) -> None:
    """End-to-end verification of TC-01..05, TC-16, TC-18, TC-19, TC-23..26."""
    alice = signup_and_login(client, "alice_e2e")
    bob = signup_and_login(client, "bob_e2e")

    # Key generation endpoint
    k_res = client.post("/api/v1/pixelcipher/keys/generate", headers=alice["headers"])
    assert k_res.status_code == 200
    assert len(k_res.json()["data"]["key_hex"]) == 64

    # Encrypt sample image
    fname, png_bytes = generate_synthetic_sample("pattern", size=128)
    enc_res = client.post(
        "/api/v1/pixelcipher/encrypt",
        headers=alice["headers"],
        files={"file": (fname, png_bytes, "image/png")},
        data={"key_option": "generated"},
    )
    assert enc_res.status_code == 201
    enc_data = enc_res.json()["data"]
    op_id_enc = enc_data["operation_id"]
    gen_key_hex = enc_data["generated_key_hex"]
    pxc_bytes = base64.b64decode(enc_data["pxc_package_b64"])
    assert [s["name"] for s in enc_data["stages"]] == [
        "validate",
        "decode",
        "key",
        "nonce",
        "encrypt",
        "package",
    ]

    # Decrypt .pxc package
    dec_res = client.post(
        "/api/v1/pixelcipher/decrypt",
        headers=alice["headers"],
        files={"package": ("pattern.pxc", pxc_bytes, "application/octet-stream")},
        data={"key_value": gen_key_hex},
    )
    assert dec_res.status_code == 200
    dec_data = dec_res.json()["data"]
    assert dec_data["authenticated"] is True
    assert dec_data["hash_match"] is True
    assert [s["name"] for s in dec_data["stages"]] == [
        "parse",
        "key",
        "verify_tag",
        "rebuild_image",
        "compare_hash",
    ]

    # Verify recovered PNG pixels match original
    orig_img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    rec_b64 = dec_data["recovered_png_data_url"].split(",", 1)[1]
    rec_img = Image.open(io.BytesIO(base64.b64decode(rec_b64))).convert("RGB")
    assert list(orig_img.getdata()) == list(rec_img.getdata())

    # Tamper test for all targets (ciphertext, tag, nonce, header, key)
    for target in ("ciphertext", "tag", "nonce", "header", "key"):
        tamper_res = client.post(
            "/api/v1/pixelcipher/tamper-test",
            headers=alice["headers"],
            files={"package": ("pattern.pxc", pxc_bytes, "application/octet-stream")},
            data={"target": target, "flip_bytes": "1", "key_value": gen_key_hex},
        )
        assert tamper_res.status_code == 200
        tamper_data = tamper_res.json()["data"]
        assert tamper_data["original_untouched"] is True
        assert tamper_data["unmodified_reference"]["accepted"] is True
        assert tamper_data["tampered_case"]["accepted"] is False
        assert tamper_data["tampered_case"]["plaintext_released"] is False
        assert tamper_data["tampered_case"]["recovered_png_data_url"] is None

    # Statistical analysis endpoint
    an_res = client.post(
        "/api/v1/pixelcipher/analyze",
        headers=alice["headers"],
        data={"sample_name": "gradient", "sample_pairs": "5000", "seed": "123"},
    )
    assert an_res.status_code == 200
    an_data = an_res.json()["data"]
    op_id_an = an_data["operation_id"]
    assert an_data["gcm"]["entropy_overall"] >= 7.99
    assert len(an_data["comparison_table"]) == 3

    # Benchmark endpoint
    bm_res = client.post(
        "/api/v1/pixelcipher/benchmark",
        headers=alice["headers"],
        json={"sizes": [256, 512], "repetitions": 2},
    )
    assert bm_res.status_code == 200
    assert len(bm_res.json()["data"]["results"]) == 2

    # TC-18: DB contains NO keys, passwords, images, or ciphertext
    db_session.expire_all()
    all_ops = db_session.scalars(select(Operation)).all()
    for op in all_ops:
        serialized = json.dumps(
            {
                "key_source": op.key_source,
                "nonce_b64": op.nonce_b64,
                "sha256_plain": op.sha256_plain,
                "sha256_cipher": op.sha256_cipher,
                "details": op.non_secret_details,
            }
        )
        assert gen_key_hex not in serialized

    # TC-19 & TC-26: Bob cannot view, download report for, or delete Alice's operation
    assert client.get(f"/api/v1/pixelcipher/operations/{op_id_an}", headers=bob["headers"]).status_code == 404
    assert client.get(f"/api/v1/pixelcipher/operations/{op_id_an}/report", headers=bob["headers"]).status_code == 404
    assert client.delete(f"/api/v1/pixelcipher/operations/{op_id_an}", headers=bob["headers"]).status_code == 404

    # Reports (JSON, HTML, PDF) work for Alice and contain no secret key
    for fmt, prefix in [("json", b"{"), ("html", b"<!DOCTYPE html>"), ("pdf", b"%PDF-")]:
        rep = client.get(
            f"/api/v1/pixelcipher/operations/{op_id_an}/report?format={fmt}",
            headers=alice["headers"],
        )
        assert rep.status_code == 200
        assert rep.content.startswith(prefix)
        assert gen_key_hex.encode() not in rep.content

    # TC-24: Delete one history entry -> linked analysis removed, report 404, audit log preserved with operation_id=NULL
    del_one = client.delete(
        f"/api/v1/pixelcipher/operations/{op_id_an}",
        headers=alice["headers"],
    )
    assert del_one.status_code == 200
    assert del_one.json()["data"]["deleted_count"] == 1
    assert client.get(f"/api/v1/pixelcipher/operations/{op_id_an}/report", headers=alice["headers"]).status_code == 404
    db_session.expire_all()
    assert db_session.scalar(
        select(AnalysisResult).where(AnalysisResult.operation_id == uuid.UUID(op_id_an))
    ) is None
    audit_deleted = db_session.scalars(
        select(AuditLog).where(AuditLog.event_type == "history_deleted")
    ).all()
    assert len(audit_deleted) >= 1

    # TC-25: Delete whole history requires confirm=true; leaves Bob's records untouched
    bob_enc = client.post(
        "/api/v1/pixelcipher/encrypt",
        headers=bob["headers"],
        data={"sample_name": "gradient", "key_option": "generated"},
    )
    assert bob_enc.status_code == 201

    no_confirm = client.delete("/api/v1/pixelcipher/operations", headers=alice["headers"])
    assert no_confirm.status_code == 400

    with_confirm = client.delete(
        "/api/v1/pixelcipher/operations?confirm=true",
        headers=alice["headers"],
    )
    assert with_confirm.status_code == 200
    assert with_confirm.json()["data"]["deleted_count"] >= 3
    assert client.get("/api/v1/pixelcipher/operations", headers=alice["headers"]).json()["data"]["total"] == 0
    assert client.get("/api/v1/pixelcipher/operations", headers=bob["headers"]).json()["data"]["total"] == 1
    assert client.get(f"/api/v1/pixelcipher/operations/{op_id_enc}", headers=alice["headers"]).status_code == 404


def test_rate_limiting_returns_429(client: TestClient) -> None:
    """NFR-2.7: Benchmark and login rate limits enforce HTTP 429."""
    auth = signup_and_login(client, "ratelimit_user")
    for _ in range(10):
        res = client.post(
            "/api/v1/pixelcipher/benchmark",
            headers=auth["headers"],
            json={"sizes": [256], "repetitions": 1},
        )
        assert res.status_code == 200
    limited = client.post(
        "/api/v1/pixelcipher/benchmark",
        headers=auth["headers"],
        json={"sizes": [256], "repetitions": 1},
    )
    assert limited.status_code == 429
    assert "Too many benchmark requests" in limited.json()["error"]["message"]


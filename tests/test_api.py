from datetime import datetime, timedelta, timezone


PASSWORD = "Correct-Password-2026"


def test_login_with_username(client, make_user):
    make_user(password=PASSWORD)
    response = client.post(
        "/auth/login",
        json={"username": "testuser", "password": PASSWORD},
    )
    assert response.status_code == 200
    assert response.json()["data"]["accessToken"]


def test_login_with_email(client, make_user):
    make_user(password=PASSWORD)
    response = client.post(
        "/auth/login",
        json={"username": "test@example.com", "password": PASSWORD},
    )
    assert response.status_code == 200
    assert response.json()["data"]["accessToken"]


def test_login_rejects_wrong_password(client, make_user):
    make_user(password=PASSWORD)
    response = client.post(
        "/auth/login",
        json={"username": "testuser", "password": "wrong-password"},
    )
    assert response.status_code == 401


def test_login_rejects_unknown_user(client):
    response = client.post(
        "/auth/login",
        json={"username": "missing", "password": PASSWORD},
    )
    assert response.status_code == 401


def test_login_rejects_inactive_user(client, make_user):
    make_user(password=PASSWORD, is_active=False)
    response = client.post(
        "/auth/login",
        json={"username": "testuser", "password": PASSWORD},
    )
    assert response.status_code == 401


def test_logout_returns_success(client):
    response = client.post("/auth/logout")
    assert response.status_code == 200
    assert response.json() == {"code": 0, "data": True}


def test_codes_requires_authentication(client):
    response = client.get("/auth/codes")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_codes_match_developer_role(client, make_user, auth_headers):
    user = make_user(role="developer")
    response = client.get("/auth/codes", headers=auth_headers(user))
    assert response.status_code == 200
    assert response.json()["data"] == [
        "API_KEYS_READ", "MONITORING_READ"
    ]


def test_codes_match_super_admin_role(client, make_user, auth_headers):
    user = make_user(role="super_admin")
    response = client.get("/auth/codes", headers=auth_headers(user))
    assert response.status_code == 200
    assert "USERS_WRITE" in response.json()["data"]
    assert "SETTINGS_WRITE" in response.json()["data"]


def test_api_keys_requires_authentication(client):
    response = client.get("/api-keys")
    assert response.status_code == 401


def test_developer_can_list_but_cannot_create_key(
    client, make_user, auth_headers
):
    user = make_user(role="developer")
    headers = auth_headers(user)

    listed = client.get("/api-keys", headers=headers)
    created = client.post(
        "/api-keys",
        headers=headers,
        json={"name": "Read only key"},
    )

    assert listed.status_code == 200
    assert created.status_code == 403


def test_admin_can_create_key_and_secret_is_not_listed(
    client, make_user, auth_headers, db_session
):
    from app.models.api_key import ApiKey

    user = make_user(role="admin")
    headers = auth_headers(user)

    response = client.post(
        "/api-keys",
        headers=headers,
        json={"name": "Production integration"},
    )

    assert response.status_code == 201
    data = response.json()["data"]
    secret = data["secret"]

    assert secret.startswith("sk_live_")
    assert data["status"] == "active"

    stored = db_session.get(ApiKey, data["id"])
    assert stored.key_hash != secret

    listed = client.get("/api-keys", headers=headers).json()["data"][0]
    assert "secret" not in listed
    assert "key_hash" not in listed


def test_api_key_name_validation(client, make_user, auth_headers):
    user = make_user(role="admin")
    response = client.post(
        "/api-keys",
        headers=auth_headers(user),
        json={"name": "x"},
    )
    assert response.status_code == 422


def test_api_key_rejects_past_expiration(client, make_user, auth_headers):
    user = make_user(role="admin")
    past = (
        datetime.now(timezone.utc) - timedelta(days=1)
    ).isoformat()

    response = client.post(
        "/api-keys",
        headers=auth_headers(user),
        json={"name": "Expired key", "expires_at": past},
    )
    assert response.status_code == 400


def test_admin_can_revoke_key(client, make_user, auth_headers):
    user = make_user(role="admin")
    headers = auth_headers(user)

    created = client.post(
        "/api-keys", headers=headers, json={"name": "Revoke test"}
    )
    key_id = created.json()["data"]["id"]

    response = client.delete(f"/api-keys/{key_id}", headers=headers)

    assert response.status_code == 200
    assert response.json()["data"]["status"] == "revoked"


def test_admin_can_rotate_active_key(client, make_user, auth_headers):
    user = make_user(role="admin")
    headers = auth_headers(user)

    created = client.post(
        "/api-keys", headers=headers, json={"name": "Rotate test"}
    )
    old_id = created.json()["data"]["id"]
    old_secret = created.json()["data"]["secret"]

    response = client.post(
        f"/api-keys/{old_id}/rotate", headers=headers
    )

    assert response.status_code == 200
    data = response.json()["data"]
    assert data["id"] != old_id
    assert data["secret"] != old_secret
    assert data["name"] == "Rotate test"
    assert data["status"] == "active"

    listed = client.get("/api-keys", headers=headers).json()["data"]
    old_key = next(item for item in listed if item["id"] == old_id)
    assert old_key["status"] == "revoked"


def test_missing_key_returns_404(client, make_user, auth_headers):
    user = make_user(role="admin")
    headers = auth_headers(user)

    revoke = client.delete("/api-keys/9999", headers=headers)
    rotate = client.post("/api-keys/9999/rotate", headers=headers)

    assert revoke.status_code == 404
    assert rotate.status_code == 404


def test_revoked_key_cannot_be_rotated(client, make_user, auth_headers):
    user = make_user(role="admin")
    headers = auth_headers(user)

    created = client.post(
        "/api-keys", headers=headers, json={"name": "Already revoked"}
    )
    key_id = created.json()["data"]["id"]

    client.delete(f"/api-keys/{key_id}", headers=headers)
    response = client.post(
        f"/api-keys/{key_id}/rotate", headers=headers
    )

    assert response.status_code == 400

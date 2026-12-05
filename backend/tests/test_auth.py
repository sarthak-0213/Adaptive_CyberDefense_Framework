import pytest
from fastapi import status
from pydantic import ValidationError
from app.schemas.auth import UserRegister
from app.services.auth_service import AuthService
from app.services.mtd_service import mtd_service


def test_register_user_success(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "test@defense.com", "password": "securepassword123"}
    )
    assert response.status_code == status.HTTP_201_CREATED
    data = response.json()
    assert data["email"] == "test@defense.com"
    assert data["role"] == "user"
    assert "id" in data


@pytest.mark.parametrize("malicious_role", ["admin", "analyst"])
def test_register_user_rejects_role_escalation(client, malicious_role):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": f"{malicious_role}_attempt@defense.com",
            "password": "securepassword123",
            "role": malicious_role,
        },
    )
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_register_user_invalid_email(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "not-a-valid-email", "password": "securepassword123"},
    )
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_register_user_short_password(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "short@defense.com", "password": "12345"},
    )
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_user_register_schema_and_service_enforce_user_role(db_session):
    with pytest.raises(ValidationError):
        UserRegister(
            email="escalate@defense.com",
            password="securepassword123",
            role="admin",
        )

    user_reg = UserRegister(
        email="service_user@defense.com",
        password="securepassword123",
    )
    user = AuthService.register_user(db_session, user_reg)
    assert user.email == "service_user@defense.com"
    assert user.role == "user"


def test_register_user_duplicate(client):
    # First registration
    client.post(
        "/api/v1/auth/register",
        json={"email": "test@defense.com", "password": "securepassword123"}
    )
    # Second registration
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "test@defense.com", "password": "anotherpassword"}
    )
    assert response.status_code == status.HTTP_400_BAD_REQUEST
    assert response.json()["detail"] == "Email already registered"


def test_login_success(client):
    # Register
    client.post(
        "/api/v1/auth/register",
        json={"email": "test@defense.com", "password": "securepassword123"}
    )
    # Login
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "test@defense.com", "password": "securepassword123"}
    )
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"


def test_login_invalid_credentials(client):
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "nonexistent@defense.com", "password": "wrongpassword"}
    )
    assert response.status_code == status.HTTP_401_UNAUTHORIZED


def test_get_profile_mtd_interception_and_success(client):
    mtd_service.rotate_paths()
    # Register and Login
    client.post(
        "/api/v1/auth/register",
        json={"email": "test@defense.com", "password": "securepassword123"}
    )
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "test@defense.com", "password": "securepassword123"}
    )
    tokens = login_resp.json()
    access_token = tokens["access_token"]
    headers = {"Authorization": f"Bearer {access_token}"}

    # 1. Direct access to `/api/v1/auth/me` should be blocked/404 under MTD.
    #    Use a throwaway X-Forwarded-For IP so the risk engine block does not
    #    fall on the "testclient" host and break the rest of this test.
    direct_resp = client.get(
        "/api/v1/auth/me",
        headers={**headers, "x-forwarded-for": "99.88.77.66"}
    )
    assert direct_resp.status_code == status.HTTP_404_NOT_FOUND

    # 2. Query MTD status to discover active dynamic path (we can query MTD status route)
    status_resp = client.get("/api/v1/mtd/status", headers=headers)
    assert status_resp.status_code == status.HTTP_200_OK
    mtd_data = status_resp.json()
    
    # Locate dynamic route for `/api/v1/auth/me`
    active_routes = mtd_data["active_routes"]
    dynamic_me_path = next(k for k, v in active_routes.items() if v == "/api/v1/auth/me")
    
    # 3. Requesting dynamic path should successfully serve the profile
    dyn_resp = client.get(dynamic_me_path, headers=headers)
    assert dyn_resp.status_code == status.HTTP_200_OK
    assert dyn_resp.json()["email"] == "test@defense.com"


def test_refresh_token_success(client):
    # Register and Login
    client.post(
        "/api/v1/auth/register",
        json={"email": "test@defense.com", "password": "securepassword123"}
    )
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "test@defense.com", "password": "securepassword123"}
    )
    tokens = login_resp.json()
    refresh_token = tokens["refresh_token"]

    # Refresh
    refresh_resp = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token}
    )
    assert refresh_resp.status_code == status.HTTP_200_OK
    new_tokens = refresh_resp.json()
    assert "access_token" in new_tokens
    assert new_tokens["refresh_token"] != refresh_token


def test_logout_and_blacklist(client):
    mtd_service.rotate_paths()
    # Register and Login
    client.post(
        "/api/v1/auth/register",
        json={"email": "test@defense.com", "password": "securepassword123"}
    )
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "test@defense.com", "password": "securepassword123"}
    )
    tokens = login_resp.json()
    access_token = tokens["access_token"]
    refresh_token = tokens["refresh_token"]

    # Discover dynamic logout path
    headers = {"Authorization": f"Bearer {access_token}"}
    status_resp = client.get("/api/v1/mtd/status", headers=headers)
    active_routes = status_resp.json()["active_routes"]
    dynamic_logout_path = next(k for k, v in active_routes.items() if v == "/api/v1/auth/logout")

    # Logout
    logout_resp = client.post(
        dynamic_logout_path,
        json={"refresh_token": refresh_token},
        headers=headers
    )
    assert logout_resp.status_code == status.HTTP_200_OK

    # Try profile using same access token (should fail because blacklisted)
    dynamic_me_path = next(k for k, v in active_routes.items() if v == "/api/v1/auth/me")
    me_resp = client.get(dynamic_me_path, headers=headers)
    assert me_resp.status_code == status.HTTP_401_UNAUTHORIZED

    # Try refreshing token using blacklisted refresh token (should fail)
    refresh_resp = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token}
    )
    assert refresh_resp.status_code == status.HTTP_401_UNAUTHORIZED


def test_authenticate_user_active_lockout_naive_datetime(db_session):
    from datetime import datetime, timedelta, timezone
    from app.core.security import hash_password
    from app.models.user import User

    # SQLite commonly returns naive datetimes stored in UTC
    naive_future = (datetime.now(timezone.utc) + timedelta(minutes=10)).replace(tzinfo=None)
    user = User(
        email="naive_locked@defense.com",
        hashed_password=hash_password("CorrectPass123!"),
        role="user",
        failed_logins=5,
        locked_until=naive_future,
    )
    db_session.add(user)
    db_session.flush()

    with pytest.raises(ValueError, match="Account is temporarily locked"):
        AuthService.authenticate_user(db_session, "naive_locked@defense.com", "CorrectPass123!")


def test_authenticate_user_active_lockout_aware_datetime(db_session):
    from datetime import datetime, timedelta, timezone
    from app.core.security import hash_password
    from app.models.user import User

    # Timezone-aware datetime with non-UTC offset (+05:30) still in the future
    ist = timezone(timedelta(hours=5, minutes=30))
    aware_future = datetime.now(ist) + timedelta(minutes=10)
    user = User(
        email="aware_locked@defense.com",
        hashed_password=hash_password("CorrectPass123!"),
        role="user",
        failed_logins=5,
        locked_until=aware_future,
    )
    db_session.add(user)
    db_session.flush()

    with pytest.raises(ValueError, match="Account is temporarily locked"):
        AuthService.authenticate_user(db_session, "aware_locked@defense.com", "CorrectPass123!")


def test_authenticate_user_expired_lockout_resets_counters(db_session):
    from datetime import datetime, timedelta, timezone
    from app.core.security import hash_password
    from app.models.user import User

    # Naive past datetime (expired lockout)
    naive_past = (datetime.now(timezone.utc) - timedelta(minutes=5)).replace(tzinfo=None)
    user = User(
        email="expired_lock@defense.com",
        hashed_password=hash_password("CorrectPass123!"),
        role="user",
        failed_logins=5,
        locked_until=naive_past,
    )
    db_session.add(user)
    db_session.commit()

    authenticated = AuthService.authenticate_user(db_session, "expired_lock@defense.com", "CorrectPass123!")
    assert authenticated.id == user.id
    assert authenticated.failed_logins == 0
    assert authenticated.locked_until is None


def test_authenticate_user_expired_aware_lockout_allows_login(db_session):
    from datetime import datetime, timedelta, timezone
    from app.core.security import hash_password
    from app.models.user import User

    ist = timezone(timedelta(hours=5, minutes=30))
    aware_past = datetime.now(ist) - timedelta(minutes=5)
    user = User(
        email="aware_expired@defense.com",
        hashed_password=hash_password("CorrectPass123!"),
        role="user",
        failed_logins=3,
        locked_until=aware_past,
    )
    db_session.add(user)
    db_session.flush()

    authenticated = AuthService.authenticate_user(db_session, "aware_expired@defense.com", "CorrectPass123!")
    assert authenticated.id == user.id
    assert authenticated.failed_logins == 0
    assert authenticated.locked_until is None

import os
import json
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.core.database import Base, engine
from app.core.logging import setup_logging
from app.routers.auth import router as auth_router
from app.routers.mtd import router as mtd_router
from app.routers.alerts import router as alerts_router
from app.routers.security_analytics import router as security_analytics_router
from app.routers.notifications import router as notifications_router
from app.routers.audit import router as audit_router
from app.routers.rbac import router as rbac_router
from app.routers.reports import router as reports_router
from app.routers.settings import router as settings_router
from app.routers.gateway import router as gateway_router
from app.routers.security_assessment import router as security_assessment_router
from app.services.mtd_service import mtd_service


from slowapi.errors import RateLimitExceeded
from slowapi import _rate_limit_exceeded_handler
from app.core.rate_limit import limiter

# Setup logging config
setup_logging()
logger = logging.getLogger("app")


# Frontends that are always allowed to call this API
DEFAULT_FRONTEND_ORIGINS = [
    "https://test-web-frontend-rzl3.onrender.com",
    "http://localhost:3000",
    "http://localhost:5173",
]


# def build_cors_origins() -> list[str]:
#     """Merge origins from settings, the FRONTEND_URL env var, and the defaults."""
#     raw = getattr(settings, "BACKEND_CORS_ORIGINS", None) or []
#     if isinstance(raw, str):
#         raw = raw.split(",")

#     candidates = list(raw)
#     frontend_url = os.environ.get("FRONTEND_URL")
#     if frontend_url:
#         candidates.extend(frontend_url.split(","))
#     candidates.extend(DEFAULT_FRONTEND_ORIGINS)

#     origins: list[str] = []
#     for origin in candidates:
#         cleaned = str(origin).strip().rstrip("/")
#         if cleaned and cleaned not in origins:
#             origins.append(cleaned)
#     return origins

def build_cors_origins() -> list[str]:
    """Merge origins from settings, the FRONTEND_URL env var, and the defaults."""
    raw = getattr(settings, "BACKEND_CORS_ORIGINS", None) or []
    if isinstance(raw, str):
        raw = raw.strip()
        if raw.startswith("["):
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                raw = []
        else:
            raw = raw.split(",")

    candidates = list(raw)
    frontend_url = os.environ.get("FRONTEND_URL")
    if frontend_url:
        candidates.extend(frontend_url.split(","))
    candidates.extend(DEFAULT_FRONTEND_ORIGINS)

    origins: list[str] = []
    for origin in candidates:
        cleaned = str(origin).strip().rstrip("/")
        if cleaned and cleaned not in origins:
            origins.append(cleaned)
    return origins

def get_client_ip(request: Request) -> str:
    x_forwarded_for = request.headers.get("x-forwarded-for")
    if x_forwarded_for:
        return x_forwarded_for.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup actions
    logger.info("Initializing database tables...")
    import app.models
    Base.metadata.create_all(bind=engine)

    def _init_roles_and_permissions():
        from app.core.database import SessionLocal
        from app.models.rbac import Role, Permission
        from app.core.rbac import ROLE_PERMISSIONS
        db = SessionLocal()
        try:
            for role_name, perms in ROLE_PERMISSIONS.items():
                role = db.query(Role).filter(Role.name == role_name).first()
                if not role:
                    role = Role(name=role_name)
                    db.add(role)
                    db.commit()
                    db.refresh(role)
                for p_name in perms:
                    perm = db.query(Permission).filter(Permission.name == p_name).first()
                    if not perm:
                        perm = Permission(name=p_name)
                        db.add(perm)
                        db.commit()
                        db.refresh(perm)
                    if perm not in role.permissions:
                        role.permissions.append(perm)
            db.commit()
        except Exception as e:
            logger.error(f"Error initializing RBAC: {e}")
        finally:
            db.close()

    if not os.environ.get("TESTING"):
        logger.info("Initializing default roles and permissions...")
        _init_roles_and_permissions()

    if not os.environ.get("TESTING"):
        logger.info("Starting MTD rotation scheduler...")
        await mtd_service.start_rotation_scheduler()

    yield

    # Shutdown actions
    if not os.environ.get("TESTING"):
        logger.info("Stopping MTD rotation scheduler...")
        await mtd_service.stop_rotation_scheduler()


app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Adaptive Cyber Defense Framework - Backend Foundation with JWT Auth and Moving Target Defense (MTD)",
    version="1.0.0",
    lifespan=lifespan
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# Middleware order note: the LAST middleware added is the OUTERMOST (runs first on requests).
# Order added here (inner -> outer):
#   1. unhandled_exception_middleware
#   2. mtd_middleware
#   3. threat_blocker_middleware
#   4. CORSMiddleware


# Catch-all for unhandled errors. It sits INSIDE CORSMiddleware, so the 500 response it
# returns still gets CORS headers. Without this, a crash in any router/gateway call is
# sent by Starlette's outer ServerErrorMiddleware with no CORS headers, and the browser
# misreports it as a CORS failure.
@app.middleware("http")
async def unhandled_exception_middleware(request: Request, call_next):
    try:
        return await call_next(request)
    except Exception:
        logger.exception(f"Unhandled error on {request.method} {request.url.path}")
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal Server Error"}
        )


# MTD path translation and honeypot interception middleware
@app.middleware("http")
async def mtd_middleware(request: Request, call_next):
    path = request.url.path

    # Never intercept CORS preflight
    if request.method == "OPTIONS":
        return await call_next(request)

    # Bypass MTD interception for docs and schema
    if path.startswith("/docs") or path.startswith("/redoc") or path.startswith("/openapi.json") or path.startswith("/api/v1/security/blocks"):
        return await call_next(request)

    # 1. Decoy path honeypot trap
    if path in mtd_service.decoy_paths:
        client_host = get_client_ip(request)
        user_agent = request.headers.get("user-agent", "unknown")
        headers = dict(request.headers)

        mtd_service.log_honeypot_trigger(
            path=path,
            ip_address=client_host,
            user_agent=user_agent,
            headers=headers
        )
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Not Found"}
        )

    # 2. Dynamic path decoding/rewriting
    active_routes = mtd_service.get_active_routes()
    if path in active_routes:
        real_path = active_routes[path]
        logger.info(f"MTD Router: translating dynamic path {path} -> {real_path}")

        # Rewrite the ASGI scope path so FastAPI routers match the real endpoint
        request.scope["path"] = real_path
        # Mark request context to identify it went through dynamic translation
        request.state.is_dynamic_route = True

        response = await call_next(request)
        return response

    if mtd_service.is_deprecated_route(path):
        logger.warning(f"Access to deprecated dynamic route: {path}")
        return JSONResponse(
            status_code=status.HTTP_410_GONE,
            content={"detail": "This endpoint has rotated and is no longer available. Please request the new endpoint."}
        )

    # 3. Direct access block for protected paths
    if path in mtd_service.protected_paths:
        if mtd_service.enabled:
            # Under MTD, direct calls to real endpoints are blocked and logged as decoy triggers
            client_host = get_client_ip(request)
            user_agent = request.headers.get("user-agent", "unknown")
            headers = dict(request.headers)

            logger.warning(f"Direct access attempt to protected path {path} blocked.")
            mtd_service.log_honeypot_trigger(
                path=path,
                ip_address=client_host,
                user_agent=user_agent,
                headers=headers
            )
            # Also feed into risk engine as direct_protected_path event
            try:
                from app.core.database import SessionLocal
                from app.services.threat_correlation import threat_correlation
                _db = SessionLocal()
                try:
                    threat_correlation.on_direct_protected_path(
                        db=_db, ip_address=client_host, path=path
                    )
                finally:
                    _db.close()
            except Exception as _e:
                logger.error(f"Risk engine error on direct path: {_e}")
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": "Not Found"}
            )

    # Proceed normally for non-protected paths
    response = await call_next(request)
    return response


# Global IP Threat Blocker Middleware (runs BEFORE MTD middleware in request life-cycle)
@app.middleware("http")
async def threat_blocker_middleware(request: Request, call_next):
    path = request.url.path

    # Never block CORS preflight
    if request.method == "OPTIONS":
        return await call_next(request)

    # Bypass blocking for documentation/schema
    if path.startswith("/docs") or path.startswith("/redoc") or path.startswith("/openapi.json") or path.startswith("/api/v1/security/blocks"):
        return await call_next(request)

    client_host = get_client_ip(request)

    from app.core.database import SessionLocal
    from app.services.threat_mitigation import threat_mitigation_service

    db = SessionLocal()
    try:
        if threat_mitigation_service.is_ip_blocked(db, client_host):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Forbidden"}
            )
    finally:
        db.close()

    response = await call_next(request)
    return response


# CORS configuration: ALWAYS registered, and added LAST so it is the outermost middleware.
# It wraps every response from the middleware above (403/404/410/500) and answers
# OPTIONS preflight requests itself.
cors_origins = build_cors_origins()
allow_all = "*" in cors_origins
logger.info(f"CORS allowed origins: {'ALL' if allow_all else cors_origins}")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[] if allow_all else cors_origins,
    allow_origin_regex=r"https?://.*" if allow_all else None,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Include Routers
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(mtd_router, prefix=settings.API_V1_STR)
app.include_router(alerts_router, prefix=settings.API_V1_STR)
app.include_router(security_analytics_router, prefix=settings.API_V1_STR)
app.include_router(notifications_router, prefix=settings.API_V1_STR)
app.include_router(audit_router, prefix=settings.API_V1_STR)
app.include_router(rbac_router, prefix=settings.API_V1_STR)
app.include_router(reports_router, prefix=settings.API_V1_STR)
app.include_router(settings_router, prefix=settings.API_V1_STR)
app.include_router(security_assessment_router, prefix=settings.API_V1_STR)
app.include_router(gateway_router)


@app.get("/")
def read_root():
    return {
        "status": "online",
        "service": settings.PROJECT_NAME,
        "docs_url": "/docs"
    }
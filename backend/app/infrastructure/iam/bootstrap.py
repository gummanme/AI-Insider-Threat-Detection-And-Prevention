"""Start/stop of the IAM runtime inside the FastAPI lifespan."""
from __future__ import annotations

import structlog

from backend.app.config import settings
from backend.app.infrastructure.iam.container import IamContainer
from backend.app.infrastructure.iam.policy_loader import PolicyStore
from backend.app.infrastructure.iam.runtime import IamRuntime
from backend.app.infrastructure.iam.seed import seed_soc_operators

logger = structlog.get_logger("app.iam.bootstrap")


async def init_iam(app) -> None:
    app.state.iam = None
    if not settings.IAM_ENABLED:
        logger.info("IAM layer disabled (IAM_ENABLED=false)")
        return
    try:
        import redis.asyncio as aioredis
        from backend.app.infrastructure.database.connection import async_session_maker

        if settings.IAM_FAKE_REDIS:
            import fakeredis
            redis = fakeredis.FakeAsyncRedis()
            logger.warning("using in-process fake Redis: state is lost on restart (development only)")
        else:
            redis = aioredis.from_url(settings.REDIS_URL)
        await redis.ping()
        policies = PolicyStore(settings.RESPONSE_POLICY_PATH, settings.AUTHZ_POLICY_PATH)
        container = IamContainer(session_factory=async_session_maker, redis=redis, policies=policies, settings=settings)
        runtime = IamRuntime.build(container)
        created = await seed_soc_operators(async_session_maker, settings.SOC_SEED_PASSWORD)
        if created:
            logger.info("SOC operators seeded", count=created)
        runtime.start_workers(stream=settings.ALERT_STREAM_ENABLED)
        runtime.shadow = await load_shadow_detection(container)
        app.state.iam = runtime
        logger.info("IAM layer started", adapter=container.adapter.name, redis=settings.REDIS_URL)
    except Exception as exc:
        # The rest of the API (and demo mode in the dashboard) keeps working without IAM.
        logger.critical("IAM layer failed to start", error=str(exc))


async def load_shadow_detection(container):
    """Load the deployed model for SHADOW scoring. Fails closed: on any problem shadow scoring is simply off and the
    rest of the API is unaffected. There is no active mode (see Settings.DETECTION_MODE)."""
    if settings.DETECTION_MODE != "shadow":
        logger.info("shadow detection off", mode=settings.DETECTION_MODE)
        return None
    try:
        import pathlib
        from backend.app.application.detection.shadow import ShadowScoringService
        from backend.app.infrastructure.ml.isolation_forest_runtime import IsolationForestRuntime

        path = pathlib.Path(settings.DETECTION_MODEL_MANIFEST)
        if not path.is_absolute():
            path = pathlib.Path(__file__).resolve().parents[4] / path
        from backend.app.application.detection.sessions import RedisOpenSessionStore, SessionBuilder
        service = ShadowScoringService(IsolationForestRuntime.load(path), container.policy_engine,
                                       SessionBuilder(RedisOpenSessionStore(container.redis)))
        async with container.write() as s:
            await service.register(s)
        logger.info("shadow detection loaded", version=service.version, mode="shadow")
        return service
    except Exception as exc:
        logger.error("shadow detection not loaded", error=str(exc))
        return None


async def shutdown_iam(app) -> None:
    rt: IamRuntime | None = getattr(app.state, "iam", None)
    if rt is None:
        return
    await rt.stop_workers()
    try:
        await rt.container.redis.aclose()
    except Exception:  # pragma: no cover
        pass

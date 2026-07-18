import time
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
import structlog

logger = structlog.get_logger("app.api.middleware")

class LoggingMiddleware(BaseHTTPMiddleware):
    """
    Middleware to log details of incoming HTTP requests, response timing,
    and exceptions.
    """
    async def dispatch(self, request: Request, call_next):
        start_time = time.perf_counter()
        
        method = request.method
        path = request.url.path
        client_host = request.client.host if request.client else "unknown"
        
        logger.info(
            "Incoming request",
            method=method,
            path=path,
            client_ip=client_host
        )
        
        try:
            response = await call_next(request)
            duration_ms = (time.perf_counter() - start_time) * 1000
            
            logger.info(
                "Request processed successfully",
                method=method,
                path=path,
                status_code=response.status_code,
                duration_ms=round(duration_ms, 2)
            )
            return response
        except Exception as exc:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.error(
                "Request failed with unhandled exception",
                method=method,
                path=path,
                error=str(exc),
                duration_ms=round(duration_ms, 2)
            )
            raise exc

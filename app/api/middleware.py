"""
API Middleware
Handles authentication, rate limiting, and request validation
"""
import logging
import os
from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader

logger = logging.getLogger(__name__)

# API Key header security
api_key_header = APIKeyHeader(name="x-api-key", auto_error=False)


async def verify_api_key(api_key: str = Security(api_key_header)):
    """
    Verify API key from request header

    Args:
        api_key: API key from x-api-key header

    Raises:
        HTTPException: If API key is invalid or missing

    Returns:
        The API key if valid
    """
    if not api_key:
        logger.warning("Request received without API key")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key. Include 'x-api-key' header."
        )

    expected_api_key = os.getenv("API_KEY", "shfkibskagntwnghtnsdkksjnvknskbnknsdkbg")
    if api_key != expected_api_key:
        logger.warning(f"Invalid API key attempted: {api_key[:10]}...")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid API key"
        )

    return api_key

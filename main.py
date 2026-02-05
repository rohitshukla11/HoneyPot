"""
Main FastAPI Application
Entry point for the Scam Honeypot API
"""
import logging
import os
import sys
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.database import db
from app.api.routes import router

# Configure logging
log_level = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, log_level),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout)
    ]
)

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan manager
    Handles startup and shutdown events
    """
    # Startup
    environment = os.getenv("ENVIRONMENT", "development")
    is_vercel = os.getenv("VERCEL") or os.getenv("VERCEL_ENV")
    gemini_model_name = os.getenv("GEMINI_MODEL_NAME", "gemini-3-flash-preview")

    logger.info("Starting Scam Honeypot API...")
    logger.info(f"Environment: {environment}")
    logger.info(f"Platform: {'Vercel Serverless' if is_vercel else 'Standard'}")
    logger.info(f"Database: TinyDB (Embedded)")
    logger.info(f"LLM Model: Google {gemini_model_name}")

    try:
        # Connect to TinyDB
        await db.connect()
        logger.info("Database connected successfully")
    except Exception as e:
        logger.error(f"Failed to connect to database: {e}")
        # In serverless, don't raise - let it connect lazily on first request
        if not is_vercel:
            raise

    yield

    # Shutdown
    logger.info("Shutting down Scam Honeypot API...")
    try:
        await db.disconnect()
        logger.info("Database disconnected successfully")
    except Exception as e:
        logger.error(f"Error during shutdown: {e}")


# Create FastAPI application
app = FastAPI(
    title="Scam Honeypot API",
    description="""
    AI-powered honeypot system for detecting and extracting intelligence from scam messages.
    """,
    version="1.0.0",
    lifespan=lifespan
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routes
app.include_router(router, tags=["Honeypot"])


# Global exception handler
@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    """Handle uncaught exceptions"""
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    environment = os.getenv("ENVIRONMENT", "development")
    return JSONResponse(
        status_code=500,
        content={
            "status": "error",
            "detail": "Internal server error",
            "message": str(exc) if environment == "development" else "An error occurred"
        }
    )


# Root endpoint
@app.get("/", tags=["Root"])
async def root():
    """Root endpoint with API information"""
    return {
        "service": "Scam Honeypot API",
        "version": "1.0.0",
        "status": "running",
        "docs": "/docs",
        "health": "/health"
    }


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    environment = os.getenv("ENVIRONMENT", "development")
    log_level = os.getenv("LOG_LEVEL", "INFO").lower()

    logger.info(f"Starting server on {host}:{port}")

    uvicorn.run(
        "main:app",
        host=host,
        port=port,
        reload=environment == "development",
        log_level=log_level
    )

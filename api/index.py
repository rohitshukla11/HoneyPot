"""
Vercel serverless function wrapper for FastAPI
"""
import os
import sys
from pathlib import Path

# Add parent directory to path so we can import app modules
sys.path.insert(0, str(Path(__file__).parent.parent))

from main import app

# Export the FastAPI app for Vercel
# Vercel will automatically handle the ASGI application
__all__ = ["app"]

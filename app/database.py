"""
TinyDB database connection and operations
Drop-in replacement for MongoDB with embedded document database
"""
import logging
import os
from typing import Optional, List, Dict, Any
from datetime import datetime
from pathlib import Path
import asyncio
from functools import wraps
from tinydb import TinyDB, Query, where
from tinydb.storages import JSONStorage
from tinydb.middlewares import CachingMiddleware

from app.models import (
    SessionDB, ConversationDB, IntelligenceDB, ScamPatternDB,
    SessionStatus, Message, ExtractedIntelligence, Metadata
)

logger = logging.getLogger(__name__)


def async_wrap(func):
    """Decorator to make sync functions async"""
    @wraps(func)
    async def wrapper(*args, **kwargs):
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, lambda: func(*args, **kwargs))
    return wrapper


class Database:
    """TinyDB database manager"""

    def __init__(self):
        self.db: Optional[TinyDB] = None
        self.sessions_table = None
        self.conversations_table = None
        self.intelligence_table = None
        self.scam_patterns_table = None

        # Use /tmp for Vercel serverless (read-write), fallback to ./data for local
        # Check if we're in Vercel environment
        if os.getenv("VERCEL") or os.getenv("VERCEL_ENV"):
            data_dir = Path("/tmp/data")
        else:
            data_dir = Path("./data")
        
        data_dir.mkdir(exist_ok=True, parents=True)
        self.db_path = data_dir / "scam_honeypot.json"

    async def _ensure_connected(self):
        """Ensure database is connected (lazy connection)"""
        if self.db is None:
            await self.connect()

    async def connect(self):
        """Initialize TinyDB"""
        if self.db is not None:
            return  # Already connected
        
        try:
            # TinyDB with caching middleware for better performance
            self.db = TinyDB(
                str(self.db_path),
                storage=CachingMiddleware(JSONStorage),
                indent=2
            )

            # Get table references
            self.sessions_table = self.db.table('sessions')
            self.conversations_table = self.db.table('conversations')
            self.intelligence_table = self.db.table('intelligence')
            self.scam_patterns_table = self.db.table('scam_patterns')

            logger.info(f"Connected to TinyDB: {self.db_path}")

        except Exception as e:
            logger.error(f"Failed to connect to TinyDB: {e}")
            raise

    async def disconnect(self):
        """Close TinyDB connection"""
        if self.db:
            self.db.close()
            logger.info("Disconnected from TinyDB")

    # ========================================================================
    # Session Operations
    # ========================================================================

    async def create_session(self, session: SessionDB) -> bool:
        """Create a new session"""
        try:
            # Check if session already exists
            Session = Query()
            existing = self.sessions_table.get(Session.sessionId == session.sessionId)

            if existing:
                logger.warning(f"Session already exists: {session.sessionId}")
                return False

            # Convert Pydantic model to dict
            session_dict = session.model_dump(mode='json')

            # Convert datetime objects to ISO format strings
            session_dict['createdAt'] = session_dict['createdAt'].isoformat() if isinstance(session_dict['createdAt'], datetime) else session_dict['createdAt']
            session_dict['updatedAt'] = session_dict['updatedAt'].isoformat() if isinstance(session_dict['updatedAt'], datetime) else session_dict['updatedAt']

            self.sessions_table.insert(session_dict)
            logger.info(f"Created session: {session.sessionId}")
            return True

        except Exception as e:
            logger.error(f"Error creating session: {e}")
            return False

    async def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Get session by ID"""
        try:
            Session = Query()
            session = self.sessions_table.get(Session.sessionId == session_id)
            return session
        except Exception as e:
            logger.error(f"Error getting session {session_id}: {e}")
            return None

    async def update_session(
        self,
        session_id: str,
        update_data: Dict[str, Any]
    ) -> bool:
        """Update session data"""
        try:
            Session = Query()
            update_data["updatedAt"] = datetime.utcnow().isoformat()

            result = self.sessions_table.update(
                update_data,
                Session.sessionId == session_id
            )
            return len(result) > 0
        except Exception as e:
            logger.error(f"Error updating session {session_id}: {e}")
            return False

    async def increment_message_count(self, session_id: str) -> bool:
        """Increment the message count for a session"""
        try:
            Session = Query()
            session = self.sessions_table.get(Session.sessionId == session_id)

            if session:
                new_count = session.get('totalMessagesExchanged', 0) + 1
                self.sessions_table.update(
                    {
                        'totalMessagesExchanged': new_count,
                        'updatedAt': datetime.utcnow().isoformat()
                    },
                    Session.sessionId == session_id
                )
                return True
            return False
        except Exception as e:
            logger.error(f"Error incrementing message count {session_id}: {e}")
            return False

    # ========================================================================
    # Conversation Operations
    # ========================================================================

    async def create_conversation(self, session_id: str) -> bool:
        """Create a new conversation record"""
        try:
            Conversation = Query()
            existing = self.conversations_table.get(Conversation.sessionId == session_id)

            if existing:
                logger.warning(f"Conversation already exists for session: {session_id}")
                return False

            conversation = ConversationDB(
                sessionId=session_id,
                messages=[]
            )

            conv_dict = conversation.model_dump(mode='json')
            conv_dict['createdAt'] = conv_dict['createdAt'].isoformat() if isinstance(conv_dict['createdAt'], datetime) else conv_dict['createdAt']

            self.conversations_table.insert(conv_dict)
            logger.info(f"Created conversation for session: {session_id}")
            return True

        except Exception as e:
            logger.error(f"Error creating conversation: {e}")
            return False

    async def add_message(self, session_id: str, message: Message) -> bool:
        """Add a message to the conversation history"""
        try:
            Conversation = Query()
            conversation = self.conversations_table.get(Conversation.sessionId == session_id)

            if conversation:
                messages = conversation.get('messages', [])
                messages.append(message.model_dump())

                self.conversations_table.update(
                    {'messages': messages},
                    Conversation.sessionId == session_id
                )
                return True
            return False
        except Exception as e:
            logger.error(f"Error adding message to {session_id}: {e}")
            return False

    async def get_conversation(self, session_id: str) -> Optional[List[Message]]:
        """Get conversation history for a session"""
        try:
            Conversation = Query()
            conversation = self.conversations_table.get(Conversation.sessionId == session_id)

            if conversation and "messages" in conversation:
                return [Message(**msg) for msg in conversation["messages"]]
            return []
        except Exception as e:
            logger.error(f"Error getting conversation {session_id}: {e}")
            return []

    # ========================================================================
    # Intelligence Operations
    # ========================================================================

    async def create_intelligence(self, session_id: str) -> bool:
        """Create intelligence record for a session"""
        try:
            Intel = Query()
            existing = self.intelligence_table.get(Intel.sessionId == session_id)

            if existing:
                logger.warning(f"Intelligence record already exists: {session_id}")
                return False

            intelligence = IntelligenceDB(sessionId=session_id)
            intel_dict = intelligence.model_dump(mode='json')
            intel_dict['extractedAt'] = intel_dict['extractedAt'].isoformat() if isinstance(intel_dict['extractedAt'], datetime) else intel_dict['extractedAt']

            self.intelligence_table.insert(intel_dict)
            logger.info(f"Created intelligence record for: {session_id}")
            return True

        except Exception as e:
            logger.error(f"Error creating intelligence record: {e}")
            return False

    async def update_intelligence(
        self,
        session_id: str,
        intelligence: ExtractedIntelligence,
        agent_notes: str = ""
    ) -> bool:
        """Update extracted intelligence"""
        try:
            Intel = Query()
            existing = self.intelligence_table.get(Intel.sessionId == session_id)

            if existing:
                # Merge new data with existing (avoid duplicates)
                intel_dict = intelligence.model_dump()

                for key in ['bankAccounts', 'upiIds', 'phishingLinks', 'phoneNumbers', 'suspiciousKeywords']:
                    existing_list = existing.get(key, [])
                    new_list = intel_dict.get(key, [])
                    merged = list(set(existing_list + new_list))
                    intel_dict[key] = merged

                intel_dict['agentNotes'] = agent_notes
                intel_dict['extractedAt'] = datetime.utcnow().isoformat()

                self.intelligence_table.update(
                    intel_dict,
                    Intel.sessionId == session_id
                )
                return True
            return False
        except Exception as e:
            logger.error(f"Error updating intelligence {session_id}: {e}")
            return False

    async def get_intelligence(self, session_id: str) -> Optional[IntelligenceDB]:
        """Get extracted intelligence for a session"""
        try:
            Intel = Query()
            intelligence = self.intelligence_table.get(Intel.sessionId == session_id)

            if intelligence:
                return IntelligenceDB(**intelligence)
            return None
        except Exception as e:
            logger.error(f"Error getting intelligence {session_id}: {e}")
            return None

    # ========================================================================
    # Scam Pattern Operations
    # ========================================================================

    async def add_scam_pattern(self, pattern: ScamPatternDB) -> bool:
        """Add or update a scam pattern"""
        try:
            Pattern = Query()
            existing = self.scam_patterns_table.get(Pattern.pattern == pattern.pattern)

            pattern_dict = pattern.model_dump(mode='json')
            pattern_dict['lastSeen'] = pattern_dict['lastSeen'].isoformat() if isinstance(pattern_dict['lastSeen'], datetime) else pattern_dict['lastSeen']

            if existing:
                # Update existing pattern
                pattern_dict['timesDetected'] = existing.get('timesDetected', 0) + 1
                self.scam_patterns_table.update(
                    pattern_dict,
                    Pattern.pattern == pattern.pattern
                )
            else:
                # Insert new pattern
                self.scam_patterns_table.insert(pattern_dict)

            return True
        except Exception as e:
            logger.error(f"Error adding scam pattern: {e}")
            return False

    async def get_scam_patterns(self, category: Optional[str] = None) -> List[Dict]:
        """Get scam patterns, optionally filtered by category"""
        try:
            if category:
                Pattern = Query()
                patterns = self.scam_patterns_table.search(Pattern.category == category)
            else:
                patterns = self.scam_patterns_table.all()

            return patterns[:100]  # Limit to 100 results
        except Exception as e:
            logger.error(f"Error getting scam patterns: {e}")
            return []


# Global database instance
db = Database()


async def get_database() -> Database:
    """Dependency injection for database"""
    await db._ensure_connected()
    return db

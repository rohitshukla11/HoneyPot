"""
Callback Handler Module
Handles sending final results to the GUVI evaluation endpoint
"""
import logging
import httpx
import os
from typing import Optional
from app.models import FinalResultPayload, ExtractedIntelligence

logger = logging.getLogger(__name__)


class CallbackHandler:
    """Handles callbacks to GUVI endpoint"""

    def __init__(self):
        self.callback_url = os.getenv("GUVI_CALLBACK_URL", "https://hackathon.guvi.in/api/updateHoneyPotFinalResult")
        self.timeout = int(os.getenv("GUVI_CALLBACK_TIMEOUT", "10"))
        self.enabled = os.getenv("AUTO_CALLBACK_ENABLED", "True").lower() in ("true", "1", "yes")

    async def send_final_result(
        self,
        session_id: str,
        scam_detected: bool,
        total_messages: int,
        intelligence: ExtractedIntelligence,
        agent_notes: str
    ) -> bool:
        """
        Send final results to GUVI evaluation endpoint

        Args:
            session_id: Unique session identifier
            scam_detected: Whether scam was confirmed
            total_messages: Total messages exchanged
            intelligence: Extracted intelligence data
            agent_notes: Summary of scammer behavior

        Returns:
            True if callback successful, False otherwise
        """
        if not self.enabled:
            logger.info("Callback disabled in configuration")
            return False

        try:
            # Create payload
            payload = FinalResultPayload(
                sessionId=session_id,
                scamDetected=scam_detected,
                totalMessagesExchanged=total_messages,
                extractedIntelligence=intelligence,
                agentNotes=agent_notes
            )

            logger.info(f"Sending final result for session {session_id} to GUVI")
            logger.debug(f"Payload: {payload.model_dump_json()}")

            # Send HTTP POST request
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(
                    self.callback_url,
                    json=payload.model_dump(),
                    headers={"Content-Type": "application/json"}
                )

                response.raise_for_status()

                logger.info(
                    f"Successfully sent callback for session {session_id}. "
                    f"Status: {response.status_code}"
                )

                # Log response if available
                try:
                    response_data = response.json()
                    logger.debug(f"GUVI response: {response_data}")
                except:
                    logger.debug(f"GUVI response (text): {response.text}")

                return True

        except httpx.TimeoutException:
            logger.error(
                f"Callback timed out after {self.timeout}s for session {session_id}"
            )
            return False

        except httpx.HTTPStatusError as e:
            logger.error(
                f"Callback HTTP error for session {session_id}: "
                f"{e.response.status_code} - {e.response.text}"
            )
            return False

        except Exception as e:
            logger.error(f"Error sending callback for session {session_id}: {e}")
            return False

    async def send_final_result_from_db(
        self,
        session_id: str,
        db
    ) -> bool:
        """
        Send final result using data from database

        Args:
            session_id: Session ID to send
            db: Database instance

        Returns:
            True if successful
        """
        try:
            # Get session data
            session = await db.get_session(session_id)
            if not session:
                logger.error(f"Session {session_id} not found in database")
                return False

            # Get intelligence data
            intelligence_db = await db.get_intelligence(session_id)
            if not intelligence_db:
                logger.warning(f"No intelligence data for session {session_id}")
                intelligence = ExtractedIntelligence()
                agent_notes = "No intelligence extracted"
            else:
                intelligence = ExtractedIntelligence(
                    bankAccounts=intelligence_db.bankAccounts,
                    upiIds=intelligence_db.upiIds,
                    phishingLinks=intelligence_db.phishingLinks,
                    phoneNumbers=intelligence_db.phoneNumbers,
                    suspiciousKeywords=intelligence_db.suspiciousKeywords
                )
                agent_notes = intelligence_db.agentNotes

            # Send callback
            return await self.send_final_result(
                session_id=session_id,
                scam_detected=session.get("scamDetected", False),
                total_messages=session.get("totalMessagesExchanged", 0),
                intelligence=intelligence,
                agent_notes=agent_notes
            )

        except Exception as e:
            logger.error(f"Error sending callback from DB for session {session_id}: {e}")
            return False

    def validate_payload(self, payload: FinalResultPayload) -> bool:
        """
        Validate payload before sending

        Args:
            payload: Payload to validate

        Returns:
            True if valid
        """
        try:
            # Check required fields
            if not payload.sessionId:
                logger.error("Invalid payload: missing sessionId")
                return False

            if payload.totalMessagesExchanged < 0:
                logger.error("Invalid payload: negative message count")
                return False

            # Validate intelligence structure
            if not isinstance(payload.extractedIntelligence, ExtractedIntelligence):
                logger.error("Invalid payload: bad intelligence structure")
                return False

            return True

        except Exception as e:
            logger.error(f"Error validating payload: {e}")
            return False


# Global callback handler instance
callback_handler = CallbackHandler()


def get_callback_handler() -> CallbackHandler:
    """Get the callback handler instance"""
    return callback_handler

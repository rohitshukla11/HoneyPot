"""
API Routes
Main endpoint for honeypot message handling
"""
import logging
from fastapi import APIRouter, Depends, HTTPException, status
from datetime import datetime

from app.models import (
    HoneypotRequest, HoneypotResponse, Message,
    SessionDB, SessionStatus, ExtractedIntelligence
)
from app.api.middleware import verify_api_key
from app.database import get_database, Database
from app.core.scam_detector import get_scam_detector, ScamDetector
from app.core.ai_agent import get_conversation_agent, ConversationAgent, PersonaManager
from app.core.intelligence_extractor import get_intelligence_extractor, IntelligenceExtractor
from app.core.callback_handler import get_callback_handler, CallbackHandler

logger = logging.getLogger(__name__)

router = APIRouter()


@router.post(
    "/api/honeypot",
    response_model=HoneypotResponse,
    status_code=status.HTTP_200_OK,
    summary="Honeypot Message Handler",
    description="Main endpoint for processing suspected scam messages"
)
async def handle_honeypot_message(
    request: HoneypotRequest,
    api_key: str = Depends(verify_api_key),
    db: Database = Depends(get_database),
    scam_detector: ScamDetector = Depends(get_scam_detector),
    agent: ConversationAgent = Depends(get_conversation_agent),
    extractor: IntelligenceExtractor = Depends(get_intelligence_extractor),
    callback: CallbackHandler = Depends(get_callback_handler)
):
    """
    Process incoming message and respond appropriately

    This endpoint:
    1. Detects scam intent in the message
    2. Activates AI agent if scam detected
    3. Generates appropriate response
    4. Extracts intelligence
    5. Manages session state
    6. Sends callback when engagement completes
    """
    session_id = request.sessionId
    logger.info(f"Processing message for session: {session_id}")

    try:
        # ====================================================================
        # 1. Check if session exists, create if not
        # ====================================================================
        session = await db.get_session(session_id)
        is_new_session = session is None

        if is_new_session:
            logger.info(f"New session detected: {session_id}")

            # Detect scam intent in first message
            detection_result = await scam_detector.detect_scam(
                message=request.message,
                conversation_history=request.conversationHistory
            )

            # Create session
            new_session = SessionDB(
                sessionId=session_id,
                status=SessionStatus.ACTIVE,
                scamDetected=detection_result.isScam,
                scamConfidence=detection_result.confidence,
                scamCategory=detection_result.category,
                totalMessagesExchanged=0,
                metadata=request.metadata
            )

            await db.create_session(new_session)
            await db.create_conversation(session_id)
            await db.create_intelligence(session_id)

            # Store first message
            await db.add_message(session_id, request.message)
            await db.increment_message_count(session_id)

            # If not a scam, just acknowledge politely
            if not scam_detector.should_activate_agent(detection_result):
                logger.info(f"No scam detected, responding normally")
                return HoneypotResponse(
                    status="success",
                    reply="Thank you for contacting me. How can I help you?"
                )

            # Select persona for this scam type
            persona = PersonaManager.select_persona(detection_result.category)
            await db.update_session(session_id, {"agentPersona": persona["key"]})

            # Generate initial response
            agent_decision = await agent.generate_response(
                message=request.message,
                conversation_history=[request.message],
                persona=persona,
                scam_category=detection_result.category,
                current_intelligence=None
            )

            # Store agent response
            agent_message = Message(
                sender="user",
                text=agent_decision.response,
                timestamp=int(datetime.utcnow().timestamp() * 1000)
            )
            await db.add_message(session_id, agent_message)

            logger.info(f"Agent activated for session {session_id}")

            return HoneypotResponse(
                status="success",
                reply=agent_decision.response
            )

        # ====================================================================
        # 2. Handle ongoing conversation
        # ====================================================================
        else:
            logger.info(f"Continuing session: {session_id}")

            # Store incoming message
            await db.add_message(session_id, request.message)
            await db.increment_message_count(session_id)

            # Get conversation history
            conversation_history = await db.get_conversation(session_id)

            # Get session details
            session = await db.get_session(session_id)

            # Check if session is already terminated
            if session.get("status") == SessionStatus.TERMINATED.value:
                logger.info(f"Session {session_id} already terminated")
                return HoneypotResponse(
                    status="success",
                    reply="Thank you for your message."
                )

            # Extract intelligence continuously
            intelligence = await extractor.extract_intelligence(conversation_history)
            await db.update_intelligence(session_id, intelligence)

            # Get current intelligence summary
            intelligence_summary = intelligence.model_dump_json()

            # Get persona from session
            persona_key = session.get("agentPersona", "cautious_user")
            persona = PersonaManager.PERSONAS.get(
                persona_key,
                PersonaManager.PERSONAS["cautious_user"]
            )
            persona["key"] = persona_key

            # Generate response
            agent_decision = await agent.generate_response(
                message=request.message,
                conversation_history=conversation_history,
                persona=persona,
                scam_category=session.get("scamCategory", "unknown"),
                current_intelligence=intelligence_summary
            )

            # Store agent response
            agent_message = Message(
                sender="user",
                text=agent_decision.response,
                timestamp=int(datetime.utcnow().timestamp() * 1000)
            )
            await db.add_message(session_id, agent_message)

            # Check if we should terminate
            if agent_decision.shouldTerminate:
                logger.info(f"Terminating session {session_id}")

                # Update session status
                await db.update_session(session_id, {
                    "status": SessionStatus.COMPLETED.value
                })

                # Generate final agent notes
                agent_notes = await extractor.generate_agent_notes(
                    conversation_history=conversation_history,
                    intelligence=intelligence
                )

                # Update intelligence with notes
                await db.update_intelligence(
                    session_id,
                    intelligence,
                    agent_notes
                )

                # Send callback to GUVI
                callback_success = await callback.send_final_result(
                    session_id=session_id,
                    scam_detected=session.get("scamDetected", False),
                    total_messages=session.get("totalMessagesExchanged", 0) + 1,
                    intelligence=intelligence,
                    agent_notes=agent_notes
                )

                if callback_success:
                    logger.info(f"Callback sent successfully for session {session_id}")
                else:
                    logger.error(f"Callback failed for session {session_id}")

            return HoneypotResponse(
                status="success",
                reply=agent_decision.response
            )

    except Exception as e:
        logger.error(f"Error processing message for session {session_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error processing message"
        )


@router.get(
    "/health",
    summary="Health Check",
    description="Check if the API is running"
)
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "service": "Scam Honeypot API",
        "version": "1.0.0"
    }


@router.get(
    "/api/session/{session_id}",
    summary="Get Session Details",
    description="Retrieve details about a session (for debugging)"
)
async def get_session_details(
    session_id: str,
    api_key: str = Depends(verify_api_key),
    db: Database = Depends(get_database)
):
    """Get session details"""
    try:
        session = await db.get_session(session_id)
        if not session:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Session not found"
            )

        conversation = await db.get_conversation(session_id)
        intelligence = await db.get_intelligence(session_id)

        return {
            "session": session,
            "conversation": [msg.model_dump() for msg in conversation] if conversation else [],
            "intelligence": intelligence.model_dump() if intelligence else None
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error retrieving session {session_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error retrieving session"
        )

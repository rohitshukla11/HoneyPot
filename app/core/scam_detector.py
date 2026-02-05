"""
Scam Detection Module
Uses AI-powered analysis to detect scam intent in messages
"""
import logging
import json
import os
from typing import List, Optional
from app.models import Message, ScamDetectionResult, ScamCategory
from app.utils.llm_client import get_llm_client
from app.utils.patterns import quick_scam_check

logger = logging.getLogger(__name__)


class ScamDetector:
    """AI-powered scam detection system"""

    def __init__(self):
        self.llm_client = get_llm_client()
        self.confidence_threshold = float(os.getenv("SCAM_CONFIDENCE_THRESHOLD", "0.7"))

    async def detect_scam(
        self,
        message: Message,
        conversation_history: Optional[List[Message]] = None
    ) -> ScamDetectionResult:
        """
        Detect if a message is a scam attempt

        Args:
            message: The message to analyze
            conversation_history: Previous messages for context

        Returns:
            ScamDetectionResult with detection details
        """
        try:
            # Quick pattern-based pre-check
            quick_check = quick_scam_check(message.text)
            logger.info(f"Quick scam check result: {quick_check}")

            # Prepare conversation context for LLM
            context_messages = []
            if conversation_history:
                for msg in conversation_history[-5:]:  # Last 5 messages
                    context_messages.append({
                        "role": "user" if msg.sender == "scammer" else "assistant",
                        "content": msg.text
                    })

            # Use LLM for detailed analysis
            analysis_response = await self.llm_client.analyze_scam_intent(
                message=message.text,
                conversation_history=context_messages
            )

            if not analysis_response:
                logger.warning("LLM analysis failed, using fallback detection")
                return self._fallback_detection(message.text, quick_check)

            # Parse LLM response
            try:
                analysis = json.loads(analysis_response)

                result = ScamDetectionResult(
                    isScam=analysis.get("isScam", False),
                    confidence=float(analysis.get("confidence", 0.0)),
                    category=ScamCategory(analysis.get("category", "unknown")),
                    reasoning=analysis.get("reasoning", ""),
                    indicators=analysis.get("indicators", [])
                )

                logger.info(
                    f"Scam detection: isScam={result.isScam}, "
                    f"confidence={result.confidence:.2f}, "
                    f"category={result.category}"
                )

                return result

            except (json.JSONDecodeError, ValueError) as e:
                logger.error(f"Failed to parse LLM response: {e}")
                return self._fallback_detection(message.text, quick_check)

        except Exception as e:
            logger.error(f"Error in scam detection: {e}")
            return self._fallback_detection(message.text, False)

    def _fallback_detection(
        self,
        message_text: str,
        quick_check: bool
    ) -> ScamDetectionResult:
        """
        Fallback detection when LLM is unavailable

        Args:
            message_text: The message text
            quick_check: Result from pattern-based check

        Returns:
            ScamDetectionResult based on pattern matching
        """
        indicators = []
        confidence = 0.0

        # Check for urgency
        urgency_words = ['urgent', 'immediately', 'now', 'today', 'asap', 'hurry']
        if any(word in message_text.lower() for word in urgency_words):
            indicators.append("urgency_tactics")
            confidence += 0.3

        # Check for financial requests
        financial_words = ['account', 'bank', 'payment', 'upi', 'verify', 'otp', 'cvv', 'pin']
        if any(word in message_text.lower() for word in financial_words):
            indicators.append("financial_request")
            confidence += 0.3

        # Check for threats
        threat_words = ['blocked', 'suspended', 'legal action', 'police', 'arrest', 'fine']
        if any(word in message_text.lower() for word in threat_words):
            indicators.append("threatening_language")
            confidence += 0.3

        # Check for offers
        offer_words = ['won', 'winner', 'prize', 'lottery', 'free', 'reward', 'gift']
        if any(word in message_text.lower() for word in offer_words):
            indicators.append("too_good_to_be_true")
            confidence += 0.3

        confidence = min(confidence, 1.0)
        is_scam = confidence >= self.confidence_threshold or quick_check

        # Determine category based on indicators
        category = ScamCategory.UNKNOWN
        if "financial_request" in indicators and "urgency_tactics" in indicators:
            category = ScamCategory.BANK_FRAUD
        elif "too_good_to_be_true" in indicators:
            category = ScamCategory.LOTTERY_SCAM
        elif any(word in message_text.lower() for word in ['link', 'click', 'http']):
            category = ScamCategory.PHISHING

        return ScamDetectionResult(
            isScam=is_scam,
            confidence=confidence,
            category=category,
            reasoning="Pattern-based detection (LLM unavailable)",
            indicators=indicators
        )

    def should_activate_agent(self, detection_result: ScamDetectionResult) -> bool:
        """
        Determine if the AI agent should be activated

        Args:
            detection_result: Result from scam detection

        Returns:
            True if agent should engage, False otherwise
        """
        # Activate if scam is detected with sufficient confidence
        if detection_result.isScam and detection_result.confidence >= self.confidence_threshold:
            logger.info("Agent activation criteria met")
            return True

        logger.info(
            f"Agent not activated: isScam={detection_result.isScam}, "
            f"confidence={detection_result.confidence:.2f} "
            f"(threshold={self.confidence_threshold})"
        )
        return False


# Global detector instance
scam_detector = ScamDetector()


def get_scam_detector() -> ScamDetector:
    """Get the scam detector instance"""
    return scam_detector

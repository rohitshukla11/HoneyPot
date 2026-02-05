"""
AI Agent Module
Manages conversational engagement with scammers using adaptive personas
"""
import logging
import os
import random
from typing import List, Optional
from app.models import Message, AgentDecision, ScamCategory
from app.utils.llm_client import get_llm_client

logger = logging.getLogger(__name__)


class PersonaManager:
    """Manages different personas the agent can adopt"""

    PERSONAS = {
        "elderly_user": {
            "description": "A 65+ year old person, not tech-savvy, trusting, slightly confused by technology",
            "traits": [
                "Uses simple language",
                "Asks for clarification often",
                "Shows concern about technology",
                "Trusting but cautious",
                "Makes occasional mistakes"
            ],
            "sample_responses": [
                "I don't understand... what do you mean?",
                "My grandson usually helps me with these things",
                "Is this safe? I don't want any problems",
            ]
        },
        "busy_professional": {
            "description": "A working professional, somewhat stressed, wants quick solutions",
            "traits": [
                "Direct communication",
                "Time-conscious",
                "Slightly impatient",
                "Practical minded",
                "Technology aware but distracted"
            ],
            "sample_responses": [
                "Can you make this quick? I'm in a meeting",
                "What exactly do I need to do?",
                "Is this really necessary right now?",
            ]
        },
        "student": {
            "description": "A college student, tech-savvy but inexperienced with banking",
            "traits": [
                "Casual language",
                "Uses some slang",
                "Questions suspicious things",
                "Budget conscious",
                "Social media aware"
            ],
            "sample_responses": [
                "Wait what? This sounds weird",
                "How do I know this is legit?",
                "Can I check with my parents first?",
            ]
        },
        "cautious_user": {
            "description": "A careful person who is aware of scams but plays along",
            "traits": [
                "Asks many verification questions",
                "Wants official confirmation",
                "Mentions security concerns",
                "Takes time to decide",
                "Requests documentation"
            ],
            "sample_responses": [
                "Can you give me your employee ID?",
                "How do I verify you're really from the bank?",
                "Let me call the official number to confirm",
            ]
        }
    }

    @staticmethod
    def select_persona(scam_category: ScamCategory) -> dict:
        """Select appropriate persona based on scam type"""

        # Map scam categories to preferred personas
        category_mapping = {
            ScamCategory.BANK_FRAUD: ["elderly_user", "busy_professional"],
            ScamCategory.UPI_FRAUD: ["student", "busy_professional"],
            ScamCategory.LOTTERY_SCAM: ["elderly_user", "student"],
            ScamCategory.PHISHING: ["cautious_user", "busy_professional"],
            ScamCategory.FAKE_OFFERS: ["student", "elderly_user"],
            ScamCategory.IMPERSONATION: ["cautious_user", "elderly_user"],
        }

        # Select persona
        preferred = category_mapping.get(scam_category, list(PersonaManager.PERSONAS.keys()))
        persona_key = random.choice(preferred)
        persona = PersonaManager.PERSONAS[persona_key].copy()
        persona["key"] = persona_key

        logger.info(f"Selected persona: {persona_key} for category: {scam_category}")
        return persona


class ConversationAgent:
    """AI agent for engaging with scammers"""

    def __init__(self):
        self.llm_client = get_llm_client()
        self.persona_manager = PersonaManager()

    async def generate_response(
        self,
        message: Message,
        conversation_history: List[Message],
        persona: dict,
        scam_category: ScamCategory,
        current_intelligence: Optional[str] = None
    ) -> AgentDecision:
        """
        Generate an appropriate response to the scammer

        Args:
            message: Latest message from scammer
            conversation_history: Full conversation history
            persona: Selected persona dict
            scam_category: Type of scam detected
            current_intelligence: Previously extracted intelligence

        Returns:
            AgentDecision with response and metadata
        """
        try:
            # Build conversation context
            context_messages = self._build_context(conversation_history)

            # Determine engagement strategy
            strategy = self._determine_strategy(
                len(conversation_history),
                scam_category,
                current_intelligence
            )

            # Generate response using LLM
            response = await self.llm_client.generate_agent_response(
                conversation_history=context_messages,
                persona=persona["description"],
                strategy=strategy,
                extracted_info=current_intelligence
            )

            if not response:
                logger.warning("LLM failed to generate response, using fallback")
                response = self._generate_fallback_response(persona, len(conversation_history))

            # Determine if we should terminate
            should_terminate = await self._should_terminate(
                conversation_history,
                current_intelligence
            )

            decision = AgentDecision(
                shouldEngage=True,
                response=response,
                shouldTerminate=should_terminate,
                reasoning=f"Using {persona['key']} persona with {strategy} strategy"
            )

            logger.info(f"Generated response (terminate={should_terminate})")
            return decision

        except Exception as e:
            logger.error(f"Error generating agent response: {e}")
            return AgentDecision(
                shouldEngage=True,
                response="I don't understand. Can you explain?",
                shouldTerminate=False,
                reasoning="Error fallback"
            )

    def _build_context(self, conversation_history: List[Message]) -> List[dict]:
        """Build conversation context for LLM"""
        context = []
        for msg in conversation_history:
            role = "user" if msg.sender == "scammer" else "assistant"
            context.append({
                "role": role,
                "content": msg.text
            })
        return context

    def _determine_strategy(
        self,
        message_count: int,
        scam_category: ScamCategory,
        current_intelligence: Optional[str]
    ) -> str:
        """
        Determine the engagement strategy based on conversation state

        Args:
            message_count: Number of messages exchanged
            scam_category: Type of scam
            current_intelligence: What we've extracted so far

        Returns:
            Strategy description string
        """
        if message_count <= 2:
            return """Initial engagement - Show curiosity and concern.
            Ask clarifying questions to understand the scam approach."""

        elif message_count <= 5:
            return """Build trust - Express worry and appear vulnerable.
            Show willingness to cooperate but ask for more details.
            Request specific information (account numbers, verification codes, etc.)"""

        elif message_count <= 10:
            return """Deep extraction - Appear convinced but show minor hesitations.
            Ask about specific steps, alternative contact methods, other victims.
            Request verification through their channels (to get more contact info)."""

        elif message_count <= 15:
            return """Sustained engagement - Occasionally raise small doubts.
            Mention technical difficulties to slow down while extracting more intel.
            Ask about their process, timelines, and escalation procedures."""

        else:
            return """Preparation for exit - Show increasing skepticism.
            Mention you want to verify with bank/police.
            Extract any remaining valuable information before terminating."""

    def _generate_fallback_response(self, persona: dict, message_count: int) -> str:
        """Generate a simple fallback response when LLM fails"""

        fallback_responses = {
            "elderly_user": [
                "I'm confused. Can you explain that again?",
                "My grandson told me to be careful. Is this safe?",
                "I don't understand this technology stuff very well.",
            ],
            "busy_professional": [
                "Can you be more specific?",
                "What exactly do I need to do?",
                "How long will this take?",
            ],
            "student": [
                "Wait, what? Can you repeat that?",
                "This seems weird, how do I know it's real?",
                "My bank never asks for this stuff...",
            ],
            "cautious_user": [
                "I need to verify this first.",
                "Can you provide official documentation?",
                "What's your employee ID number?",
            ]
        }

        persona_key = persona.get("key", "cautious_user")
        responses = fallback_responses.get(persona_key, fallback_responses["cautious_user"])

        return random.choice(responses)

    async def _should_terminate(
        self,
        conversation_history: List[Message],
        current_intelligence: Optional[str]
    ) -> bool:
        """
        Determine if the conversation should be terminated

        Args:
            conversation_history: Full conversation
            current_intelligence: Extracted intelligence so far

        Returns:
            True if should terminate
        """
        message_count = len(conversation_history)

        # Hard limits
        max_engagement_messages = int(os.getenv("MAX_ENGAGEMENT_MESSAGES", "25"))
        min_engagement_messages = int(os.getenv("MIN_ENGAGEMENT_MESSAGES", "5"))

        if message_count >= max_engagement_messages:
            logger.info("Max message limit reached, terminating")
            return True

        if message_count < min_engagement_messages:
            return False

        # Use LLM to decide based on conversation quality
        try:
            should_terminate = await self.llm_client.should_terminate_session(
                conversation_history=self._build_context(conversation_history),
                extracted_intelligence=current_intelligence or "None",
                message_count=message_count
            )
            return should_terminate
        except Exception as e:
            logger.error(f"Error checking termination: {e}")
            # Default to continuing unless near max
            max_engagement_messages = int(os.getenv("MAX_ENGAGEMENT_MESSAGES", "25"))
            return message_count >= (max_engagement_messages - 3)


# Global agent instance
conversation_agent = ConversationAgent()


def get_conversation_agent() -> ConversationAgent:
    """Get the conversation agent instance"""
    return conversation_agent

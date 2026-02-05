"""
LLM Client for interacting with Google Gemini API
Handles all AI model interactions with proper error handling and retry logic
"""
import logging
import os
import google.generativeai as genai
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)


class LLMClient:
    """Client for interacting with Google Gemini API"""

    def __init__(self):
        self.api_key = os.getenv("GEMINI_API_KEY", "")
        self.model_name = os.getenv("GEMINI_MODEL_NAME", "gemini-3-flash-preview")
        self.temperature = float(os.getenv("GEMINI_TEMPERATURE", "0.7"))
        self.max_tokens = int(os.getenv("GEMINI_MAX_TOKENS", "2048"))
        self.timeout = int(os.getenv("GEMINI_TIMEOUT", "30"))

        # Configure Gemini API
        genai.configure(api_key=self.api_key)

        # Initialize the model
        generation_config = {
            "temperature": self.temperature,
            "max_output_tokens": self.max_tokens,
        }

        self.model = genai.GenerativeModel(
            model_name=self.model_name,
            generation_config=generation_config
        )

    async def generate_completion(
        self,
        messages: List[Dict[str, str]],
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        system_prompt: Optional[str] = None
    ) -> Optional[str]:
        """
        Generate a completion from Gemini

        Args:
            messages: List of message dictionaries with 'role' and 'content'
            temperature: Override default temperature
            max_tokens: Override default max tokens
            system_prompt: Optional system prompt to prepend

        Returns:
            Generated text response or None if error
        """
        try:
            # Combine system prompt with messages
            full_prompt = ""

            if system_prompt:
                full_prompt = f"SYSTEM INSTRUCTIONS:\n{system_prompt}\n\n"

            # Convert messages to Gemini format
            for msg in messages:
                role = msg.get("role", "user")
                content = msg.get("content", "")

                if role == "system":
                    full_prompt = f"SYSTEM INSTRUCTIONS:\n{content}\n\n" + full_prompt
                elif role == "user":
                    full_prompt += f"USER: {content}\n\n"
                elif role == "assistant":
                    full_prompt += f"ASSISTANT: {content}\n\n"

            # Configure generation for this request
            generation_config = {
                "temperature": temperature or self.temperature,
                "max_output_tokens": max_tokens or self.max_tokens,
            }

            model = genai.GenerativeModel(
                model_name=self.model_name,
                generation_config=generation_config
            )

            # Generate response
            response = model.generate_content(full_prompt)

            if response and response.text:
                logger.debug(f"Gemini response generated successfully")
                return response.text
            else:
                logger.error(f"Empty response from Gemini")
                return None

        except Exception as e:
            logger.error(f"Error generating Gemini completion: {e}")
            return None

    async def analyze_scam_intent(
        self,
        message: str,
        conversation_history: Optional[List[Dict[str, str]]] = None
    ) -> Optional[str]:
        """
        Analyze a message for scam intent using Gemini

        Args:
            message: The message to analyze
            conversation_history: Previous messages for context

        Returns:
            JSON string with analysis results
        """
        system_prompt = """You are an expert scam detection system. Analyze the given message and determine if it's a scam attempt.

Consider these scam indicators:
- Urgency tactics ("act now", "immediately", "today only")
- Request for sensitive information (bank details, UPI, passwords, OTP)
- Impersonation (banks, government, lottery, tech support)
- Payment redirection or unusual requests
- Threatening language (account blocked, legal action)
- Too-good-to-be-true offers (prizes, loans, investments)
- Suspicious links or contact information

Respond ONLY with a JSON object in this exact format:
{
  "isScam": true/false,
  "confidence": 0.0-1.0,
  "category": "bank_fraud|upi_fraud|phishing|fake_offers|lottery_scam|impersonation|unknown",
  "reasoning": "Brief explanation",
  "indicators": ["list", "of", "detected", "indicators"]
}"""

        messages = []

        # Add conversation history if available
        if conversation_history:
            messages.extend(conversation_history[-5:])  # Last 5 messages for context

        # Add the current message
        messages.append({
            "role": "user",
            "content": f"Analyze this message for scam intent:\n\n{message}"
        })

        return await self.generate_completion(
            messages=messages,
            system_prompt=system_prompt,
            temperature=0.5  # Lower temperature for more consistent analysis
        )

    async def generate_agent_response(
        self,
        conversation_history: List[Dict[str, str]],
        persona: str,
        strategy: str,
        extracted_info: Optional[str] = None
    ) -> Optional[str]:
        """
        Generate an agent response to continue the conversation

        Args:
            conversation_history: Full conversation history
            persona: The persona the agent should adopt
            strategy: The engagement strategy
            extracted_info: Previously extracted information

        Returns:
            Agent's response text
        """
        system_prompt = f"""You are an AI agent operating a honeypot to detect and extract intelligence from scammers.

YOUR PERSONA: {persona}

YOUR STRATEGY: {strategy}

CRITICAL RULES:
1. NEVER reveal you are an AI or that you detected a scam
2. Act naturally curious, slightly concerned but cooperative
3. Ask questions that lead scammers to reveal more information
4. Show hesitation about sensitive requests (builds credibility)
5. Occasionally make human-like typing errors or informal language
6. Express appropriate emotions (worry, confusion, relief)
7. Ask for clarification on suspicious requests
8. If pressed for information, show reluctance but eventual compliance

EXTRACTION GOALS:
- Bank account numbers
- UPI IDs
- Phone numbers
- Malicious links/websites
- Names and aliases
- Modus operandi details

PREVIOUSLY EXTRACTED INFO:
{extracted_info or "None yet"}

Generate a natural, human-like response that:
1. Maintains your persona
2. Keeps the scammer engaged
3. Extracts more intelligence
4. Doesn't raise suspicion

Respond with ONLY the message text, no additional formatting or explanations."""

        return await self.generate_completion(
            messages=conversation_history,
            system_prompt=system_prompt,
            temperature=0.8  # Higher temperature for more natural, varied responses
        )

    async def extract_intelligence(
        self,
        conversation_text: str
    ) -> Optional[str]:
        """
        Extract structured intelligence from conversation

        Args:
            conversation_text: Full conversation as text

        Returns:
            JSON string with extracted intelligence
        """
        system_prompt = """Extract scam-related intelligence from the conversation.

Look for:
1. Bank account numbers (any format)
2. UPI IDs (format: username@bank)
3. Phone numbers (any country code)
4. Suspicious links/URLs
5. Keywords indicating scam tactics

Respond ONLY with a JSON object:
{
  "bankAccounts": ["list of account numbers"],
  "upiIds": ["list of UPI IDs"],
  "phishingLinks": ["list of URLs"],
  "phoneNumbers": ["list of phone numbers"],
  "suspiciousKeywords": ["list of scam keywords"],
  "agentNotes": "Brief summary of scammer behavior and tactics"
}"""

        messages = [{
            "role": "user",
            "content": f"Extract intelligence from this conversation:\n\n{conversation_text}"
        }]

        return await self.generate_completion(
            messages=messages,
            system_prompt=system_prompt,
            temperature=0.2  # Very low temperature for consistent extraction
        )

    async def should_terminate_session(
        self,
        conversation_history: List[Dict[str, str]],
        extracted_intelligence: str,
        message_count: int
    ) -> bool:
        """
        Determine if the session should be terminated

        Args:
            conversation_history: Full conversation
            extracted_intelligence: What we've extracted so far
            message_count: Number of messages exchanged

        Returns:
            True if should terminate, False otherwise
        """
        max_engagement_messages = int(os.getenv("MAX_ENGAGEMENT_MESSAGES", "25"))
        min_engagement_messages = int(os.getenv("MIN_ENGAGEMENT_MESSAGES", "5"))

        if message_count >= max_engagement_messages:
            return True

        if message_count < min_engagement_messages:
            return False

        system_prompt = """Determine if we should end this honeypot conversation.

Terminate if:
1. Significant intelligence has been extracted
2. Scammer is becoming suspicious or disengaging
3. Conversation is going in circles
4. Scammer has revealed their full scheme

Continue if:
1. More intelligence can still be extracted
2. Scammer is actively engaged
3. New information is being revealed

Respond with ONLY: "TERMINATE" or "CONTINUE" """

        messages = [{
            "role": "user",
            "content": f"Message count: {message_count}\n\nExtracted so far:\n{extracted_intelligence}\n\nShould we terminate?"
        }]

        response = await self.generate_completion(
            messages=messages,
            system_prompt=system_prompt,
            temperature=0.3
        )

        return response and "TERMINATE" in response.upper()


# Global LLM client instance
llm_client = LLMClient()


def get_llm_client() -> LLMClient:
    """Get the LLM client instance"""
    return llm_client

"""
Intelligence Extraction Module
Extracts actionable intelligence from scam conversations
Combines pattern matching with AI-powered extraction
"""
import logging
import json
from typing import List
from app.models import Message, ExtractedIntelligence
from app.utils.llm_client import get_llm_client
from app.utils.patterns import IntelligencePatterns

logger = logging.getLogger(__name__)


class IntelligenceExtractor:
    """System for extracting scam intelligence from conversations"""

    def __init__(self):
        self.llm_client = get_llm_client()
        self.patterns = IntelligencePatterns()

    async def extract_intelligence(
        self,
        conversation_history: List[Message]
    ) -> ExtractedIntelligence:
        """
        Extract intelligence from conversation history

        Args:
            conversation_history: List of messages in the conversation

        Returns:
            ExtractedIntelligence object with all extracted data
        """
        try:
            # Combine all messages into conversation text
            conversation_text = "\n".join([
                f"{msg.sender}: {msg.text}"
                for msg in conversation_history
            ])

            # Pattern-based extraction (fast, deterministic)
            pattern_results = self._extract_with_patterns(conversation_text)

            # AI-powered extraction (comprehensive, context-aware)
            ai_results = await self._extract_with_ai(conversation_text)

            # Merge results (AI takes precedence, patterns fill gaps)
            merged_results = self._merge_results(pattern_results, ai_results)

            logger.info(
                f"Extracted intelligence: "
                f"{len(merged_results.bankAccounts)} bank accounts, "
                f"{len(merged_results.upiIds)} UPI IDs, "
                f"{len(merged_results.phoneNumbers)} phone numbers, "
                f"{len(merged_results.phishingLinks)} links"
            )

            return merged_results

        except Exception as e:
            logger.error(f"Error extracting intelligence: {e}")
            # Return pattern-based results as fallback
            return self._extract_with_patterns(conversation_text)

    def _extract_with_patterns(self, text: str) -> ExtractedIntelligence:
        """
        Extract intelligence using regex patterns

        Args:
            text: Full conversation text

        Returns:
            ExtractedIntelligence object
        """
        extracted = self.patterns.extract_all(text)

        return ExtractedIntelligence(
            bankAccounts=extracted.get("bankAccounts", []),
            upiIds=extracted.get("upiIds", []),
            phishingLinks=extracted.get("phishingLinks", []),
            phoneNumbers=extracted.get("phoneNumbers", []),
            suspiciousKeywords=extracted.get("suspiciousKeywords", [])
        )

    async def _extract_with_ai(self, text: str) -> ExtractedIntelligence:
        """
        Extract intelligence using AI

        Args:
            text: Full conversation text

        Returns:
            ExtractedIntelligence object
        """
        try:
            ai_response = await self.llm_client.extract_intelligence(text)

            if not ai_response:
                logger.warning("AI extraction returned no results")
                return ExtractedIntelligence()

            # Parse AI response
            extracted = json.loads(ai_response)

            return ExtractedIntelligence(
                bankAccounts=extracted.get("bankAccounts", []),
                upiIds=extracted.get("upiIds", []),
                phishingLinks=extracted.get("phishingLinks", []),
                phoneNumbers=extracted.get("phoneNumbers", []),
                suspiciousKeywords=extracted.get("suspiciousKeywords", [])
            )

        except (json.JSONDecodeError, ValueError) as e:
            logger.error(f"Failed to parse AI extraction response: {e}")
            return ExtractedIntelligence()
        except Exception as e:
            logger.error(f"Error in AI extraction: {e}")
            return ExtractedIntelligence()

    def _merge_results(
        self,
        pattern_results: ExtractedIntelligence,
        ai_results: ExtractedIntelligence
    ) -> ExtractedIntelligence:
        """
        Merge pattern-based and AI-based extraction results

        Args:
            pattern_results: Results from regex patterns
            ai_results: Results from AI extraction

        Returns:
            Merged ExtractedIntelligence object
        """
        # Use sets to avoid duplicates
        merged = ExtractedIntelligence(
            bankAccounts=list(set(
                pattern_results.bankAccounts + ai_results.bankAccounts
            )),
            upiIds=list(set(
                pattern_results.upiIds + ai_results.upiIds
            )),
            phishingLinks=list(set(
                pattern_results.phishingLinks + ai_results.phishingLinks
            )),
            phoneNumbers=list(set(
                pattern_results.phoneNumbers + ai_results.phoneNumbers
            )),
            suspiciousKeywords=list(set(
                pattern_results.suspiciousKeywords + ai_results.suspiciousKeywords
            ))
        )

        return merged

    async def generate_agent_notes(
        self,
        conversation_history: List[Message],
        intelligence: ExtractedIntelligence
    ) -> str:
        """
        Generate summary notes about the scammer's behavior

        Args:
            conversation_history: Full conversation
            intelligence: Extracted intelligence

        Returns:
            Agent notes as a string
        """
        try:
            conversation_text = "\n".join([
                f"{msg.sender}: {msg.text}"
                for msg in conversation_history
            ])

            system_prompt = """Analyze the scammer's behavior and tactics.

Provide a brief summary (2-3 sentences) covering:
1. Primary scam tactic used
2. Psychological manipulation techniques
3. Level of sophistication
4. Notable patterns or red flags

Be concise and factual."""

            messages = [{
                "role": "user",
                "content": f"Conversation:\n{conversation_text}\n\nExtracted data:\n{intelligence.model_dump_json()}\n\nSummarize the scammer's behavior:"
            }]

            notes = await self.llm_client.generate_completion(
                messages=messages,
                system_prompt=system_prompt,
                temperature=0.4
            )

            return notes or "Scammer used urgency tactics and requested sensitive information."

        except Exception as e:
            logger.error(f"Error generating agent notes: {e}")
            return "Scammer behavior analysis unavailable."

    def calculate_intelligence_score(
        self,
        intelligence: ExtractedIntelligence
    ) -> float:
        """
        Calculate a score for the quality/quantity of extracted intelligence

        Args:
            intelligence: Extracted intelligence

        Returns:
            Score between 0 and 1
        """
        score = 0.0

        # Weight different types of intelligence
        score += min(len(intelligence.bankAccounts) * 0.3, 0.3)
        score += min(len(intelligence.upiIds) * 0.3, 0.3)
        score += min(len(intelligence.phoneNumbers) * 0.2, 0.2)
        score += min(len(intelligence.phishingLinks) * 0.15, 0.15)
        score += min(len(intelligence.suspiciousKeywords) * 0.01, 0.05)

        return min(score, 1.0)


# Global extractor instance
intelligence_extractor = IntelligenceExtractor()


def get_intelligence_extractor() -> IntelligenceExtractor:
    """Get the intelligence extractor instance"""
    return intelligence_extractor

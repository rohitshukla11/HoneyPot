"""
Pydantic models for request/response validation and data structures
"""
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from datetime import datetime
from enum import Enum


class SenderType(str, Enum):
    """Message sender types"""
    SCAMMER = "scammer"
    USER = "user"


class SessionStatus(str, Enum):
    """Session status types"""
    ACTIVE = "active"
    COMPLETED = "completed"
    TERMINATED = "terminated"


class ScamCategory(str, Enum):
    """Types of scam categories"""
    BANK_FRAUD = "bank_fraud"
    UPI_FRAUD = "upi_fraud"
    PHISHING = "phishing"
    FAKE_OFFERS = "fake_offers"
    LOTTERY_SCAM = "lottery_scam"
    IMPERSONATION = "impersonation"
    UNKNOWN = "unknown"


# ============================================================================
# API Request/Response Models
# ============================================================================

class Message(BaseModel):
    """Individual message in a conversation"""
    sender: SenderType
    text: str
    timestamp: int  # Unix timestamp in milliseconds

    class Config:
        json_schema_extra = {
            "example": {
                "sender": "scammer",
                "text": "Your bank account will be blocked today. Verify immediately.",
                "timestamp": 1770005528731
            }
        }


class Metadata(BaseModel):
    """Metadata about the communication channel"""
    channel: Optional[str] = Field(default="SMS", description="Communication channel")
    language: Optional[str] = Field(default="English", description="Language used")
    locale: Optional[str] = Field(default="IN", description="Country or region")

    class Config:
        json_schema_extra = {
            "example": {
                "channel": "SMS",
                "language": "English",
                "locale": "IN"
            }
        }


class HoneypotRequest(BaseModel):
    """Incoming API request to the honeypot endpoint"""
    sessionId: str = Field(..., description="Unique session identifier")
    message: Message = Field(..., description="Latest incoming message")
    conversationHistory: List[Message] = Field(
        default=[],
        description="Previous messages in the conversation"
    )
    metadata: Optional[Metadata] = Field(
        default=None,
        description="Optional metadata about the conversation"
    )

    class Config:
        json_schema_extra = {
            "example": {
                "sessionId": "wertyu-dfghj-ertyui",
                "message": {
                    "sender": "scammer",
                    "text": "Your bank account will be blocked today. Verify immediately.",
                    "timestamp": 1770005528731
                },
                "conversationHistory": [],
                "metadata": {
                    "channel": "SMS",
                    "language": "English",
                    "locale": "IN"
                }
            }
        }


class HoneypotResponse(BaseModel):
    """Response from the honeypot API"""
    status: str = Field(default="success", description="Response status")
    reply: str = Field(..., description="Agent's reply to the scammer")

    class Config:
        json_schema_extra = {
            "example": {
                "status": "success",
                "reply": "Why is my account being suspended?"
            }
        }


# ============================================================================
# Intelligence Models
# ============================================================================

class ExtractedIntelligence(BaseModel):
    """Structured intelligence extracted from conversations"""
    bankAccounts: List[str] = Field(default=[], description="Extracted bank account numbers")
    upiIds: List[str] = Field(default=[], description="Extracted UPI IDs")
    phishingLinks: List[str] = Field(default=[], description="Malicious URLs")
    phoneNumbers: List[str] = Field(default=[], description="Phone numbers")
    suspiciousKeywords: List[str] = Field(default=[], description="Scam keywords detected")

    class Config:
        json_schema_extra = {
            "example": {
                "bankAccounts": ["XXXX-XXXX-XXXX"],
                "upiIds": ["scammer@upi"],
                "phishingLinks": ["http://malicious-link.example"],
                "phoneNumbers": ["+91XXXXXXXXXX"],
                "suspiciousKeywords": ["urgent", "verify now", "account blocked"]
            }
        }


class FinalResultPayload(BaseModel):
    """Payload sent to GUVI callback endpoint"""
    sessionId: str
    scamDetected: bool
    totalMessagesExchanged: int
    extractedIntelligence: ExtractedIntelligence
    agentNotes: str

    class Config:
        json_schema_extra = {
            "example": {
                "sessionId": "abc123-session-id",
                "scamDetected": True,
                "totalMessagesExchanged": 18,
                "extractedIntelligence": {
                    "bankAccounts": ["XXXX-XXXX-XXXX"],
                    "upiIds": ["scammer@upi"],
                    "phishingLinks": ["http://malicious-link.example"],
                    "phoneNumbers": ["+91XXXXXXXXXX"],
                    "suspiciousKeywords": ["urgent", "verify now", "account blocked"]
                },
                "agentNotes": "Scammer used urgency tactics and payment redirection"
            }
        }


# ============================================================================
# Database Models
# ============================================================================

class SessionDB(BaseModel):
    """Session data stored in MongoDB"""
    sessionId: str
    status: SessionStatus
    scamDetected: bool = False
    scamConfidence: float = 0.0
    scamCategory: Optional[ScamCategory] = None
    totalMessagesExchanged: int = 0
    createdAt: datetime = Field(default_factory=datetime.utcnow)
    updatedAt: datetime = Field(default_factory=datetime.utcnow)
    metadata: Optional[Metadata] = None
    agentPersona: Optional[str] = None  # Persona assigned to this session


class ConversationDB(BaseModel):
    """Conversation history stored in MongoDB"""
    sessionId: str
    messages: List[Message] = []
    createdAt: datetime = Field(default_factory=datetime.utcnow)


class IntelligenceDB(BaseModel):
    """Intelligence data stored in MongoDB"""
    sessionId: str
    bankAccounts: List[str] = []
    upiIds: List[str] = []
    phishingLinks: List[str] = []
    phoneNumbers: List[str] = []
    suspiciousKeywords: List[str] = []
    agentNotes: str = ""
    extractedAt: datetime = Field(default_factory=datetime.utcnow)


class ScamPatternDB(BaseModel):
    """Scam patterns for learning and detection"""
    pattern: str
    category: ScamCategory
    indicators: List[str] = []
    successRate: float = 0.0
    timesDetected: int = 0
    lastSeen: datetime = Field(default_factory=datetime.utcnow)


# ============================================================================
# Internal Models
# ============================================================================

class ScamDetectionResult(BaseModel):
    """Result of scam detection analysis"""
    isScam: bool
    confidence: float
    category: ScamCategory
    reasoning: str
    indicators: List[str] = []


class AgentDecision(BaseModel):
    """Agent's decision on how to respond"""
    shouldEngage: bool
    response: str
    extractedInfo: Optional[Dict[str, Any]] = None
    shouldTerminate: bool = False
    reasoning: str = ""

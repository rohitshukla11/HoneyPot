"""
Regular expression patterns for extracting intelligence from scam conversations
Includes patterns for bank accounts, UPI IDs, phone numbers, URLs, etc.
"""
import re
from typing import List, Set
from urllib.parse import urlparse


class IntelligencePatterns:
    """Collection of regex patterns for intelligence extraction"""

    # Phone number patterns (various formats)
    PHONE_PATTERNS = [
        r'\+?91[-.\s]?\d{10}',  # Indian format
        r'\+?1[-.\s]?\d{10}',   # US format
        r'\+?\d{1,4}[-.\s]?\d{6,14}',  # International format
        r'\b\d{10}\b',  # Simple 10-digit
    ]

    # UPI ID patterns
    UPI_PATTERNS = [
        r'[\w.-]+@[\w.-]+',  # Standard UPI format: username@bank
        r'\b\w+@paytm\b',
        r'\b\w+@ybl\b',  # PhonePe
        r'\b\w+@okaxis\b',
        r'\b\w+@okicici\b',
        r'\b\w+@oksbi\b',
        r'\b\w+@upi\b',
    ]

    # Bank account patterns
    BANK_ACCOUNT_PATTERNS = [
        r'\b\d{9,18}\b',  # General account numbers
        r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b',  # Formatted
        r'A/C[:.\s]*\d{9,18}',  # A/C: followed by number
        r'Account[:.\s]*\d{9,18}',
    ]

    # URL patterns
    URL_PATTERNS = [
        r'https?://[^\s<>"{}|\\^`\[\]]+',  # Standard HTTP URLs
        r'www\.[^\s<>"{}|\\^`\[\]]+',  # www. URLs
        r'\b[a-z0-9-]+\.(com|net|org|in|co|io|app|xyz|online|site|click|link)\b',  # Suspicious domains
    ]

    # Suspicious keywords
    SCAM_KEYWORDS = [
        # Urgency tactics
        'urgent', 'immediately', 'now', 'today', 'expire', 'deadline',
        'limited time', 'act fast', 'hurry', 'asap',

        # Threats
        'blocked', 'suspended', 'terminated', 'legal action', 'arrest',
        'police', 'court', 'fine', 'penalty', 'frozen',

        # Financial requests
        'verify', 'confirm', 'update', 'validate', 'authenticate',
        'otp', 'cvv', 'pin', 'password', 'account number',
        'card details', 'bank details', 'upi', 'payment',

        # Impersonation
        'bank', 'government', 'tax department', 'income tax',
        'rbi', 'customer care', 'support team', 'official',

        # Offers
        'winner', 'won', 'prize', 'lottery', 'reward', 'gift',
        'cashback', 'refund', 'bonus', 'free', 'congratulations',

        # Authority/legitimacy claims
        'official', 'verified', 'authorized', 'registered',
        'licensed', 'approved', 'certified',
    ]

    @staticmethod
    def extract_phone_numbers(text: str) -> List[str]:
        """Extract phone numbers from text"""
        numbers = set()
        for pattern in IntelligencePatterns.PHONE_PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            for match in matches:
                # Clean up the number
                cleaned = re.sub(r'[-.\s]', '', match)
                if 6 <= len(cleaned) <= 15:  # Reasonable phone number length
                    numbers.add(cleaned)
        return list(numbers)

    @staticmethod
    def extract_upi_ids(text: str) -> List[str]:
        """Extract UPI IDs from text"""
        upi_ids = set()
        for pattern in IntelligencePatterns.UPI_PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            for match in matches:
                # Validate UPI format
                if '@' in match and len(match.split('@')[0]) > 0:
                    upi_ids.add(match.lower())
        return list(upi_ids)

    @staticmethod
    def extract_bank_accounts(text: str) -> List[str]:
        """Extract bank account numbers from text"""
        accounts = set()
        for pattern in IntelligencePatterns.BANK_ACCOUNT_PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            for match in matches:
                # Clean up the account number
                cleaned = re.sub(r'[^\d]', '', match)
                # Bank accounts are typically 9-18 digits
                if 9 <= len(cleaned) <= 18:
                    # Avoid common false positives
                    if not (cleaned == '0' * len(cleaned) or
                           cleaned == '1' * len(cleaned)):
                        accounts.add(cleaned)
        return list(accounts)

    @staticmethod
    def extract_urls(text: str) -> List[str]:
        """Extract URLs from text"""
        urls = set()
        for pattern in IntelligencePatterns.URL_PATTERNS:
            matches = re.findall(pattern, text, re.IGNORECASE)
            for match in matches:
                # Normalize URL
                url = match.strip()
                if not url.startswith('http'):
                    url = 'http://' + url

                # Validate URL
                try:
                    parsed = urlparse(url)
                    if parsed.netloc:
                        urls.add(url)
                except:
                    pass
        return list(urls)

    @staticmethod
    def extract_suspicious_keywords(text: str) -> List[str]:
        """Extract suspicious scam keywords from text"""
        text_lower = text.lower()
        found_keywords = []

        for keyword in IntelligencePatterns.SCAM_KEYWORDS:
            if keyword in text_lower:
                found_keywords.append(keyword)

        return list(set(found_keywords))

    @staticmethod
    def extract_all(text: str) -> dict:
        """
        Extract all intelligence from text

        Args:
            text: Text to analyze

        Returns:
            Dictionary with all extracted information
        """
        return {
            "phoneNumbers": IntelligencePatterns.extract_phone_numbers(text),
            "upiIds": IntelligencePatterns.extract_upi_ids(text),
            "bankAccounts": IntelligencePatterns.extract_bank_accounts(text),
            "phishingLinks": IntelligencePatterns.extract_urls(text),
            "suspiciousKeywords": IntelligencePatterns.extract_suspicious_keywords(text),
        }

    @staticmethod
    def contains_scam_indicators(text: str) -> bool:
        """
        Quick check if text contains scam indicators

        Args:
            text: Text to check

        Returns:
            True if scam indicators found
        """
        text_lower = text.lower()

        # Check for urgency + financial request combo
        urgency_words = ['urgent', 'immediately', 'now', 'today', 'asap']
        financial_words = ['account', 'bank', 'payment', 'upi', 'verify', 'otp', 'pin']

        has_urgency = any(word in text_lower for word in urgency_words)
        has_financial = any(word in text_lower for word in financial_words)

        if has_urgency and has_financial:
            return True

        # Check for threat words
        threat_words = ['blocked', 'suspended', 'legal action', 'police', 'arrest']
        if any(word in text_lower for word in threat_words):
            return True

        # Check for too-good-to-be-true
        offer_words = ['won', 'winner', 'prize', 'lottery', 'free', 'reward']
        if any(word in text_lower for word in offer_words):
            return True

        return False


# Convenience functions
def extract_intelligence_from_text(text: str) -> dict:
    """Extract all intelligence from text"""
    return IntelligencePatterns.extract_all(text)


def quick_scam_check(text: str) -> bool:
    """Quick check if text looks like a scam"""
    return IntelligencePatterns.contains_scam_indicators(text)

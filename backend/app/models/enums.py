"""Controlled vocabularies used by the CTI persistence layer."""

from enum import Enum


class SourceType(str, Enum):
    SIMULATED = "SIMULATED"
    API = "API"
    PUBLIC_FEED = "PUBLIC_FEED"
    INTERNAL = "INTERNAL"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ProcessingStatus(str, Enum):
    NEW = "NEW"
    PROCESSING = "PROCESSING"
    ANALYZED = "ANALYZED"
    ALERTED = "ALERTED"
    FAILED = "FAILED"
    ARCHIVED = "ARCHIVED"


class EntityType(str, Enum):
    IP_ADDRESS = "IP_ADDRESS"
    DOMAIN = "DOMAIN"
    URL = "URL"
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    CRYPTO_WALLET = "CRYPTO_WALLET"
    ORGANIZATION = "ORGANIZATION"
    ALIAS = "ALIAS"


class AlertStatus(str, Enum):
    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    ASSIGNED = "ASSIGNED"
    RESOLVED = "RESOLVED"

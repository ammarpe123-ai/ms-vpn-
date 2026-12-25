"""Provider-neutral payment interface.

This repository deliberately ships **no** live payment gateway. Nothing in this
module charges, settles, or verifies money, and no API route exposes it. It defines
the seam a real provider must implement so entitlement code can be written and
tested without inventing a successful payment.

Integration requirements for a production provider:

1. Implement :class:`PaymentProvider` with real credential loading from the
   environment or a secret manager. Never commit provider keys.
2. Verify webhook signatures against the raw request body inside
   :meth:`PaymentProvider.verify_webhook`; reject unsigned or replayed events.
3. Map only ``PaymentStatus.PAID`` events to an entitlement grant, and only after
   the amount and currency match the expected price server-side.
4. Persist provider event IDs to make webhook handling idempotent.
5. Grant the subscription transactionally with the event insert, then audit it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Protocol


class PaymentStatus(str, Enum):
    PENDING = "pending"
    PAID = "paid"
    FAILED = "failed"
    REFUNDED = "refunded"


@dataclass(frozen=True)
class PaymentIntent:
    id: str
    status: PaymentStatus
    amount_minor: int
    currency: str


@dataclass(frozen=True)
class PaymentEvent:
    provider: str
    event_id: str
    intent_id: str
    status: PaymentStatus
    amount_minor: int
    currency: str


class PaymentError(RuntimeError):
    """Base class for payment failures."""


class PaymentNotConfigured(PaymentError):
    """Raised when no provider credential or implementation is available."""


class PaymentVerificationError(PaymentError):
    """Raised for a missing, invalid, or unverifiable payment event."""


class PaymentProvider(Protocol):
    name: str

    def is_configured(self) -> bool:
        ...

    def create_checkout(
        self,
        *,
        user_id: str,
        amount_minor: int,
        currency: str,
        description: str,
    ) -> PaymentIntent:
        ...

    def verify_webhook(
        self,
        headers: Mapping[str, str],
        body: bytes,
    ) -> PaymentEvent:
        ...


class UnconfiguredPaymentProvider:
    """Default provider. Every operation fails closed."""

    name = "unconfigured"

    def is_configured(self) -> bool:
        return False

    def _fail(self) -> None:
        raise PaymentNotConfigured(
            "No payment provider is configured; grant subscriptions manually via "
            "the admin endpoint until a verified provider is integrated."
        )

    def create_checkout(
        self,
        *,
        user_id: str,
        amount_minor: int,
        currency: str,
        description: str,
    ) -> PaymentIntent:
        self._fail()
        raise AssertionError("unreachable")

    def verify_webhook(
        self,
        headers: Mapping[str, str],
        body: bytes,
    ) -> PaymentEvent:
        self._fail()
        raise AssertionError("unreachable")


def require_paid_event(event: PaymentEvent, *, amount_minor: int, currency: str) -> None:
    """Fail closed unless a verified event proves a matching paid amount.

    Call this immediately before granting an entitlement. It never grants on
    ``pending``, ``failed``, or ``refunded`` events and rejects amount/currency
    mismatches.
    """

    if event.status is not PaymentStatus.PAID:
        raise PaymentVerificationError("Payment event is not in the paid state")
    if event.amount_minor != amount_minor:
        raise PaymentVerificationError("Payment amount does not match the expected price")
    if event.currency.upper() != currency.upper():
        raise PaymentVerificationError("Payment currency does not match the expected price")
    if not event.event_id.strip():
        raise PaymentVerificationError("Payment event identifier is missing")

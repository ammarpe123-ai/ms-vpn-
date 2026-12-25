from app.payments import (
    PaymentEvent,
    PaymentNotConfigured,
    PaymentStatus,
    PaymentVerificationError,
    UnconfiguredPaymentProvider,
    require_paid_event,
)

import pytest


def paid_event(**overrides) -> PaymentEvent:
    values = dict(
        provider="test",
        event_id="evt_1",
        intent_id="intent_1",
        status=PaymentStatus.PAID,
        amount_minor=9900,
        currency="USD",
    )
    values.update(overrides)
    return PaymentEvent(**values)


def test_default_provider_refuses_to_charge() -> None:
    provider = UnconfiguredPaymentProvider()
    assert provider.is_configured() is False
    with pytest.raises(PaymentNotConfigured):
        provider.create_checkout(
            user_id="customer-1",
            amount_minor=9900,
            currency="USD",
            description="MS VPN monthly",
        )


def test_default_provider_refuses_to_verify_webhooks() -> None:
    provider = UnconfiguredPaymentProvider()
    with pytest.raises(PaymentNotConfigured):
        provider.verify_webhook({"X-Signature": "anything"}, b"{}")


def test_only_matching_paid_events_are_acceptable() -> None:
    require_paid_event(paid_event(), amount_minor=9900, currency="usd")

    for status in (PaymentStatus.PENDING, PaymentStatus.FAILED, PaymentStatus.REFUNDED):
        with pytest.raises(PaymentVerificationError):
            require_paid_event(paid_event(status=status), amount_minor=9900, currency="USD")


def test_amount_and_currency_must_match() -> None:
    with pytest.raises(PaymentVerificationError):
        require_paid_event(paid_event(amount_minor=1), amount_minor=9900, currency="USD")
    with pytest.raises(PaymentVerificationError):
        require_paid_event(paid_event(currency="EUR"), amount_minor=9900, currency="USD")
    with pytest.raises(PaymentVerificationError):
        require_paid_event(paid_event(event_id="  "), amount_minor=9900, currency="USD")

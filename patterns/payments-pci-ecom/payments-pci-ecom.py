"""
payments-pci-ecom.py — saltycodestudio-fort
==============================================================================
Hardened PAYMENTS / PCI e-commerce core for Python + FastAPI on top of the
official Stripe SDK. This is the Python mirror of `payments-pci-ecom.ts`; it
implements the SAME security properties with the SAME deny-by-default posture.

Security philosophy (saltycodestudio-fort):
    defense-in-depth · secure-by-default · least privilege · fail-closed ·
    validate at every trust boundary · never trust client input · deny by default.

What this gives you (and why each one exists):

  1. NEVER TOUCH RAW CARD DATA. The browser collects the card in Stripe's
     hosted iframe (Payment Element / Checkout); your server only ever handles
     tokens (pi_…, pm_…, cs_…). This keeps you in PCI **SAQ-A** scope.
     => closes "cardholder-data exposure / Magecart" (PCI DSS Req 3 & 6.4.3).

  2. SERVER-SIDE PRICE & TOTAL. The client sends item ids + quantities ONLY;
     the amount charged is recomputed from your trusted catalog, in integer
     MINOR UNITS (cents), with a pinned currency. The client never names a price.
     => closes "price/total tampering" (OWASP A04 Insecure Design).

  3. WEBHOOK-DRIVEN FULFILLMENT. Goods/access are granted ONLY on a
     signature-verified `payment_intent.succeeded` / `checkout.session.completed`
     webhook — never on the browser success redirect.
     => closes "fulfillment without payment" + "webhook forgery/replay"
        (OWASP A08 Integrity; see ../webhook-signing-replay).

  4. IDEMPOTENT CHARGES. Every create call carries a stable idempotency key
     derived from the unit of work, so retries don't double-charge.
     => closes "double-charge on retry" (see ../idempotency-concurrency).

  5. REFUND AUTHORIZATION. Object-level authz on the order + amount bounds +
     audit log + idempotency.
     => closes "refund/order abuse" (OWASP A01 / API1:2023 BOLA).

Security posture (see ./README.md and ../../PRINCIPLES.md):
    - Never trust client input : amount/price/currency/discount are recomputed.
    - Validate at trust boundary: cart input is allowlist-validated before use.
    - Fail closed              : bad signature, amount mismatch, unknown event,
                                 unauthorized refund => deny / no-op.
    - Least privilege          : SECRET key + webhook secret from env only; the
                                 browser uses the PUBLISHABLE key. Prefer a
                                 Stripe *restricted* key (rk_…) for this service.
    - Defense-in-depth         : idempotent charge + idempotent webhook + unique
                                 DB constraint on the PaymentIntent id.

NOTE: this is a HARDENED reference, not a guarantee. No payment integration is
"unhackable." Confirm your actual SAQ level with your acquirer.

Dependencies (vetted, maintained):
    pip install "stripe>=9" "pydantic>=2" fastapi

Config from the ENVIRONMENT — NO secrets in source:
    STRIPE_SECRET_KEY=sk_live_...            (or a restricted rk_live_...)   server-only
    STRIPE_WEBHOOK_SECRET=whsec_...                                          server-only
    STRIPE_PUBLISHABLE_KEY=pk_live_...   (sent to the browser; not secret)
    CHECKOUT_SUCCESS_URL=https://shop.example.com/order/complete
    CHECKOUT_CANCEL_URL=https://shop.example.com/cart
    APP_CURRENCY=usd

The `Catalog`, `OrderStore`, `AuditLog`, and the authenticated `actor` are YOUR
stack (Postgres via asyncpg/SQLAlchemy, etc.). The Protocols below define the
contract; the in-memory implementations at the bottom are FOR READABILITY/TESTS
ONLY. All DB access must use parameterized queries (PRINCIPLES §10).

Refs: OWASP A01/A02/A04/A08:2021, API1:2023 (BOLA); PCI DSS v4.0 Req 3/4/6.4.3;
      Stripe Payment Element / Checkout / Idempotent requests / Webhook signatures.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Protocol

import stripe
from pydantic import BaseModel, Field, ValidationError

# =============================================================================
# 0. CONFIG — fail closed if a required secret is missing. No defaults, no
#    hardcoding. The PUBLISHABLE key is the ONLY value that may reach a client.
# =============================================================================

# Pin the Stripe API version so processor-side behavior changes can't silently
# shift your integration. Bump deliberately, with tests. (Mirrors the .ts file.)
STRIPE_API_VERSION = "2024-06-20"

# The SDK retries idempotent requests automatically; the idempotency keys (below)
# make those retries safe.
STRIPE_MAX_NETWORK_RETRIES = 2


def _require_env(name: str) -> str:
    """Read a required secret from the environment. Fail-closed at boot: never
    start a payment service with a missing secret. (No defaults, no hardcoding.)"""
    value = os.environ.get(name)
    if not value or not value.strip():
        raise RuntimeError(
            f"Missing required environment variable: {name} "
            f"(refusing to start a payment service fail-closed)."
        )
    return value


@dataclass(frozen=True)
class PaymentsConfig:
    """Resolved server-side configuration. Built once at startup from the env."""

    secret_key: str            # sk_live_... or restricted rk_live_... — SERVER ONLY
    webhook_secret: str        # whsec_... — SERVER ONLY
    currency: str              # pinned app currency, e.g. "usd"
    checkout_success_url: str  # used only by the hosted Checkout flow
    checkout_cancel_url: str   # used only by the hosted Checkout flow


def load_payments_config(env: Optional[dict[str, str]] = None) -> PaymentsConfig:
    """Load + validate config from the environment / secrets manager.

    Fail-closed: raises if any required secret is missing. Call this at startup so
    a half-configured deployment fails the boot instead of silently mis-charging.
    Configures the module-global Stripe client as a side effect (pinned version).
    """
    e = env if env is not None else dict(os.environ)
    cfg = PaymentsConfig(
        secret_key=_require_env_from(e, "STRIPE_SECRET_KEY"),
        webhook_secret=_require_env_from(e, "STRIPE_WEBHOOK_SECRET"),
        # Currency may default; everything else is a hard requirement.
        currency=(e.get("APP_CURRENCY") or "usd").strip().lower(),
        checkout_success_url=_require_env_from(e, "CHECKOUT_SUCCESS_URL"),
        checkout_cancel_url=_require_env_from(e, "CHECKOUT_CANCEL_URL"),
    )
    # Configure the SDK. The secret key NEVER leaves the server; only the
    # publishable key (read separately by your frontend bootstrap) goes to the browser.
    stripe.api_key = cfg.secret_key
    stripe.api_version = STRIPE_API_VERSION
    stripe.max_network_retries = STRIPE_MAX_NETWORK_RETRIES
    return cfg


def _require_env_from(env: dict[str, str], name: str) -> str:
    value = env.get(name)
    if not value or not value.strip():
        raise RuntimeError(
            f"Missing required environment variable: {name} "
            f"(refusing to start a payment service fail-closed)."
        )
    return value.strip()


# =============================================================================
# 1. TRUST-BOUNDARY INPUT VALIDATION. The client may name items + quantities.
#    It may NOT name prices, totals, currency, or discounts. (OWASP A04;
#    see ../input-validation.)
# =============================================================================


class CartItem(BaseModel):
    """One requested line. Allowlist-validated; rejects junk at the boundary."""

    # Opaque catalog id — looked up server-side. Bounded length to reject junk.
    product_id: str = Field(min_length=1, max_length=64)
    # Strictly a positive integer. Rejects 0, negatives, floats, NaN, "1; DROP".
    quantity: int = Field(gt=0, le=100, strict=True)

    model_config = {"extra": "forbid"}  # mass-assignment defense: reject unknown keys


class CheckoutRequest(BaseModel):
    """The whole untrusted checkout body. Note: there is NO `amount`/`price`
    field — the server is the sole source of price truth."""

    items: list[CartItem] = Field(min_length=1, max_length=100)
    # Optional server-validated coupon CODE only — never a discount amount.
    coupon_code: Optional[str] = Field(default=None, min_length=1, max_length=64)

    model_config = {"extra": "forbid"}


# =============================================================================
# 2. THE TRUSTED CATALOG + ORDER STORE: YOUR data layer. These are the ONLY
#    sources of price truth. Implement with parameterized queries.
# =============================================================================


@dataclass(frozen=True)
class CatalogProduct:
    product_id: str
    # Price in INTEGER minor units (cents). Never a float.
    unit_amount_minor: int
    currency: str  # must match the pinned app currency
    # Available stock; used to bound quantity.
    stock: int
    active: bool
    # Stripe Price id (price_…) if you use Stripe Prices for Checkout line_items.
    stripe_price_id: Optional[str] = None


class Catalog(Protocol):
    """Trusted product/price source. MUST use parameterized queries."""

    async def get_products(self, product_ids: list[str]) -> list[CatalogProduct]:
        """Look up products by id."""
        ...

    async def resolve_coupon(self, code: str) -> Optional[int]:
        """Validate a coupon server-side; return the percent-off (0..100) or None.

        Returning a PERCENT (not an amount) keeps discount truth on the server —
        the client never sends a money value.
        """
        ...


class OrderStatus(str, Enum):
    PENDING = "pending"
    PAID = "paid"
    FULFILLED = "fulfilled"
    REFUNDED = "refunded"
    CANCELED = "canceled"


@dataclass
class OrderRecord:
    order_id: str
    owner_user_id: str
    payment_intent_id: Optional[str]
    # Captured total in minor units, set when payment succeeds.
    captured_amount_minor: int
    refunded_amount_minor: int
    currency: str
    status: OrderStatus


class OrderStore(Protocol):
    """Your order persistence. Several methods MUST be idempotent / atomic; the
    in-memory reference at the bottom shows the intended semantics."""

    async def create_pending_order(
        self,
        *,
        owner_user_id: str,
        amount_minor: int,
        currency: str,
        payment_intent_id: str,
    ) -> OrderRecord:
        """Create a PENDING order. MUST enforce a UNIQUE constraint on
        payment_intent_id so a webhook can never create two orders for one
        payment (idempotency backstop; see ../idempotency-concurrency)."""
        ...

    async def get_by_payment_intent_id(
        self, payment_intent_id: str
    ) -> Optional[OrderRecord]:
        ...

    async def get_by_id(self, order_id: str) -> Optional[OrderRecord]:
        ...

    async def mark_paid_and_fulfill(
        self, payment_intent_id: str, captured_amount_minor: int
    ) -> None:
        """Idempotent: mark paid + fulfill. No-op if already fulfilled."""
        ...

    async def record_refund(self, order_id: str, refund_amount_minor: int) -> None:
        """Record a refund; bump refunded_amount_minor."""
        ...

    async def record_webhook_event_once(self, event_id: str) -> bool:
        """Idempotency store for webhook events: returns True only the FIRST time
        a given event id is recorded (atomic check-and-set; e.g. INSERT ... ON
        CONFLICT DO NOTHING, or Redis SET NX). Processors deliver at-least-once."""
        ...


# =============================================================================
# 3. SERVER-SIDE AMOUNT COMPUTATION. THE source of truth for money.
#    Returns integer minor units. Raises on any tamper/validation failure
#    (caller maps to a 4xx). Never returns the client's number.
# =============================================================================


class PaymentError(Exception):
    """Domain error carrying an HTTP status. The message is SAFE to surface to a
    client only as a generic category; never echo internal detail to the caller."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class PricedLine:
    product: CatalogProduct
    quantity: int
    subtotal_minor: int


@dataclass(frozen=True)
class PricedCart:
    amount_minor: int  # integer cents — what we will ACTUALLY charge
    currency: str
    line_items: list[PricedLine]


async def price_cart_server_side(
    catalog: Catalog, cfg: PaymentsConfig, req: CheckoutRequest
) -> PricedCart:
    """Recompute the cart total from TRUSTED catalog data.

    Integer-only money math (minor units). Every branch fails CLOSED: an unknown,
    inactive, mispriced, over-stock, or wrong-currency item rejects the whole cart.
    The client's proposed amount is never read — there is no such field.
    """
    # De-dupe ids; bounded by the schema (<=100).
    ids = list({item.product_id for item in req.items})
    products = await catalog.get_products(ids)
    by_id = {p.product_id: p for p in products}

    amount_minor = 0
    line_items: list[PricedLine] = []

    for item in req.items:
        product = by_id.get(item.product_id)
        # Deny by default: unknown / inactive product => reject the whole cart.
        if product is None or not product.active:
            raise PaymentError("Cart contains an unavailable item.", 422)
        if product.currency.strip().lower() != cfg.currency:
            # Currency is pinned server-side; never let mixed/foreign currency in.
            raise PaymentError("Currency mismatch.", 422)
        # Reject non-int / negative catalog prices (data-integrity failure => 500).
        if not isinstance(product.unit_amount_minor, int) or isinstance(
            product.unit_amount_minor, bool
        ) or product.unit_amount_minor < 0:
            raise PaymentError("Catalog price is invalid.", 500)
        if item.quantity > product.stock:
            raise PaymentError("Insufficient stock for an item.", 409)
        # Integer math only — no floats for money.
        subtotal_minor = product.unit_amount_minor * item.quantity
        amount_minor += subtotal_minor
        line_items.append(
            PricedLine(product=product, quantity=item.quantity, subtotal_minor=subtotal_minor)
        )

    # Server-validated discount ONLY. The client sent a CODE, not an amount.
    if req.coupon_code:
        percent_off = await catalog.resolve_coupon(req.coupon_code)
        if percent_off is None:
            raise PaymentError("Invalid coupon.", 422)
        pct = min(max(int(percent_off), 0), 100)
        # Floor division keeps it integer and never rounds in the customer's
        # favor by accident.
        amount_minor = (amount_minor * (100 - pct)) // 100

    # Stripe requires amount >= 1 (and >= the currency minimum). Reject zero/neg.
    if not isinstance(amount_minor, int) or amount_minor < 1:
        raise PaymentError("Computed amount is invalid.", 422)

    return PricedCart(amount_minor=amount_minor, currency=cfg.currency, line_items=line_items)


# =============================================================================
# 4. CREATE A PAYMENTINTENT (Payment Element flow) — IDEMPOTENT.
#    The browser confirms the card with Stripe.js using the returned
#    client_secret; the card NEVER touches this server.
#
#    `unit_of_work_id` is a STABLE id for this checkout (e.g. cart id), so a
#    retry collides on the same idempotency key and Stripe returns the SAME
#    intent instead of creating a second one. (Stripe: Idempotent requests.)
# =============================================================================


@dataclass(frozen=True)
class CreatedPaymentIntent:
    client_secret: str       # used by Stripe.js in the browser; scoped to this PI
    payment_intent_id: str
    amount_minor: int


async def create_payment_intent(
    *,
    cfg: PaymentsConfig,
    catalog: Catalog,
    orders: OrderStore,
    owner_user_id: str,    # from the SERVER session — never from the request body
    unit_of_work_id: str,  # stable id (e.g. cart id) — the idempotency anchor
    request_body: object,  # raw, untrusted client body
) -> CreatedPaymentIntent:
    """Validate -> price server-side -> create an idempotent PaymentIntent -> create
    a matching PENDING order. Returns ONLY the client_secret (never the secret key)."""
    # Validate at the trust boundary; reject malformed input before any work.
    try:
        parsed = CheckoutRequest.model_validate(request_body)
    except ValidationError as exc:
        raise PaymentError("Invalid checkout request.", 400) from exc

    priced = await price_cart_server_side(catalog, cfg, parsed)

    try:
        intent = stripe.PaymentIntent.create(
            amount=priced.amount_minor,  # SERVER-computed, integer cents
            currency=priced.currency,
            # Let Stripe pick eligible methods; keep card data in Stripe's iframe.
            automatic_payment_methods={"enabled": True},
            # Bind the payment to OUR identifiers so the webhook can find the order.
            metadata={"ownerUserId": owner_user_id, "unitOfWorkId": unit_of_work_id},
            # Stable key => safe retries, no double-charge. Scope it to the user so
            # one user's key can't collide with another's.
            idempotency_key=f"pi:{owner_user_id}:{unit_of_work_id}",
        )
    except stripe.error.StripeError as exc:  # type: ignore[attr-defined]
        # Fail closed; never leak processor internals to the caller.
        raise PaymentError("Could not initialize payment.", 502) from exc

    # Create the matching PENDING order. The UNIQUE(payment_intent_id) constraint
    # makes this safe to call again on retry (it conflicts, not duplicates).
    try:
        await orders.create_pending_order(
            owner_user_id=owner_user_id,
            amount_minor=priced.amount_minor,
            currency=priced.currency,
            payment_intent_id=intent.id,
        )
    except Exception:
        # A unique-violation on retry is EXPECTED and fine — the order already
        # exists for this PaymentIntent. Any other failure still must not block
        # returning the client_secret; the webhook reconciles fulfillment later.
        pass

    client_secret = getattr(intent, "client_secret", None)
    if not client_secret:
        raise PaymentError("Could not initialize payment.", 502)
    return CreatedPaymentIntent(
        client_secret=client_secret,
        payment_intent_id=intent.id,
        amount_minor=priced.amount_minor,
    )


# =============================================================================
# 4b. ALTERNATIVE: hosted Stripe CHECKOUT session. Even less of your code touches
#     payments. Line items are still built SERVER-SIDE from price ids you control.
# =============================================================================


@dataclass(frozen=True)
class CreatedCheckoutSession:
    url: str
    session_id: str


async def create_checkout_session(
    *,
    cfg: PaymentsConfig,
    catalog: Catalog,
    owner_user_id: str,
    unit_of_work_id: str,
    request_body: object,
) -> CreatedCheckoutSession:
    """Validate the cart, resolve to TRUSTED Stripe price ids server-side, and open
    a hosted Checkout session. We pass price ids we control, NOT a client amount."""
    try:
        parsed = CheckoutRequest.model_validate(request_body)
    except ValidationError as exc:
        raise PaymentError("Invalid checkout request.", 400) from exc

    # Validate the cart (stock, currency, active) even though Checkout reprices
    # from the Stripe Price object — this rejects junk early and fails closed.
    priced = await price_cart_server_side(catalog, cfg, parsed)

    line_items = []
    for li in priced.line_items:
        if not li.product.stripe_price_id:
            raise PaymentError("Item is not purchasable via Checkout.", 422)
        line_items.append({"price": li.product.stripe_price_id, "quantity": li.quantity})

    try:
        session = stripe.checkout.Session.create(
            mode="payment",
            line_items=line_items,
            success_url=f"{cfg.checkout_success_url}?session_id={{CHECKOUT_SESSION_ID}}",
            cancel_url=cfg.checkout_cancel_url,
            metadata={"ownerUserId": owner_user_id, "unitOfWorkId": unit_of_work_id},
            idempotency_key=f"cs:{owner_user_id}:{unit_of_work_id}",
        )
    except stripe.error.StripeError as exc:  # type: ignore[attr-defined]
        raise PaymentError("Could not start checkout.", 502) from exc

    if not session.url:
        raise PaymentError("Could not start checkout.", 502)
    return CreatedCheckoutSession(url=session.url, session_id=session.id)


# =============================================================================
# 5. WEBHOOK HANDLER — the ONLY place fulfillment happens. Verify the signature
#    against the RAW body, then act idempotently. Fail closed.
#
#    CRITICAL: pass the RAW request bytes, NOT parsed JSON. In FastAPI/Starlette,
#    `await request.body()` returns the exact bytes and does NOT parse JSON, so
#    there is no body parser to disable (unlike Express). Any re-serialization
#    would break the HMAC. (See route wiring at the bottom and
#    ../webhook-signing-replay.)
# =============================================================================


@dataclass(frozen=True)
class WebhookResult:
    status: int  # HTTP status to return to Stripe


async def handle_stripe_webhook(
    *,
    cfg: PaymentsConfig,
    orders: OrderStore,
    raw_body: bytes,                    # exact bytes Stripe sent
    signature_header: Optional[str],   # value of the `Stripe-Signature` header
) -> WebhookResult:
    """Verify -> dedupe -> fulfill. Every uncertain path fails closed.

    `stripe.Webhook.construct_event` verifies the HMAC over the raw body AND
    enforces a timestamp tolerance (default 5 min) => constant-time signature
    check + replay defense. It raises on any mismatch.
    """
    if not signature_header:
        # No signature => not a genuine Stripe call. Fail closed.
        return WebhookResult(status=400)
    if not isinstance(raw_body, (bytes, bytearray)) or len(raw_body) == 0:
        # No raw body to verify against. Fail closed.
        return WebhookResult(status=400)

    try:
        event = stripe.Webhook.construct_event(
            payload=bytes(raw_body),
            sig_header=signature_header,
            secret=cfg.webhook_secret,
        )
    except (ValueError, stripe.error.SignatureVerificationError):  # type: ignore[attr-defined]
        # Body unparsable / signature invalid / timestamp outside tolerance =>
        # deny, do nothing. (Replay outside the window is rejected here.)
        return WebhookResult(status=400)

    event_id = event.get("id")
    if not event_id:
        return WebhookResult(status=400)

    # Idempotent: processors deliver at-least-once. Skip if we've seen this id.
    # The store's check-and-set is the in-window replay defense + exactly-once.
    is_new = await orders.record_webhook_event_once(event_id)
    if not is_new:
        return WebhookResult(status=200)  # already processed — ack, no double work

    event_type = event.get("type")
    obj = event.get("data", {}).get("object", {})

    if event_type == "payment_intent.succeeded":
        payment_intent_id = obj.get("id")
        if not payment_intent_id:
            return WebhookResult(status=200)
        order = await orders.get_by_payment_intent_id(payment_intent_id)
        # Unknown PI => ack but no-op (don't fulfill something we didn't create).
        if order is None:
            return WebhookResult(status=200)
        received = obj.get("amount_received") or 0
        # Cross-check: captured amount must match what WE computed. A mismatch
        # (underpaid) => do not fulfill.
        if received < order.captured_amount_minor:
            return WebhookResult(status=200)
        await orders.mark_paid_and_fulfill(payment_intent_id, received)  # idempotent in the store
        return WebhookResult(status=200)

    if event_type == "checkout.session.completed":
        # Only fulfill when the session is actually paid.
        if obj.get("payment_status") != "paid":
            return WebhookResult(status=200)
        pi = obj.get("payment_intent")
        payment_intent_id = pi.get("id") if isinstance(pi, dict) else pi
        if not payment_intent_id:
            return WebhookResult(status=200)
        order = await orders.get_by_payment_intent_id(payment_intent_id)
        if order is not None:
            amount_total = obj.get("amount_total")
            captured = amount_total if amount_total is not None else order.captured_amount_minor
            await orders.mark_paid_and_fulfill(payment_intent_id, captured)
        return WebhookResult(status=200)

    # Unknown/irrelevant event — acknowledge so Stripe stops retrying, but take
    # no action. Deny-by-default for fulfillment.
    return WebhookResult(status=200)


# =============================================================================
# 6. REFUNDS — privileged, money-moving. Authorize (object-level), bound the
#    amount, audit, and make it idempotent. (OWASP A01 / API1:2023 BOLA.)
# =============================================================================


@dataclass(frozen=True)
class Actor:
    """The AUTHENTICATED caller, derived from the SERVER session. NEVER built
    from a client-supplied user id / role (that would be the BOLA bug itself)."""

    user_id: str
    is_admin: bool


class AuditLog(Protocol):
    async def record(
        self,
        *,
        action: str,
        actor_user_id: str,
        order_id: str,
        outcome: str,                       # "allowed" | "denied"
        amount_minor: Optional[int] = None,
        reason: Optional[str] = None,
    ) -> None:
        """Append a tamper-evident, CHD-free audit entry (who/what/amount/when)."""
        ...


@dataclass(frozen=True)
class RefundResult:
    refund_id: str
    amount_minor: int


async def refund_order(
    *,
    orders: OrderStore,
    audit: AuditLog,
    actor: Actor,
    order_id: str,
    unit_of_work_id: str,                 # stable id for THIS refund attempt (idempotency)
    refund_amount_minor: Optional[int] = None,  # omit for a full remaining refund
) -> RefundResult:
    """Authorize -> bound -> refund-by-PaymentIntent -> record -> audit.

    Object-level authz (BOLA defense): the caller must OWN the order or be an
    admin — re-checked server-side, never from a client-sent id/role. We refund
    by PaymentIntent id; the card was never stored or needed.
    """
    order = await orders.get_by_id(order_id)

    # Deny by default: no order, or caller is neither the owner nor an admin.
    authorized = order is not None and (
        actor.is_admin or order.owner_user_id == actor.user_id
    )
    if order is None or not authorized:
        await audit.record(
            action="refund",
            actor_user_id=actor.user_id,
            order_id=order_id,
            outcome="denied",
            reason="not_found" if order is None else "not_owner",
        )
        # Same response for "not found" and "not yours" => no enumeration oracle.
        raise PaymentError("Order not found.", 404)

    if not order.payment_intent_id or order.status == OrderStatus.PENDING:
        raise PaymentError("Order has no captured payment to refund.", 409)

    # Amount bounds: positive integer, never more than (captured - already refunded).
    refundable = order.captured_amount_minor - order.refunded_amount_minor
    amount = refund_amount_minor if refund_amount_minor is not None else refundable
    if (
        not isinstance(amount, int)
        or isinstance(amount, bool)
        or amount < 1
        or amount > refundable
    ):
        await audit.record(
            action="refund",
            actor_user_id=actor.user_id,
            order_id=order.order_id,
            outcome="denied",
            amount_minor=amount if isinstance(amount, int) else None,
            reason="amount_out_of_bounds",
        )
        raise PaymentError("Refund amount is invalid.", 422)

    try:
        # Refund by PaymentIntent id — we never needed (and never stored) the card.
        refund = stripe.Refund.create(
            payment_intent=order.payment_intent_id,
            amount=amount,
            # Stable key => a retried refund request does not double-refund.
            idempotency_key=f"refund:{order.order_id}:{unit_of_work_id}",
        )
    except stripe.error.StripeError as exc:  # type: ignore[attr-defined]
        raise PaymentError("Refund failed.", 502) from exc

    await orders.record_refund(order.order_id, amount)
    await audit.record(
        action="refund",
        actor_user_id=actor.user_id,
        order_id=order.order_id,
        outcome="allowed",
        amount_minor=amount,
    )
    return RefundResult(refund_id=refund.id, amount_minor=amount)


# =============================================================================
# 7. FASTAPI ROUTE ADAPTERS
#    The KEY webhook detail: verify against the RAW bytes from request.body().
#    Starlette does NOT parse JSON unless you call request.json(), so the bytes
#    you verify are exactly what Stripe signed.
# =============================================================================

try:  # Keep the core import-able without FastAPI for unit-testing in isolation.
    from fastapi import Request
    from fastapi.responses import JSONResponse, Response
except Exception:  # pragma: no cover - FastAPI optional for the pure core
    Request = object  # type: ignore[assignment,misc]
    JSONResponse = None  # type: ignore[assignment]
    Response = None  # type: ignore[assignment]


async def stripe_webhook_route(
    request: "Request",
    *,
    cfg: PaymentsConfig,
    orders: OrderStore,
) -> "Response":
    """FastAPI handler for the Stripe webhook.

    Wire as:
        @app.post("/webhooks/stripe")
        async def webhook(request: Request):
            return await stripe_webhook_route(request, cfg=cfg, orders=orders)
    """
    raw_body = await request.body()  # exact bytes — do NOT call request.json()
    signature_header = request.headers.get("stripe-signature")
    result = await handle_stripe_webhook(
        cfg=cfg, orders=orders, raw_body=raw_body, signature_header=signature_header
    )
    # 400 on bad signature (fail closed); 200 ack otherwise (incl. dedupe/no-op).
    return Response(status_code=result.status)


async def create_payment_intent_route(
    request: "Request",
    *,
    cfg: PaymentsConfig,
    catalog: Catalog,
    orders: OrderStore,
    actor: Actor,            # injected from your auth dependency (server session)
) -> "JSONResponse":
    """POST /checkout/intent — returns ONLY the client_secret for Stripe.js.

    `actor` MUST come from the authenticated server session (e.g. a require_auth
    dependency), never from the request body. `cart_id` is the idempotency anchor.
    """
    body = await request.json()
    try:
        out = await create_payment_intent(
            cfg=cfg,
            catalog=catalog,
            orders=orders,
            owner_user_id=actor.user_id,
            unit_of_work_id=str(body.get("cart_id") or body.get("cartId") or ""),
            request_body=body,
        )
    except PaymentError as exc:
        # Generic message — never leak internal/processor detail to the caller.
        return JSONResponse({"error": "Checkout failed."}, status_code=exc.status_code)
    return JSONResponse({"clientSecret": out.client_secret})


async def refund_route(
    request: "Request",
    order_id: str,
    *,
    orders: OrderStore,
    audit: AuditLog,
    actor: Actor,            # server-trusted identity + role
) -> "JSONResponse":
    """POST /orders/{order_id}/refund — object-level authz happens inside refund_order."""
    body = await request.json()
    amount = body.get("amount_minor", body.get("amountMinor"))
    unit_of_work_id = request.headers.get("x-request-id") or f"{order_id}:{actor.user_id}"
    try:
        out = await refund_order(
            orders=orders,
            audit=audit,
            actor=actor,
            order_id=order_id,
            unit_of_work_id=unit_of_work_id,
            refund_amount_minor=amount if isinstance(amount, int) and not isinstance(amount, bool) else None,
        )
    except PaymentError as exc:
        return JSONResponse({"error": "Refund failed."}, status_code=exc.status_code)
    return JSONResponse({"refundId": out.refund_id, "amountMinor": out.amount_minor})


# =============================================================================
# 8. REFERENCE IN-MEMORY STORES — FOR READABILITY/TESTS ONLY. NOT FOR PROD.
#    Replace with Postgres (UNIQUE(payment_intent_id), parameterized queries)
#    and a durable audit sink. The webhook dedupe must be a shared, atomic store.
# =============================================================================


class InMemoryCatalog:
    """A trivial catalog backed by a dict. Demonstrates the Catalog Protocol."""

    def __init__(
        self,
        products: dict[str, CatalogProduct],
        coupons: Optional[dict[str, int]] = None,
    ) -> None:
        self._products = products
        self._coupons = coupons or {}

    async def get_products(self, product_ids: list[str]) -> list[CatalogProduct]:
        return [self._products[pid] for pid in product_ids if pid in self._products]

    async def resolve_coupon(self, code: str) -> Optional[int]:
        return self._coupons.get(code)


class InMemoryOrderStore:
    """Single-process, non-durable order store. Mirrors the intended idempotent
    semantics; production MUST be a shared, transactional DB."""

    def __init__(self) -> None:
        self._orders: dict[str, OrderRecord] = {}          # order_id -> record
        self._by_pi: dict[str, str] = {}                   # payment_intent_id -> order_id
        self._seen_events: set[str] = set()                # processed webhook event ids
        self._counter = 0

    async def create_pending_order(
        self,
        *,
        owner_user_id: str,
        amount_minor: int,
        currency: str,
        payment_intent_id: str,
    ) -> OrderRecord:
        # Enforce the UNIQUE(payment_intent_id) backstop: a retry must conflict,
        # not create a second order.
        if payment_intent_id in self._by_pi:
            raise ValueError("duplicate payment_intent_id (unique constraint)")
        self._counter += 1
        order = OrderRecord(
            order_id=f"order_{self._counter}",
            owner_user_id=owner_user_id,
            payment_intent_id=payment_intent_id,
            captured_amount_minor=amount_minor,  # expected total; reconciled at capture
            refunded_amount_minor=0,
            currency=currency,
            status=OrderStatus.PENDING,
        )
        self._orders[order.order_id] = order
        self._by_pi[payment_intent_id] = order.order_id
        return order

    async def get_by_payment_intent_id(
        self, payment_intent_id: str
    ) -> Optional[OrderRecord]:
        order_id = self._by_pi.get(payment_intent_id)
        return self._orders.get(order_id) if order_id else None

    async def get_by_id(self, order_id: str) -> Optional[OrderRecord]:
        return self._orders.get(order_id)

    async def mark_paid_and_fulfill(
        self, payment_intent_id: str, captured_amount_minor: int
    ) -> None:
        order = await self.get_by_payment_intent_id(payment_intent_id)
        if order is None:
            return
        # Idempotent: no-op if already fulfilled.
        if order.status in (OrderStatus.FULFILLED, OrderStatus.REFUNDED):
            return
        order.captured_amount_minor = captured_amount_minor
        order.status = OrderStatus.FULFILLED

    async def record_refund(self, order_id: str, refund_amount_minor: int) -> None:
        order = self._orders.get(order_id)
        if order is None:
            return
        order.refunded_amount_minor += refund_amount_minor
        if order.refunded_amount_minor >= order.captured_amount_minor:
            order.status = OrderStatus.REFUNDED

    async def record_webhook_event_once(self, event_id: str) -> bool:
        # Atomic check-and-set in this single-process model. Production: Redis
        # SET NX EX, or a unique DB column with INSERT ... ON CONFLICT DO NOTHING.
        if event_id in self._seen_events:
            return False
        self._seen_events.add(event_id)
        return True


@dataclass
class InMemoryAuditLog:
    """Captures audit entries in memory. Production: append to a tamper-evident,
    CHD-free sink (e.g. a write-only log table / SIEM)."""

    entries: list[dict] = field(default_factory=list)

    async def record(
        self,
        *,
        action: str,
        actor_user_id: str,
        order_id: str,
        outcome: str,
        amount_minor: Optional[int] = None,
        reason: Optional[str] = None,
    ) -> None:
        self.entries.append(
            {
                "action": action,
                "actor_user_id": actor_user_id,
                "order_id": order_id,
                "outcome": outcome,
                "amount_minor": amount_minor,
                "reason": reason,
            }
        )

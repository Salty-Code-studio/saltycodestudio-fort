/**
 * server-pricing.ts — saltycodestudio-fort / examples/ecommerce
 * ===========================================================================
 * SERVER-SIDE PRICE & TOTAL COMPUTATION.
 *
 * The single most exploited e-commerce bug is trusting a client-supplied price
 * or total (OWASP A04:2021 Insecure Design). This module is the source of price
 * truth: the client sends ONLY item ids + quantities (and optionally a coupon
 * CODE — never a discount amount). Everything that touches money is recomputed
 * here from the trusted catalog, in INTEGER MINOR UNITS (cents). No floats.
 *
 * Security posture (see ../architecture.md §3 threats 1, 8, 9 and
 * ../../../PRINCIPLES.md):
 *   - Never trust client input  : price/total/currency/discount are recomputed.
 *   - Validate at trust boundary : the cart payload is allowlist-validated (zod)
 *                                  before any value is used.
 *   - Fail closed                : unavailable item, currency mismatch, bad
 *                                  coupon, or a negative total => throw, no charge.
 *   - Deny by default            : unknown products / coupons are rejected.
 *   - Parameterized queries only : no string-built SQL (OWASP A03 Injection).
 *
 * Patterns: ../../../patterns/input-validation, ../../../patterns/injection-prevention,
 *           ../../../patterns/payments-pci-ecom
 *
 *   npm i zod
 */

import { z } from "zod";

// ---------------------------------------------------------------------------
// Money is ALWAYS an integer number of minor units (cents). A branded type
// makes it a compile-time error to mix a dollar float into a cents field.
// ---------------------------------------------------------------------------
export type Cents = number & { readonly __brand: "Cents" };
const toCents = (n: number): Cents => {
  if (!Number.isInteger(n) || n < 0) throw new Error("money must be a non-negative integer (cents)");
  return n as Cents;
};

// ---------------------------------------------------------------------------
// 1. Trust-boundary validation. The client may name items + quantities and a
//    coupon CODE. It may NOT name prices, totals, currency, or discount amounts.
// ---------------------------------------------------------------------------
export const CartItemSchema = z.object({
  productId: z.string().min(1).max(64), // opaque id, looked up server-side
  quantity: z.number().int().positive().max(100), // rejects 0, negatives, floats, NaN
});

export const CheckoutInputSchema = z.object({
  items: z.array(CartItemSchema).min(1).max(100),
  couponCode: z.string().min(1).max(64).optional(), // a CODE, never an amount
});
export type CheckoutInput = z.infer<typeof CheckoutInputSchema>;

// ---------------------------------------------------------------------------
// 2. Data-layer contracts (YOUR stack). All implementations MUST use
//    parameterized queries — see queryReference at the bottom of this file.
// ---------------------------------------------------------------------------
export interface CatalogProduct {
  id: string;
  priceCents: Cents;
  currency: string; // pinned per product
  active: boolean;
  stock: number;
}

export interface Coupon {
  code: string;
  active: boolean;
  startsAt: Date | null;
  endsAt: Date | null;
  percentOff: number | null; // 0..100, OR
  amountOffCents: Cents | null; // fixed
  minSpendCents: Cents;
  maxRedemptions: number | null;
  timesRedeemed: number;
  eligibleProductIds: string[] | null; // null => all products
}

export interface PricingDeps {
  // MUST be implemented with a parameterized IN/ANY query, never interpolation.
  getProductsByIds(ids: string[]): Promise<CatalogProduct[]>;
  // MUST be a parameterized lookup; returns null for unknown codes (deny by default).
  getActiveCouponByCode(code: string): Promise<Coupon | null>;
  // Tax computed from the RESOLVED address by a tax engine, never client-supplied.
  computeTaxCents(taxableCents: Cents, address: ShippingAddress): Promise<Cents>;
}

export interface ShippingAddress {
  country: string;
  postalCode: string;
  region?: string;
}

export interface PricedLine {
  productId: string;
  quantity: number;
  unitCents: Cents; // snapshot of the catalog price at this moment
  lineCents: Cents;
}

export interface PricedOrder {
  currency: string;
  lines: PricedLine[];
  subtotalCents: Cents;
  discountCents: Cents;
  taxCents: Cents;
  totalCents: Cents;
}

// ---------------------------------------------------------------------------
// 3. The computation. This is the ONLY place an order total is produced.
//    Every branch that can't be satisfied throws (fail closed) — there is no
//    "best-effort" fallback that could let a wrong amount through.
// ---------------------------------------------------------------------------
export async function priceOrder(
  rawInput: unknown,
  appCurrency: string,
  address: ShippingAddress,
  deps: PricingDeps,
): Promise<PricedOrder> {
  // (a) Validate the boundary input. Reject anything not on the allow-list.
  const input = CheckoutInputSchema.parse(rawInput);

  // (b) Collapse duplicate product ids defensively (so quantity can't be split
  //     across lines to dodge per-line bounds).
  const wanted = new Map<string, number>();
  for (const item of input.items) {
    wanted.set(item.productId, (wanted.get(item.productId) ?? 0) + item.quantity);
  }
  for (const [, qty] of wanted) {
    if (qty < 1 || qty > 100) throw new Error("invalid aggregate quantity");
  }

  // (c) Look up authoritative prices (parameterized query inside getProductsByIds).
  const products = await deps.getProductsByIds([...wanted.keys()]);
  const catalog = new Map(products.map((p) => [p.id, p]));

  // (d) Build priced lines from the CATALOG price only. Pin currency.
  const lines: PricedLine[] = [];
  let subtotal = 0;
  const currency = appCurrency.toLowerCase();

  for (const [productId, quantity] of wanted) {
    const p = catalog.get(productId);
    if (!p || !p.active) throw new Error(`unavailable item: ${productId}`); // deny by default
    if (p.currency.toLowerCase() !== currency) throw new Error("currency mismatch"); // threat 8
    if (quantity > p.stock) throw new Error(`insufficient stock: ${productId}`);
    const lineCents = p.priceCents * quantity; // integer math only
    subtotal += lineCents;
    lines.push({
      productId,
      quantity,
      unitCents: p.priceCents,
      lineCents: toCents(lineCents),
    });
  }
  const subtotalCents = toCents(subtotal);

  // (e) Discounts: client sent a CODE; the AMOUNT is derived here, server-side.
  const discountCents = input.couponCode
    ? await resolveValidatedDiscount(input.couponCode, subtotalCents, lines, deps)
    : toCents(0);

  // (f) Tax: computed from the resolved address by the tax engine, never trusted
  //     from the client.
  const taxableCents = toCents(Math.max(0, subtotalCents - discountCents));
  const taxCents = await deps.computeTaxCents(taxableCents, address);

  // (g) Final total. Must be non-negative; otherwise fail closed.
  const totalRaw = subtotalCents - discountCents + taxCents;
  if (totalRaw < 0) throw new Error("invalid total"); // never charge a negative amount
  const totalCents = toCents(totalRaw);

  return { currency, lines, subtotalCents, discountCents, taxCents, totalCents };
}

// ---------------------------------------------------------------------------
// 4. Coupon validation — every rule re-checked server-side (threat 9). The
//    code names the coupon; this function decides whether it applies and how
//    much it is worth. Bounded so a discount can never exceed the subtotal.
// ---------------------------------------------------------------------------
export async function resolveValidatedDiscount(
  code: string,
  subtotalCents: Cents,
  lines: PricedLine[],
  deps: PricingDeps,
): Promise<Cents> {
  const coupon = await deps.getActiveCouponByCode(code);
  if (!coupon || !coupon.active) return toCents(0); // unknown/inactive => no discount

  const now = new Date();
  if (coupon.startsAt && now < coupon.startsAt) return toCents(0);
  if (coupon.endsAt && now > coupon.endsAt) return toCents(0); // expired
  if (coupon.maxRedemptions !== null && coupon.timesRedeemed >= coupon.maxRedemptions) {
    return toCents(0); // usage limit hit
  }
  if (subtotalCents < coupon.minSpendCents) return toCents(0); // min-spend not met

  // Eligibility: only the subtotal of eligible products is discountable.
  let eligibleBase = subtotalCents as number;
  if (coupon.eligibleProductIds) {
    const eligible = new Set(coupon.eligibleProductIds);
    eligibleBase = lines
      .filter((l) => eligible.has(l.productId))
      .reduce((sum, l) => sum + l.lineCents, 0);
  }
  if (eligibleBase <= 0) return toCents(0);

  // Derive the amount. Exactly one of percentOff / amountOffCents is honored.
  let discount = 0;
  if (coupon.percentOff !== null) {
    if (coupon.percentOff < 0 || coupon.percentOff > 100) return toCents(0); // sanity bound
    discount = Math.floor((eligibleBase * coupon.percentOff) / 100); // integer cents
  } else if (coupon.amountOffCents !== null) {
    discount = coupon.amountOffCents;
  }

  // A discount can never exceed the eligible base or the subtotal (no credits).
  discount = Math.min(discount, eligibleBase, subtotalCents);
  return toCents(Math.max(0, discount));
}

/**
 * Reference: how getProductsByIds MUST be implemented (node-postgres `pg`).
 * Parameterized ANY($1) — never string interpolation (OWASP A03 Injection).
 *
 *   import { Pool } from "pg";
 *   const pool = new Pool();
 *   export async function getProductsByIds(ids: string[]): Promise<CatalogProduct[]> {
 *     const { rows } = await pool.query(
 *       `SELECT id, price_cents, currency, active, stock
 *          FROM products
 *         WHERE id = ANY($1::text[])`,
 *       [ids],
 *     );
 *     return rows.map((r) => ({
 *       id: r.id,
 *       priceCents: Number(r.price_cents) as Cents,
 *       currency: r.currency,
 *       active: r.active,
 *       stock: Number(r.stock),
 *     }));
 *   }
 */

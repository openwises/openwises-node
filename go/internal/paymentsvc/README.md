# Central software payment service

This package implements the historical central software-payment contract over
the existing customer Accounts database. It does not replace the current A/C
platform tiers. `licensing.TierProductRef` and canonical tier order identities
cannot be sold, projected or revoked by the generic payment engine. Legacy
generic payments using those identifiers remain financial records for review;
their refund does not change the current tier license.

Construction requires the canonical same-database transactional projector.
`Initialize` explicitly recognizes the existing payment tables and creates the
three payment audit/review/refund-attempt tables. Unknown frozen-context columns
or missing receipt/delivery/refund uniqueness require a reviewed migration.
No merchant credential, offer or live gateway is created by initialization.

`CollectionEnabled` defaults to false and controls new checkout only. Historical
signed callbacks, owned records, cancellation and reconciliation stay available
while collection is paused. Public checkout must use `CheckoutConfirmed`, whose
offer revision is compared under the writer lock. The legacy `Checkout` method
is retained for the original in-process service contract and is not a public
route. Administrator edits also require current offer/provider revisions.

Management calls use a request-scoped `WithAdminContext`. The injected verifier
must recognize the management dispatch's private context capability and matching
verified actor. A bare actor string, an unmarked context or a missing verifier
does not authorize a management read or write. Customer methods independently
check the current active, verified buyer in the customer transaction.

Software Stripe HTTP requests explicitly pin `2026-10-28.endive`; other payment
integrations and the merchant's default API version are unchanged. Stripe's
[versioning reference](https://docs.stripe.com/api/versioning) identifies the
reviewed version. Modern invoices use the
[Invoice Payment relationship](https://docs.stripe.com/api/invoice-payment/list),
fresh PaymentIntent captured-money evidence and the actual charge. Subscription
invoices additionally match their subscription, price, quantity, complete single
line, service period and billing fields. This accounts for Stripe's
[Basil invoice changes](https://docs.stripe.com/changelog/basil/2025-03-31/add-support-for-multiple-partial-payments-on-invoices),
including out-of-band amounts. Unknown, partial or multiple funding relationships
become nonauthorizing receipts requiring review.

Checkout persists the frozen order before the one external request. Lost or
uncertain responses keep that order, including after its initial time window;
reconciliation selects existing provider objects through GET. The engine does
not create another checkout to make an uncertain request appear successful.

Verified receipts and facts are durable. A savepoint encloses the canonical
license projection and its delivery acknowledgement in the same caller-owned
transaction. Projection failure rolls both back while retaining the receipt/fact
outbox. New facts take their timestamp from the exact first verified receipt;
delayed review or delivery does not restart the purchased term. Inconsistent
legacy fact/receipt timestamps are not silently rewritten into trusted terms.
The worker gives failed outbox orders a bounded 60-second review cooldown and
continues healthy rows in the current batch. Explicit reconciliation can retry
the original facts without moving their timestamps.

Refund/dispute processing uses authenticated events as wakeups and fetches
current provider evidence. Full one-time refunds or full lost disputes can
terminate the matching generic order and revoke only its exact license/bindings.
Partial, historical subscription and ambiguous cases remain review items;
automatic proration or external cryptocurrency wallet transfers are not invented.
Refund requests persist one unique intent and provider idempotency key. A lost
response or repeated click never sends a second refund POST; reconciliation uses
GET and exact attempt metadata. Merchant/environment changes are refused while
orders, subscriptions or refund attempts still need their current connection.
Changing a fully resolved merchant does not retain an archive of old private
credentials; historical orders stay frozen and cannot be rebound to a new one.

When referral accrual is configured, `OnTerminal` is also mandatory. It receives
the same transaction for confirmed refunds/lost disputes, actual refund
completion, administrative revocation and expired-unpaid closure. Its failure
rolls back the local decision. The application composition owns the actual
referral reversal, current-source checks, paid-commission holds and their audit;
this package does not substitute a post-commit best-effort call for that contract.

Private provider settings are encrypted in the existing Accounts store. Generic
formatting/serialization exposes only presence flags. Management lists omit
checkout URLs and merchant credentials, use bounded pages, and load detail plus
review tokens under a stable writer-fenced snapshot. Tokens bind receipt and
refund evidence changes occurring within the same second.

The owner component passed actual disposable PostgreSQL acceptance, same-source
SQLite race tests, protocol bounds/version checks and the canonical adapter
tests. Provider requests and accounting-failure fixtures were synthetic. These
checks do not claim live merchant collection, a real transfer/refund or final
application publication; the release owner records those separate states.

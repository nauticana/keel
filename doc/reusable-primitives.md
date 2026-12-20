# Reusable Primitives

Small product-neutral building blocks shared by Keel consumers.

## Reusable Primitives (upstreamed from downstream services)

These generic building blocks are available directly from their Keel packages.

### `crypto` — AES-256-GCM seal/open

At-rest encryption for sensitive fields (TOTP seeds, refresh tokens, secret-manager values). Sealed output is tagged `enc:v1:` + base64(nonce‖ciphertext). `IsSealed` identifies the envelope; `Open` returns `(nil, false)` for invalid input.

```go
import "github.com/nauticana/keel/crypto"

kek, _ := crypto.LoadKEK(ctx, secrets, "field_kek")           // 32-byte AES-256 key, hex or base64
sealed, _ := crypto.Seal(kek, []byte(totpSeed))               // store in DB
if plain, ok := crypto.Open(kek, row); ok { use(plain) } else { use([]byte(row)) /* legacy */ }
```

### `handler.JSON` / `handler.JSONPublic` — typed JSON endpoint adapter

Methods on `AbstractHandler` that run the method check, the session (`JSON` only), the body read and the response. The body is bounded by `max_request_size` (413 above it) and must be valid JSON without duplicate member names; a GET's query parameters arrive as a JSON object of strings, an array for a repeated name. `JSON` binds the session to the context as its `common.CallerSession`, so the service reads the caller the same way from HTTP, a tool call or a worker. Return `*handler.APIError` for an exact status; any other error goes through `WriteServiceError`, so a registered sentinel keeps its status and an unregistered one is a sanitized 500.

```go
mux.Handle("/api/v1/widget", h.JSON("POST", func(ctx context.Context, _ *model.UserSession, body json.RawMessage) (any, error) {
    var req CreateWidget
    if err := common.DecodeJSON(body, &req); err != nil {
        return nil, handler.NewAPIError(http.StatusBadRequest, "invalid request")
    }
    return h.svc.Create(ctx, req) // the service authorizes with service.Access
}))

mux.Handle("/public/lookup", h.JSONPublic("GET", func(ctx context.Context, query json.RawMessage) (any, error) { ... }))
```

### `service.AbstractService` and `service.Access` — the base of a downstream service

A service embeds `service.AbstractService{DB, Queries}`, which prepares the named-query catalog on first use; the embedding service gets `Query`, `QueryRows`, `QueryFirst`, `Exec`, and `Atomic(ctx, fn)`, which runs `fn` over the same catalog in one transaction, committed when it returns nil and rolled back otherwise.

`Access{DB, Role}` authorizes an operation for the caller bound to the context:

| Method | Passes when |
|---|---|
| `Caller(ctx)` | a signed-in user is bound, or no caller is bound and `Role` names the worker's role |
| `Tenant(ctx, partnerID)` | the user's session tenant is `partnerID`; a worker role may act in any tenant |
| `Action(ctx, partnerID, object, action, scope)` | `Tenant` passes and the principal holds the grant |
| `Table(ctx, partnerID, action, table)` | `Action` with the `TABLE` object |
| `Platform(ctx, object, action, scope)` | the principal holds the grant, for rows no tenant owns |

Another tenant is `service.ErrNotFound` (404), a missing grant, a caller without a user or a missing repository is `service.ErrForbidden` (403), and no caller at all is `common.ErrUnauthenticated` (401). A zero principal is never authorized.

```go
type WidgetService struct {
    service.AbstractService
    service.Access
}

func (s *WidgetService) Rename(ctx context.Context, partnerID, id int64, name string) error {
    if _, err := s.Table(ctx, partnerID, "UPDATE", "widget"); err != nil {
        return err
    }
    return s.Atomic(ctx, func(tx port.TxQueryService) error { ... })
}
```

### `keeltest` — repository fakes for service tests

`keeltest.NewDatabase(grants...)` is a `port.DatabaseRepository` whose callers hold the listed `object/action/scope` grants; it records every check. `Queries` answers named queries from scripted rows (`Rows`), argument-dependent answers (`Answer`) or errors (`Fail`), and records each call; `Database.Queries` serves `GetQueryService` and `Database.Tx` serves `BeginTx` and `RunInTx`, with `Committed` and `RolledBack` set, or failing with `CommitErr` / `RollbackErr`. `keeltest.AsUser(partnerID, userID)` is a context with that caller bound. Any other repository method panics.

### `crypto.Sealer` — one KEK per purpose

`NewSealer(ctx, secrets, secretName)` loads the KEK once and seals/opens the same `enc:v1:` envelope. `SealBytes` fits byte-column hooks:

```go
taxIDs, err := crypto.NewSealer(ctx, secrets, "tax_id_kek")
payoutHandler.SealTaxID = taxIDs.SealBytes
```

### `common.RequestJSON` — typed outbound JSON calls

Sends a JSON body on the shared client and returns body + headers. Redirects stay on the original origin, so credentials are never forwarded elsewhere. A non-2xx response returns both alongside `*common.HTTPStatusError`, which classifies itself (`Unauthorized`, `RateLimited`, `Transient`, `Permanent`); mapping to provider errors and decoding stay with the caller. Bodies over `outbound_max_response_size` return the truncated body with `ErrResponseTooLarge` (joined with the status error on a non-2xx).

```go
body, hdr, err := common.RequestJSON(ctx, http.MethodPost, url, map[string]string{"Authorization": "Bearer " + tok}, payload)
var status *common.HTTPStatusError
if errors.As(err, &status) && status.Unauthorized() { return ErrReauthorize }
```

For a URL a partner or user chose, use `common.RequestJSONWith(ctx, common.PublicHTTPClient(), ...)`. `PublicHTTPClient` dials only public addresses, checked after DNS resolution, and ignores proxies; a refused address is `common.ErrNonPublicAddress`. `common.DialPublicOnly` and `common.IsPublicAddr` are the same check for a client with its own timeouts or redirect policy.

### `common.PlainText` — HTML to text

Visible text of a document or fragment: `script`/`style`/`noscript`/`template`/`title` dropped, entities decoded, whitespace collapsed, a space where a block element separated two words (`<b>wo</b>rd` stays `word`).

### `pgsql/sqlsmoke` — PREPARE every named query

Queries go through the production `pgsql.RewritePlaceholders`, so PostgreSQL validates exactly what runs. `sqlsmoke.Test` skips unless the test binary gets `-sqlsmoke`; it then connects through the libpq environment (`PGHOST`, `PGDATABASE`, ...), loads the schema files in order into a scratch schema it drops afterwards and runs one subtest per query:

```go
func TestNamedQueriesPrepare(t *testing.T) {
    sqlsmoke.Test(t, map[string]map[string]string{"orders": orderQueries}, "sql/basis.sql", "sql/app.sql")
}
```

`LoadSchema` and `Run` take a connection the test opened itself.

### Connecting a partner to a provider

`handler.OAuthConnectHandler` mounts, per provider, `authorize`, `callback`, `complete` and `test` under `/api/oauth/{provider}/`. The flow is bound to the signed-in user and partner who start it:

1. The app calls `GET authorize` with the user's session and sends the browser to the returned consent URL.
2. The provider redirects to `callback`, which checks it and returns the browser to `FrontendReturnURL?connect={provider}&ticket={ticket}`. It creates nothing.
3. The signed-in app posts `{"ticket": "..."}` to `complete`. keel connects only for the user and partner who started the flow: 403 for anyone else, 400 for a spent or expired ticket (`oauth_state_ttl_seconds`).

`client` ships `NewGoogleProvider` (and `NewGBPProvider`), `NewMetaProvider`, `NewShopifyProvider`, `NewTikTokProvider` (TikTok's `client_key` authorize and form exchange; stores the refresh token) and `NewXProvider` (PKCE, `offline.access` always requested); `NewOAuth2Provider` covers any other standard service. Scopes are the caller's. Register their refreshes with `connect.NewRefresher`: Google with `RefreshOAuth2Lib` on `google.Endpoint`, X with `connect.XRefreshSpec` (HTTP Basic, rotating refresh token), TikTok with `connect.TikTokRefreshSpec`.

With `Store` set, `POST /api/oauth/disconnect` `{"provider", "entity_id"}` deletes a connection. `connect.CredentialStoreDB.AnnounceChanges` enqueues a `connect.ConnectionChangedEvent` outbox event, payload `connect.ConnectionChange{PartnerID, EntityID, Provider, Connected}`, in the transaction of each connect, status change and disconnect; it needs the `outbox` schema.

`Nonce` (the `connect.NonceService`) holds the tickets; without it callbacks fail closed. `connect.CredentialStoreDB` enforces the binding through `client.WithInitiator`; an application's own `client.CredentialStore` must record the initiator at `CreateOAuthState` and compare it at `ConsumeOAuthState` the same way.

### OAuth connections record the scopes they were granted

Every provider's exchange writes what the provider actually returned into `partner_credential.granted_scopes`, and a refresh that reports a scope set updates it — so a feature needing a wider grant than onboarding asked for can tell, before it calls the provider and gets a 403:

```go
missing, err := store.MissingScopes(ctx, partnerID, "gsc", []string{"https://www.googleapis.com/auth/webmasters"})
if len(missing) > 0 {
    // ask this partner to re-consent, for exactly these scopes
    u, _ := provider.AuthURL(ctx, partnerID, map[string]string{client.ParamExtraScopes: client.JoinScopes(missing)})
}
```

`ParamExtraScopes` widens the consent URL without a second provider registration. The merged requested set is kept in OAuth state because RFC 6749 lets a provider omit `scope` when it granted that exact set; `BaseProvider.NoImpliedScopes` (set for Meta, where users decline individual permissions) records nothing instead. `BaseProvider.RequiredScopes` refuses a narrower grant before persistence. `GrantedScopes` returns `connect.ErrNoActiveConnection` when no connection exists.

### `worker.Scheduler` — which tenants are due?

`JobLoop` covers queue-shaped work. `Scheduler` covers the other shape — recurring per-tenant work — so a worker stops re-deriving due-ness from whatever table its task happens to write:

```go
sched := &worker.Scheduler{DB: db}
_ = sched.Schedule(ctx, partnerID, "review_poll", 6*time.Hour)   // enroll; re-intervalling keeps its place

for _, task := range due {           // due, err := sched.Due(ctx, "review_poll", 25)
    if err := poll(ctx, task.PartnerID); err != nil {
        _ = sched.Fail(ctx, task, err)
        continue
    }
    _ = sched.Complete(ctx, task)
}
```

Calendar-aligned work enrolls with a cadence instead of an interval: `sched.ScheduleCalendar(ctx, partnerID, "weekly_report", worker.Weekly(time.Monday, 9*60, loc))` or `worker.Monthly(1, 0, loc)` (a day past the month's end runs on its last day). The slot is local time in a named zone, read as `worker.WallClock{Hour, Minute, Zone}.On(year, month, day)` reads it: a time the zone skips when clocks go forward is the instant of the change, and a time it repeats when clocks go back is the first of the two; `Complete` sets the next run to the first slot after completion, so missed slots are not replayed. Re-enrolling with the same cadence keeps the pending slot; a changed cadence moves it. `Due` fails, without handing out, a schedule whose time zone no longer loads.

`RunNow(ctx, partnerID, taskKind)` makes an enrolled tenant due at the store clock for an on-demand run, keeping its interval, cadence and failure backoff; it returns `worker.ErrNotScheduled` for a tenant that is not enrolled.

Due-ness lives in `work_schedule`, so an empty run still counts and failures back off exponentially. Each `ScheduledTask` carries a lease token; `Complete` and `Fail` return `worker.ErrScheduleClaimLost` for a claim that was re-claimed after its lease lapsed, or whose tenant was dropped. The interval and task remain app-owned.

### Notification suppression and dedupe

Honoring unsubscribes, bounces and complaints is a compliance obligation (CAN-SPAM, CASL, the carrier rules for SMS), not app-specific behavior, so the check sits behind `port.NotificationService` rather than at every call site:

```go
notif := dispatcher.NewLocalNotificationService()
notif.Suppressor = &dispatcher.SuppressionService{DB: db}  // table-backed default
notif.Recipients = userService                             // resolves a UserID to its email/phone
notif.Ledger     = ledger                                  // backs NotificationRequest.DedupeKey

err := notif.Send(ctx, port.NotificationRequest{Channel: dispatcher.EmailChannel, UserID: 42, PartnerID: 7, ...})
switch {
case errors.Is(err, port.ErrNotificationSuppressed): // *port.SuppressedError carries the reason
case errors.Is(err, port.ErrNotificationDuplicate):  // an earlier Send already carried this DedupeKey
case errors.Is(err, port.ErrNotificationInFlight):   // another Send still holds it; retry later
}
```

A refusal is a typed outcome, never a silent success. The check covers the `email` and `sms` channels only, on the address the dispatcher would use — an explicit `To`, or the contact `Recipients` resolves — so a user-id send cannot bypass the list; other channels (the inbox, push device tokens) have nothing to suppress. A suppression store that is down fails the send rather than reading as "not suppressed". `SuppressionService.Suppress` / `Release` keep `notification_suppression`, scoped to a partner or, with `dispatcher.AllPartners` (stored as a NULL `partner_id`), to the whole fleet, and a fleet-wide entry outranks a tenant one. The table is partner-specific, so generic CRUD shows a tenant only its own entries; contacts are stored lowercased so a differently-cased address cannot slip past its own entry. `DedupeKey` collapses repeats through the idempotency ledger, a failed delivery releases the key so a retry is not mistaken for a duplicate, and a delivery whose completion could not be recorded is marked unknown so it is not sent twice.

### `connect.ReadinessResolver` — can this tenant's data exist?

Evaluates an injected `[]connect.Source{ID, Provider, Collected}` against the tenant's active connections: `NOT_COLLECTED` (no collector ships — connecting an account will not help), `NOT_CONNECTED`, or `READY`. Table names, collectors and user copy stay in the app.

### `content` — edit existing objects on a content platform

`ResourceWriter` reads and updates one logical field of an object addressed by `ResourceRef`; `Writers{"shopify": w}` selects the provider; `ConnectionFieldReader` resolves the partner's connection through `connect.CredentialStoreDB.ResolveAccess`. `ResolveAccess` mints OAuth access tokens under the refresh-sweep lease (one exchange per credential, fleet-wide, so a rotating refresh token is never spent twice), reuses them in-process for `oauth_access_token_cache_ttl`, and returns `connect.ErrRefreshInProgress` when another worker holds the lease past its retry window. Failures are typed: `ErrUnsupportedProvider/Kind/Field`, `ErrResourceNotFound`, `ErrAccessDenied`, `ErrThrottled` (retryable), `ErrRejected`. `ShopifyWriter` owns the Admin GraphQL transport; where each logical field lives is injected:

```go
shopify, err := content.NewShopifyWriter(content.ShopifyFieldMap{
    content.ShopifyProduct: {"body": {Input: "descriptionHtml"}, "seo_title": {SEO: "title"}},
    content.ShopifyPage:    {"seo_title": {Metafield: &content.ShopifyMetafield{Namespace: "global", Key: "title_tag", Type: "single_line_text_field"}}},
    content.ShopifyArticle: {
        "published": {Input: "isPublished", Type: content.ValueBool},
        "tags":      {Input: "tags", Type: content.ValueList},
        "author":    {Input: "author", Type: content.ValueJSON},
        "image":     {Input: "image", Type: content.ValueJSON, Selection: "{altText url}"},
    },
})
```

Values stay strings at the port; an `Input` target's `Type` says how one is decoded before it is sent — `ValueString` (the zero value), `ValueBool`, `ValueList` (a JSON array of strings or comma-separated) or `ValueJSON` (any JSON document, `""` is null). A typed field reads back as JSON text its own decoder accepts, so a read value can be written back unchanged; an object-typed input needs a `Selection` to be readable. A value that does not decode is `ErrInvalidValue` and nothing is sent.

### `content` — create, delete and upload

`ResourceCreator` builds a new object from the same logical fields `UpdateField` writes — including the ones the provider demands at creation, which the field map supplies as ordinary inputs — and returns a `ResourceRef` carrying the provider's own id, so the caller can edit or delete what it just made. `ResourceDeleter` removes one. `MediaUploader` puts a file on the platform's CDN and returns the URL to write into a field; `storage` is the wrong tool there, because it puts bytes in *our* bucket and a CMS field wants the file on the platform's own. An app therefore needs no second HTTP client for the store it is already connected to.

```go
ref := content.ResourceRef{Endpoint: endpoint, Token: token, Kind: content.ShopifyPage}

creator, err := writers.Creator("shopify")                    // ErrUnsupportedOperation if it cannot
page, _, err := creator.Create(ctx, ref, map[string]string{"title": "Sizing", "body": html})

uploader, err := writers.Uploader("shopify")
url, _, err := uploader.Upload(ctx, ref, "hero.png", "image/png", file)   // provider-hosted URL
_, err = shopify.UpdateField(ctx, page, "hero", url)
```

`MediaLister` lists the images a resource owns (`ResourceImage{ID, URL, Alt}`) and `MediaAnnotator` sets the alt text of one of them. `ShopifyWriter` implements both for a product's gallery; `SetImageAlt` confirms the image belongs to the product before `fileUpdate`, which would otherwise accept any file in the shop, and reports a foreign one as `ErrResourceNotFound`. An article's or collection's single featured image is a field — map it as `ValueJSON` with a `Selection`.

A `ShopifyTarget{Redirect: true}` field retires a page, article, product or collection behind a URL redirect. Writing a target creates or retargets the redirect, then unpublishes the object from the storefront; writing `""` republishes it and deletes the redirect. A live object reads as `""`. An already-unpublished object without a redirect is rejected because rollback could not safely restore it. `RedirectLister` lists the store's redirects and `RedirectCreator` adds one. The connection needs `read_online_store_navigation` and `write_online_store_navigation`; products and collections also need `write_publications`.

`SiteFileWriter` reads and writes a file at the site root, such as `/robots.txt` or `/llms.txt`; a read returns what the last write sent, `""` when there is none, and writing `""` removes what a write added. `ShopifyWriter` writes `/robots.txt` into the main theme's `templates/robots.txt.liquid` after Shopify's default rules, unless the theme's own template already replaced them, and waits for the theme job (`read_themes`, `write_themes`). Any other path is an uploaded file behind a redirect, read back only from `cdn.shopify.com`; Shopify follows a redirect only for a path it does not serve itself.

`Writers.Creator` / `.Deleter` / `.Uploader` / `.Lister` / `.Annotator` / `.RedirectLister` / `.RedirectCreator` / `.SiteFileWriter` select the provider and report `ErrUnsupportedOperation` when its writer does not carry that capability, so no call site type-asserts. `ShopifyWriter` implements all of them: create and delete map to each kind's own mutation shape (Shopify puts the id in the input for some kinds and beside it for others), and `Upload` runs the staged-upload / POST / `fileCreate` sequence and waits for the asset to leave `PROCESSING` — a URL that is not servable yet would publish as a broken image. Uploads are capped at `MaxUploadBytes` (default 20 MiB, `ErrMediaTooLarge`) because the staged target is signed for an exact size; `PollAttempts` and `PollInterval` bound the wait, and exhausting them is `ErrThrottled`, not a failure.

### Store orders — `commerce`

`commerce.OrderReader.Orders(ctx, token, endpoint, updatedSince, after)` returns one `OrderPage` of a store's orders updated at or after `updatedSince`, oldest update first; pass the page's `Next` back as `after` until it is empty. `commerce.Order` carries money and payment state only, no customer data: id, display name, currency, and in minor units the subtotal, discounts, shipping, tax, total and the amount refunded so far, with `TaxesIncluded`, a `FinancialStatus` (`pending`, `authorized`, `paid`, `partially_paid`, `partially_refunded`, `refunded`, `voided`, `expired`; empty when the store reports none), the test flag, and the ordered, processed, cancelled and updated times. A sync stores the page and keeps the newest `UpdatedAt` as its next `updatedSince`, so refunds and cancellations that arrive later update the stored order.

`commerce.ShopifyOrderReader{Currencies}` reads the Admin GraphQL `orders` query sorted by `UPDATED_AT` with an `updated_at:>=` filter, converting each `shopMoney` amount by the currency table's exponent (`*geo.Currencies`); a value with excess precision, an unknown financial status or mixed currencies fails the page with `ErrRejected`. The subtotal is Shopify's `subtotalPriceSet`, line items after discounts; Shopify's `Order` exposes no total before discounts. Throttled responses wait for the query-cost bucket to refill (at most a minute per wait, five waits by default). `PageSize` defaults to 100 (at most 250). The endpoint must be an `https://<shop>.myshopify.com/admin/api/<version>` URL. The token needs `read_orders`, and `read_all_orders` for orders older than 60 days.

### Shopify mandatory compliance webhooks

`handler.ShopifyComplianceHandler` serves `customers/data_request`, `customers/redact` and `shop/redact` on one public route: capped raw body, `X-Shopify-Hmac-Sha256` verified under the app secret named by `SecretName` (401 on mismatch), routed by `X-Shopify-Topic` (unknown topic 404) to a `port.ShopifyComplianceService`. `service.BaseShopifyComplianceService` journals each request (ids only, no contact data) and acknowledges it — complete for an app that stores no Shopify customer data. An app that does embeds it and overrides the topics it holds data for; `connect.CredentialStoreDB.ConnectionsByShopDomain` resolves the shop to its connections in any status, since `shop/redact` arrives after the uninstall.

```go
compliance := &handler.ShopifyComplianceHandler{
    Service:    &service.BaseShopifyComplianceService{Journal: journal},
    Secrets:    secrets,
    SecretName: "shopify_api_secret",
}
mux.HandleFunc("/public/webhook/shopify/compliance", compliance.Handle)
```

### `browser` — headless Chrome

`Launcher` owns what is easy to get wrong around chromedp: a per-launch profile dir removed on cancel, a sweep of profile dirs leaked by killed processes, new-mode headless, a crashpad-safe flag set, and `TMPDIR`/`HOME` for the Chrome subprocess. Settings are fields, wired from the app's own flags — keel adds no config keys for it.

```go
launcher := &browser.Launcher{Headless: true, Journal: journal}

// one page: load, probe, capture
renderer := &browser.DOMRenderer{Launcher: launcher}
res, err := renderer.Render(ctx, browser.RenderRequest{URL: u, Evaluations: map[string]string{"cmp": "!!window.__tcfapi"}})
found := res.Truthy("cmp")

// many pages on one Chrome: the tab context takes any chromedp action
session, err := launcher.Start(ctx)
defer session.Close()
tabCtx, closeTab := session.NewTab(30 * time.Second)
defer closeTab()
```

Depend on `browser.Renderer`, not `*DOMRenderer`, so a pooled implementation can replace it without touching callers. An expression that throws evaluates to `nil`; one that could not run is reported in `RenderResult.EvaluationErrors`.

`CaptureRequests` records what the page asked the network for — a library that loaded is not a beacon that left. Each `NetworkRequest` carries URL, method, Chrome's resource type (`Ping` for `sendBeacon`), status (0 while unanswered) and Chrome's error text for a failed one (`net::ERR_BLOCKED_BY_CLIENT`); redirect hops are separate entries. The list stops at `MaxRequests` (default 1000) and sets `RequestsTruncated`; bodies are never recorded, and a cross-origin iframe's requests run in another renderer and are not seen. `Settle` waits after load before anything is captured, for tags that fire late. Matching URLs to vendors is the caller's job. `Launcher.NewAllocator` is the lower-level entry for code that manages its own chromedp contexts.

### `reference` — CrUX, Knowledge Graph, Wikidata, IndexNow

```go
key := reference.APIKey{Secrets: secrets, SecretName: "google_api_key"}
crux := &reference.CrUXClient{APIKey: key}
rec, err := crux.RecordForURL(ctx, pageURL, reference.CrUXFormFactorPhone) // falls back to the origin aggregate
```

`ErrNoAPIKey` means "not tried" (no secret named, or it is empty); `ErrCrUXNoData` means CrUX publishes nothing for the URL or origin; an unpublished metric is `CrUXNoValue`. `KGClient.FindEntity` and `WikidataClient.FindEntity` return an empty match, not an error, when nothing is found. `WikidataClient.UserAgent` is required by Wikimedia policy. Other failures are `*common.HTTPStatusError`, so `RateLimited()` / `Transient()` classify them.

`IndexNowClient{APIKey, KeyLocation}.Submit(ctx, host, urls)` posts in batches of 10,000 and stops at the first failed batch; 400/403/422/429 map to `ErrIndexNowBadRequest` / `KeyInvalid` / `URLMismatch` / `RateLimited`. The host must serve the key at `/<key>.txt` or `KeyLocation`. `VerifyKeyFile(ctx, host)` reads that file back through `common.PublicHTTPClient` (or `KeyFileClient` when set) and returns `ErrIndexNowKeyNotServed` when it is missing or different, or when the host resolves to an internal address; a transient failure is a plain error, never a verdict about the host.

### `reference.Geocoder` — address ↔ point, and the `geo` columns it fills

`Geocoder` is the provider-independent port (`Geocode`, `Reverse`); `GoogleGeocodeClient` is the shipped implementation, so an app can move to Mapbox or Nominatim without its callers changing. A result carries the point, the provider's normalized components (street, city, county, state, country, postal code) and a `Precision` the caller must be able to reject on — a city centroid silently turns a proximity ranking into noise:

```go
geocoder := &reference.GoogleGeocodeClient{APIKey: key, Region: "us"}
addresses := &geo.AddressService{DB: db, Geocoder: geocoder} // MinPrecision defaults to GEOMETRIC_CENTER
point, err := addresses.EnsureCoordinates(ctx, partnerID, street)
```

`geo.AddressService` fills `partner_address.latitude` / `longitude`, which nothing else in keel writes: a row that already has a point costs no vendor call and is never overwritten, a placement coarser than `MinPrecision` is `geo.ErrPrecisionTooCoarse` and is not stored, and the street line is geocoded together with the row's city/state/zip/country. Nothing found is `reference.ErrNoGeocodeMatch`; a quota refusal — which this API reports inside a 200 body — is `reference.ErrGeocodeQuotaExceeded`. Which addresses are worth geocoding, geo-grid construction and ranking by point stay with the app.

### `common` — URL and parsed-HTML helpers

`WithScheme` (bare host → `https://`), `ResolveURL` (DNS check with a `www.` fallback, `ErrHostUnresolvable`), and over `*html.Node`: `ExtractLinks`, `ExtractTitle` (skips `<svg>` icon titles), `ExtractText` (verbatim), `PlainTextNode` (`PlainText` for a parsed subtree), `PlainTextLines` (the same text split at block boundaries, one whitespace-collapsed entry per non-empty run).

### `service.PartnerDomainService` — does this URL belong to the partner?

`Owns(ctx, partnerID, rawURL)` returns the normalized URL when its host is one of the partner's `partner_domain` rows or a subdomain of one (a stored `www.` is ignored, names compare as lowercase punycode), and refuses with `ErrInvalidURL` (not absolute http(s), or carrying credentials), `ErrInvalidPartner`, `ErrNoPartnerDomain`, `ErrURLNotOwned`, or `ErrDomainStore` when no database is wired. Check it before fetching a partner-supplied URL, so `evilexample.com` never passes for `example.com`.

`Names(ctx, partnerID)` returns the partner's domains as normalized names, primary first, for matching many hosts with `domain.CoveredBy(host, name)` after one query. `Primary(ctx, partnerID)` returns the primary domain as stored, or the first domain when none is marked primary. Both return `ErrNoPartnerDomain` when the partner has no usable domain.

### `service.Health` — health check for any mux

`Health(db)` answers 200 `ok` when the database responds to a ping within two seconds and 503 otherwise, without detail. `HttpBackend` mounts it at `/health`; a standalone mux mounts it itself.

### Session partner for multi-partner users

Login, `GetUserById`, token refresh and the phone, email and social lookups put the user's earliest current `partner_user` membership in the session (ordered by `begda`, then `partner_id`; ended memberships are ignored), so the partner does not change between refreshes. `UserService.ListPartners(userID)` returns every current membership in the same order and `UserService.IsMember(ctx, partnerID, userID)` reports one. In a caller's transaction, `user.TenantAccountCreator.JoinPartnerTx` opens a dated membership and `MoveMembershipEndTx(ctx, tx, partnerID, userID, begda, endda)` sets the end (nil: open-ended) of the membership starting at `begda`, or of the current one when `begda` is nil; the end must be after the start (`ErrInvalidMembershipPeriod`) and not overlap another membership (`ErrAlreadyMember`). It writes the date only; `EndMembership` also ends role assignments and revokes tokens.

A user belongs to at most one partner at a time. PostgreSQL enforces it with the exclusion constraint `partner_user_no_overlap` (needs the `btree_gist` extension), so two memberships of one user can never overlap; an insert that would overlap fails with SQLSTATE 23P01 (`pgsql.IsExclusionViolation`). To move a user, end the membership and create a new row.

### Ending a membership

`UserService.EndMembership(ctx, partnerID, actorID, userID, reason)` sets `endda` on the open `partner_user` row and, in the same transaction, ends the user's open `user_permission` rows, hands each ended row with the acting user to the change log when its table logs changes, and revokes every refresh and access token; with `LocalUserService.OAuthTokens` set it also revokes the user's authorization-server refresh tokens. Rows are ended, never deleted. `handler.MembershipHandler` mounts `partner_user/end` for the session partner, gated by `PARTNER_USER` `END` (seeded for `PARTNER_ADMIN`). It also mounts `partner_user/directory` (`GET ?q=`), gated by `PARTNER_USER` `DIRECTORY` (seeded for `PARTNER_ADMIN`; an application grants it to the roles that choose colleagues, such as reviewers): `UserService.Members(partnerID, search)` returns the session partner's current members as `{userId, name}` only, ordered by name, filtered by a case-insensitive name substring of at most 100 characters, and bounded by `max_list_page_size`.

The same handler manages a partner's staff, each route gated by the `PARTNER_USER` action of its name and seeded for `PARTNER_ADMIN`:

| Route | Service | Result |
|---|---|---|
| `GET partner_user/staff` | `Staff(ctx, partnerID)` | current members as `{userId, name, email, roles}`, `roles` being their open partner-scoped roles; ordered by name, bounded by `max_list_page_size` |
| `POST partner_user/grant_role` `{userId, roleId}` | `GrantPartnerRole` | 204; a role already held is left as is |
| `POST partner_user/revoke_role` `{userId, roleId}` | `RevokePartnerRole` | 204; ends the grant and, in the same transaction, revokes the member's tokens so the role stops at once |
| `POST partner_user/invite` `{email, roles}` | `StaffInvitation.Invite` | 202; mails a verified account a single-use link valid for `staff_invite_ttl` (default 7 days, 1 second–30 days), and any other address a note to register first, so the response never reveals whether an account exists |
| `POST partner_user/accept_invite` `{token, invitation}` | `StaffInvitation.Accept` | 204 for the signed-in account the link was minted for: joins the partner and grants the invited roles in one transaction; open to any signed-in account |

A role change refuses a role that is not `partner_scoped` (400 `role_not_partner_scoped`), a user who is not a current member of the session partner (404 `no_membership`), the caller's own roles (409 `self_action`) and, for a revoke, a role not held (404 `no_role_grant`). An invitation is an `actiontoken` bound to the partner, the inviter and the role list, so a tampered link is 400 `invalid_action_token`. It is redeemed once: a link opened by another account, an inviter who has left the partner, a role no longer partner-scoped, or an account belonging to another partner spends it with 409 `invite_refused`. Invitations need `MembershipHandler.Invitations`; without it both routes answer 501. The writes use named SQL, so the service hands each `user_permission` row to the change log itself before it commits; a failed record rolls the change back. A partner administrator adds members only through these services, never by generic `partner_user` insert.

A `partner_user` or `user_permission` row is read-only once `endda` is set (`data.EndedReadOnlyTables`): generic Update, Patch and Delete skip it, and a later change is a new row. No seeded role may update or delete a `partner_user` row through generic REST, so a membership ends only through the route.

### `common.CallerSession` — who is calling, anywhere a context flows

`CallerSessionFromContext(ctx)` reads what keel's OAuth, API-key and request-id middlewares bound — principal, subject, partner, session user, key, scopes, request id — and fails closed on an unauthenticated context. `WithCallerSession` is the inverse for workers acting on a claimed job, so a background task carries the same identity a request would.

### `common.Period` — effective dating in Go

`Period{From, To}` is the `begda`/`endda` convention: `From` inclusive, `To` exclusive, zero `To` open-ended. `Contains(t)` and `Ordered()` replace the per-project copies of the same three lines.

### `entitlement` — signed entitlements verified offline

A vendor's `entitlement.Signer` (`NewSignerFromPEM`, RSA 2048 bits or more) signs a `Document` into a `File`: the canonical JSON payload, `PS256` signature and key id. The document names the product, customer, installation, plan, quotas (keys the product defines; `Unlimited` sets no limit, an unnamed key admits nothing), issue, expiry and grace days. An installation builds `NewVerifier` over the public keys it embeds, several during a key rotation, and `Verify(data)` returns the document without reading the clock. `Document.StateAt(now)` is active, grace or expired, `RenewalDue(now, window)` reports the renewal window and `Admits(key, count)` checks a quota.

### `idempotency` — replay-safe mutating operations

`port.IdempotencyLedger` records a key as in flight, completed with a non-nil opaque result, or unknown. `Begin` returns the prior entry so a replay hands back the stored result, a concurrent caller sees the claim, and an unknown outcome blocks retries until reconciled. A granted claim carries a fence that every later write must present. With a `Lease`, an in-flight claim not `Renew`ed within it is taken over under a new fence and the previous holder's ledger writes fail. The fence protects the ledger, not the side effect: takeover requires an idempotent target or provider fencing. `ReclaimUnknown` fences an unknown key; the stronger `port.ReconciliationLedger` can also fence an abandoned in-flight key after the caller establishes that normal execution is no longer authoritative. `PgsqlLedger` uses the database clock; its `Purge(ctx, prefix, olderThan)` deletes completed keys that start with `prefix` and were last written more than `olderThan` ago, keeping in-flight and unknown keys. A purged key replays as new, so `olderThan` must exceed the time a replay can arrive; the prefix keeps one caller's purge away from keys of another (`notification:` for `LocalNotificationService.Ledger`). `MemoryLedger` is process-local.

#### Inbound requests: `Idempotency-Key`

`handler.IdempotencyHandler.Wrap` gives routes the contract; nothing else honors the header.

```go
idem := &handler.IdempotencyHandler{
    AbstractHandler: handler.AbstractHandler{UserService: userSvc, Journal: journal},
    Requests:        &idempotency.RequestStore{DB: db},
}
backend.Handle(idem.Wrap(orders.Routes(common.RestPrefix)))
```

The key belongs to the caller (session user, API key or OAuth subject, within its partner), the method and the route with its query. The first response is stored in `idempotent_request` for `idempotency_window` seconds (default 86400, 3600 to 604800), and a repeat gets it with `Idempotency-Replayed: true`.

| Case | Answer |
|---|---|
| No header, or `GET`, `HEAD`, `OPTIONS` | Runs normally |
| Malformed or repeated header | 400 |
| No authenticated caller | 401 |
| Same key, another body | 422 `idempotency_key_reused` |
| First request still running, or its process stopped before recording an outcome | 409 `idempotency_in_flight` |
| First request panicked, or its response exceeded 1 MiB | 409 `idempotency_outcome_unknown` |
| First response was 401, 403 or 429 | Runs again: nothing was executed |
| Any other first response, 5xx included | Replayed |

A wrapped handler answers 401, 403 or 429 only before it changes anything. Status, body, `Content-Type`, `Content-Disposition`, `Location` and `ETag` are stored, so do not wrap a route that returns credentials or streams. Browser clients need `Idempotency-Key` in `HttpBackend.AllowHeaders`.

### `actiontoken` — a link that authorizes one action

An emailed or chat decision link crosses an untrusted channel, so it must authorize exactly one action and never a session. `Service{DB, Ledger}.Mint(ctx, user, Binding{Action, ResourceKey, Digest}, ttl)` returns a 64-hex token and stores only its hash in `action_token`; the expiry is judged by the database clock.

`Redeem` refuses malformed, unknown, expired, revoked, or mismatched tokens without consuming them. Otherwise it claims the token and runs the action under `action_token:<claim id>` after the callback's fresh authorization check. A nil error or `*Failure` is recorded up to `MaxResultBytes`; another error becomes `*UnknownOutcome`. Retries return the recorded outcome and never rerun the action. `Reconcile` fences an abandoned in-flight or unknown claim and records the result of checking what happened. Only call it after normal execution is no longer authoritative. Digest mismatch invalidates changed content.

### `outbox.HTTPDispatcher` — signed webhooks off the outbox

An `outbox.Dispatcher` that POSTs each event to one partner-owned HTTPS endpoint. The application owns event names, payloads and subscription storage; it enqueues **one outbox row per subscriber**, so each destination retries and dead-letters independently, and injects a `WebhookDestinationResolver` that answers with that row's `{PartnerID, URL, SecretRef}`.

```go
dispatcher, err := outbox.NewHTTPDispatcher(outbox.HTTPDispatcherConfig{
    Resolver: subscriptions, // outbox.WebhookDestinationResolver
    Secrets:  secrets,       // secret.SecretProvider; SecretRef is read per delivery, never cached
    Egress:   outbox.EgressPolicy{AllowedHosts: []string{"hooks.partner.example", "*.partner.example"}},
})
w := &outbox.Worker{Dispatcher: dispatcher}
```

Body — ids are strings because they are bigint; `payload` is the event's JSON verbatim (`null` when empty):

```json
{"id":"7","type":"finding.created","aggregateType":"finding","aggregateId":"99","partnerId":"42","payload":{}}
```

| Header | Value |
|---|---|
| `Webhook-Id`, `Idempotency-Key` | the outbox event id — stable across retries; receivers dedupe on it |
| `Webhook-Timestamp` | unix seconds of this attempt |
| `Webhook-Signature` | `v1,` + base64(HMAC-SHA256(key, `id.timestamp.body`)) |

The scheme is [Standard Webhooks](https://www.standardwebhooks.com/) v1, so receivers can use an existing verifier; Go receivers call `outbox.VerifyWebhookSignature`. A secret prefixed `whsec_` is base64-decoded into the key, any other value is used as raw bytes.

| Outcome | Result |
|---|---|
| 2xx | delivered |
| 408, 425, 429, 5xx, transport error or timeout, secret lookup failure | retried with the worker's backoff |
| any other status, a redirect, an egress rejection, invalid payload JSON, an event without a partner, a destination owned by another partner | `outbox.PermanentError` — dead-lettered on the first attempt |

Egress fails closed: HTTPS only, no credentials in the URL, the host must match `AllowedHosts` (exact, `*.suffix`, or `*`), and the *resolved* address is checked at connect time, so a listed name pointing at a loopback, private, link-local or CGNAT address is refused (`AllowPrivateNetworks` lifts that for in-cluster receivers). Redirects are never followed, the proxy environment is ignored, the response body is read up to 64 KiB and discarded, and one attempt is bounded by `Timeout` (10s; keep it below the worker's `LeaseTTL`). Errors stored in `last_error` name the host only, never the URL. Any `Dispatcher` or resolver can return `outbox.Permanent(err)` to skip the remaining retries.

### `common.Backoff` — capped exponential retry delay

`Backoff{Base, Max, Entropy}.Delay(attempt)` waits between half and all of `Base·2^(attempt-1)`, capped at `Max` (equal jitter, so retries of one failure spread out); `Seconds(attempt)` is the same in whole seconds, at least one, for a SQL interval. A zero `Base` is one second, a zero `Max` is uncapped, and a nil `Entropy` is `math/rand/v2`; inject `Entropy` for exact delays in tests. The `notify` and `outbox` workers use it.

### `clock` — injectable time

Services take a `clock.Clock` instead of calling `time.Now` / `time.After`, so tests advance time rather than wait for it. It covers waiting as well as reading: injecting only `Now` still leaves a service that sleeps for a real second. Production passes `clock.System{}`; tests pass `clock.NewFake(time.Time{})` and call `Advance`.

### `handler.HeaderCarrier` — errors that carry response headers

Any error in the chain implementing `ErrorHeaders() http.Header` has those headers written on the error response, so retry advice survives the status+message mapping. `WriteServiceError` writes them, so a handler that parses its own body keeps them as `JSON` handlers do.

```go
return nil, handler.NewAPIError(http.StatusTooManyRequests, "rate limited").WithHeader("Retry-After", "30")
```

### `handler.WellKnownHandler` — app-association files

```go
wk := &handler.WellKnownHandler{Documents: map[string][]byte{
    handler.AppleAppSiteAssociationPath: aasaJSON,
    handler.AndroidAssetLinksPath:       assetLinksJSON,
}}
if err := wk.Validate(); err != nil { … } // non-JSON document fails wiring
srv.Handle(wk.GetPublicRoutes())
```

Answers GET/HEAD with `application/json` and a direct 200 — Apple and Android reject a redirect, so mount it on the apex host itself.

### `handler.CSRF` — double-submit-cookie helper

For server-rendered admin pages in downstream services (keel's own JWT API doesn't need this). `Issue` mints a token and sets it in an HttpOnly/Secure/Strict cookie; `Validate` constant-time compares it against the form field. Cookie name / path / TTL are struct fields.

```go
csrf := &handler.CSRF{CookieName: "myapp_csrf", Path: "/", TTL: 2 * time.Hour}
// GET render: tok, _ := csrf.Issue(w); render with hidden <input name="csrf_token" value="{{tok}}">
// POST handler: if !csrf.Validate(r, "csrf_token") { http.Error(w, "forbidden", 403); return }
```

### `handler.AdminSessionStore` — opaque-token in-memory session

Replaces the "cookie value == static admin secret" anti-pattern with a revocable, expiring, server-minted token. Cookies are the caller's concern — the store is just the token→expiry map, so it composes with any handler stack. In-memory: tokens are lost on restart, which is usually the right behavior for an admin/console area.

```go
store := handler.NewAdminSessionStore(2*time.Hour, 10_000)
// login: tok, _ := store.Create(); http.SetCookie(w, ...{Value: tok})
// guard: c, _ := r.Cookie(...); if !store.Valid(c.Value) { http.Error(w, "forbidden", 403); return }
// logout: store.Delete(tok)
```

### `data.Collect[T]` — typed rows from a named query

`QueryService.Query` boxes every cell into `[][]any` and each read goes through a `common.As*` switch. For a hot query, `data.Collect` scans each row straight into typed variables in SELECT-list order:

```go
type Widget struct{ ID int64; Name string }

widgets, err := data.Collect(ctx, qs, qWidgetsOfOwner, func(r port.RowScanner) (Widget, error) {
    var w Widget
    return w, r.Scan(&w.ID, &w.Name)
}, ownerID)
```

It needs the optional `port.RowQuerier` capability (`QueryEach`), which both pgsql query services implement, including those bound to a transaction; any other service returns `data.ErrRowsUnsupported`.

For metadata-driven dynamic-schema reads, keep using `QueryService.Query` — the `[][]any` shape is intentional for the REST engine and table-action handlers; replacing it with typed scans would defeat the purpose.

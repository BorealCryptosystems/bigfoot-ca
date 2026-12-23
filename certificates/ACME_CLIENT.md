# ACME client transport

`ca.NewGenericACMEClient` selects an HTTPS RFC 8555 directory with a caller
owned account private key. Its configuration requires a positive request
timeout of at most ten minutes. `RootCAs` is optional; nil uses the system
trust store. `ClientCertificate` is optional and is presented only when
explicitly supplied as a matching certificate and signing key. The generic
transport connects directly and ignores ambient HTTP proxy variables;
deployments requiring a proxy need a separate transport design.

The directory origin is approved by default. `AllowedOrigins` names at most
16 additional HTTPS origins. Each entry is an origin without credentials,
query, fragment or path other than `/`. Resource URLs longer than 2048 bytes,
unapproved origins, redirects of signed requests and malformed or oversized
replay nonces are refused. The error does not imply that an earlier ACME
mutation was rolled back. The caller owns the account key and TLS identity
and must not mutate them while the client is active.
Directory and account responses must be UTF-8 `application/json` objects of
at most 1 MiB, with unique field names and bounded nesting.

`RecoverExistingACMEAccount` sends `onlyReturnExisting` with the current
private key and selects the returned account only after a well-formed account,
Location and orders URL have been checked. It does not create an account.
By default, a missing account `orders` URL is rejected. Set
`GenericACMEClientConfig.AllowMissingAccountOrders` only for a known server
that omits this field: the client may then select and read the account, but
`GetAccountOrders` still fails rather than treating the missing URL as an
empty list. An `orders` URL that is present must still pass syntax and origin
validation. Without a usable order list, callers need another reliable way
to reconcile an uncertain order before retrying its creation.
An existing `deactivated` or `revoked` account can be read for diagnosis;
the generic client refuses signed mutations and order listing on it.

The `WithContext` constructor and account operation variants use the caller's
`context.Context` for directory discovery, nonce retrieval, signed POST and
response reading. A nil or already canceled context is rejected before a
request. Cancellation while fetching a nonce prevents the signed request;
cancellation after a signed POST may leave the server mutation committed.
The caller must preserve a durable uncertain state and reconcile it before
another mutation. Existing methods use `context.Background()` for callers
that do not supply a context. The configured HTTP timeout still applies to
each request. Waiting for another account operation to release its lock is
cancelable for the `WithContext` operations.
When a strict ACME JSON or problem response finishes reading, the client
checks the attached HTTP request context before decoding. If cancellation
or a deadline has already occurred, use `errors.Is` to recognize
`context.Canceled` or `context.DeadlineExceeded`, even if the body ended
with a clean EOF. A truncated JSON response on a live request remains a
protocol error. Cancellation does not establish whether a signed POST took
effect.

`RegisterGenericACMEAccount` sends one account creation request. The caller
must persist its account key first. `AgreedTermsURL` must equal the directory's
advertised terms URL exactly; it is empty when no terms are advertised. The
optional external account key ID and raw MAC key must be supplied together,
and are required when the directory advertises EAB. HS256 needs at least
32 bytes of MAC key; the maximum accepted key is 1024 bytes and the key ID
is at most 256 printable ASCII bytes. At most ten contact URIs of 512 bytes
each are accepted. A failed network request may have created the account;
retry with `onlyReturnExisting` using the same private key instead of
repeating account creation. After an attempted registration with an uncertain
result, the same client refuses another registration call until account
recovery succeeds. A new process must preserve this uncertainty in its own
durable state before another mutation. The caller owns and protects the MAC
key. Registration and `onlyReturnExisting` recovery are serialized on one
client instance; other ACME account mutations must not run concurrently with
these calls.

`GetAccountOrders` reads RFC 8555 `{"orders":[...]}` responses and follows
Bigfoot CA `Link: rel="next"` cursor pages. It verifies the page URL before
the next signed request and returns an error instead of a partial list when
the traversal is malformed or exceeds 32 pages, 64 entries per page or
2,048 entries total. The previous bare-array response is not accepted.
The per-request timeout is selected when constructing the client; the page
limit bounds the number of requests.

`GetGenericACMEAccount` reads the selected account by POST-as-GET.
`UpdateGenericACMEAccount` sends only an explicit contact list; an empty,
non-nil list clears contacts, while nil is refused. It does not send a new
terms agreement or EAB. The response must confirm the requested contacts.
`DeactivateGenericACMEAccount` sends only `status=deactivated` and changes
the selected local account state only after a validated response. A lost or
malformed response leaves the outcome uncertain for the caller's durable
state. Contact updates and deactivation require a selected valid account;
account reading also accepts an inactive account. Account operations are
serialized on one client instance.

Generic error responses expose a `GenericACMEProblemError` with the problem
type and HTTP status, without the remote detail in its error text. For
`userActionRequired`, validated HTTPS terms and instance URLs are available
for display to a human. They are never opened automatically. Missing or
malformed links cause an error without either URL. These generic account
methods are Go client operations. For CLI enrollment, see the
[signature](../docs/signature-subjects.md), [composite](../cli/docs/composite.md)
and [KEM](../cli/docs/ml-kem.md) workflows.

`NewGenericOrderWithProfileContext` adds an explicit profile to the signed
`newOrder` payload only when the caller supplies a nonempty name. Bigfoot CA
accepts 1–64 ASCII bytes from `a-z`, `0-9` and `-`, and requires the exact
name to appear with a nonempty description entry in the directory's
`meta.profiles`. This character and length rule is a Bigfoot CA client
restriction; `draft-ietf-acme-profiles-03` does not prescribe that grammar.
An empty name selects the default request and omits `profile`. The caller
must persist the requested profile with its order intent before the request,
compare it with later order snapshots, and reconcile an uncertain outcome
before retrying. A successful `newOrder` response with a different profile
is reported as uncertain, with the validated order URL when available.

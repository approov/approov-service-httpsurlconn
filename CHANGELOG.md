# Changelog

All notable changes to this package will be documented in this file.

The format is based on Keep a Changelog and this project adheres to Semantic Versioning.

## [3.7.0] - 2026-11-27

Entries marked **Breaking** need a source change. See [Upgrading from 3.5.x](README.md#upgrading-from-35x).

### Changed
- **Breaking:** `initialize` passes every non-empty account ID and comment to the Approov SDK and the SDK decides, so the layer no longer compares account IDs itself. It resets the configuration each time, so make your configuration calls after it. It throws `IllegalArgumentException` for a null context, also in bypass mode (`""`).
- **Breaking:** A request that carries a header that the package added does not follow redirects by itself. Thus the platform does not send those headers to another location. Follow a redirect with a new request and `addApproov`. See [redirects](ADVANCED.md#redirects).
- **Breaking:** The message signing helper classes moved from `io.approov.util.http.sfv` and `io.approov.util.sig` to `io.approov.util.httpsurlconn.http.sfv` and `io.approov.util.httpsurlconn.sig`. Update imports of classes such as `SignatureParameters` and `ComponentProvider`.
- **Breaking:** `SignatureParametersFactory` has a new protected field, `useInstallMessageSigning`, which starts `true`. Its parameters no longer set the algorithm, because the signer produces one signature for each algorithm that the factory selects. A subclass that sets `useAccountMessageSigning = true` directly now produces both signatures. Call `setUseAccountMessageSigning()` to produce the account signature only.
- Google Tink 1.23.0 replaces BouncyCastle. The AAR bundles Tink in a relocated package, so it cannot clash with your own dependencies. The published POM adds none.
- The package depends on Approov SDK 3.7.0, where 3.5.x depended on 3.5.3.
- The package substitutes secure string headers on requests to secrets-only API domains as well as on token-protected ones. A secrets-only API has no token header.
- The package substitutes secure strings only for a token fetch `SUCCESS` or `UNPROTECTED_URL` over https. For all other token fetch statuses, under each mutator, the request keeps the placeholders that your app set.
- After a token fetch failure, a request to a host that you did not add to Approov goes out with no change. It has no token or trace header, and the standard mutators do not fail it. The package finds the hosts that you added in the pin set of the SDK. An exception from your own mutator still fails the request.
- Each request that the package pins sets `Connection: close`, so that it opens its own connection and the pins apply to it. A `Connection` header that your app sets stays.
- A failed secure string fetch no longer fails the request under the standard mutators. The package writes the status name in place of the placeholder, after any required prefix, for example `Bearer REJECTED`, and the request proceeds. For `UNKNOWN_KEY`, the header keeps the value that your app set. If your mutator returns `true` for a status other than `SUCCESS`, the package uses `false`.
- The package matches pins against the certificate chain that the platform validated. A pin matches the host without regard to case and with one trailing dot ignored.
- If the SDK cannot supply the pins, connections continue on OS trust and the package logs one error.
- `ApproovRejectionException` is now a subclass of `ApproovFetchStatusException` with the status `REJECTED`, so a handler for `ApproovFetchStatusException` catches it. Its constructor and getters stay the same.
- Your `handleInterceptorProcessedRequest` hook cannot change the token or trace header that the package set. The package puts the header back and logs a warning once per process. A message signature covers the header that the package set.
- `getLastARC()` makes no token fetch of its own. It returns the ARC of the most recent token, secure string or custom JWT fetch, or an empty string.
- The package logs a missing install or account signature as a warning once per process. It logs a request that it sends unsigned as an error once per process. It logs later occurrences at debug level.
- The signed `@target-uri` leaves out an explicit default port (`:443` for `https`, `:80` for `http`) and any `#fragment`. The signed `@authority` is the lowercase host with a non-default port. The signature uses the path `/` for a URL with no path. The package no longer reads the URL with `java.net.URI`. A host factory matches the host name without regard to case and without a port.
- The package signs the URL in the normalized form that Android sends. Android percent-encodes some characters, such as `|` or a space in the path and characters that are not ASCII, and keeps existing escapes. If the package cannot parse a URL, it sends the request unsigned and logs one error.
- The signed `@query` starts with `?`, and is `?` alone for a URL with no query, as RFC 9421 requires. The signed `@query-param` value uses the form encoding of RFC 9421.
- A signature covers each component once, also when the token header is one of the optional headers of the factory.
- Only a required body digest that cannot be generated fails a request closed, as an `ApproovException` with a `RequiredBodyDigestException` cause. Any other failure to build the signature parameters sends the request unsigned and logs an error. Examples are missing base parameters and an exception from your own factory.
- A request that `addApproovToConnection` buffers looks up its headers without regard to case, as `HttpURLConnection` does. A message signature over a request with a body covers the header values that the package sends.
- If a signature covers a header that the request does not carry, the package sends the request unsigned and logs an error. Before, it signed an empty value.
- A structured field decimal keeps the leading zeros of its fraction, so `1.05` stays `1.05`.
- An unsupported message signing algorithm fails the request with `ApproovException`, where 3.5.x threw `IllegalStateException`.

### Deprecated
- `getMessageSignature(message)`. Use `getAccountMessageSignature`.
- `setApproovHeader`, `setApproovTraceIDHeader`, `getApproovTokenHeader`, `getApproovTokenPrefix` and `getApproovTraceIDHeader`. Use `setTokenHeader(header, prefix)`, `setTraceIDHeader(header)`, `getTokenHeader()`, `getTokenPrefix()` and `getTraceIDHeader()`.

### Added
- `ApproovDefaultMessageSigning.combined()` and `combined(ApproovServiceMutator decisions)` give a signer that adds both the install and the account signature and makes the decisions you pass, for example `ApproovDefaultMessageSigning.combined(ApproovServiceMutator.ALWAYS_PROCEED)`.
- Message signing can produce the account signature as well as the install signature: `SignatureParametersFactory.setUseInstallAndAccountMessageSigning()`.
- `ApproovServiceMutator.CLOSE_FAILURE`, the default, which keeps the 3.5.x token decisions, and `ALWAYS_PROCEED`, which never aborts a request on a token fetch failure.
- `ApproovService.getServerAdjustedCurrentTimeMS()`, the current time corrected to the Approov servers' clock. Message signatures take their `created` and `expires` times from it. If the server time is not available, the package uses the device clock and logs a warning.
- `ApproovDefaultMessageSigning.RequiredBodyDigestException`, which a factory throws when a required body digest cannot be generated.
- `ApproovException(String, Throwable)` and `ApproovException(Throwable)`, which keep the original exception as the cause.
- The names shared by all Approov packages: `isApproovServiceEnabled()`, `isApproovProtectionEnabled()`, `setInstallAttributes(String)`, `getTokenHeader()`, `getTokenPrefix()`, `getTraceIDHeader()`, `setTokenHeader(header, prefix)` and `setTraceIDHeader(header)`.
- `ApproovService.setLoggingLevel(ApproovLogLevel)`, `INFO` by default. `OFF` silences the layer, and debug logging for the `ApproovService` tag raises any other level to `DEBUG`. The package logs the loggable token at `DEBUG` only, with the URL without its query, user info or fragment.

### Removed
- **Breaking:** `prefetch()`. The SDK manages prefetching itself.
- **Breaking:** `setProceedOnNetworkFail` and `getProceedOnNetworkFail`. Install a service mutator instead. `ApproovServiceMutator.ALWAYS_PROCEED` sends a request after a network failure with an empty token header, or with the status if you call `setUseApproovStatusIfNoToken(true)`. To send it with no Approov header, use your own mutator whose `handleInterceptorFetchTokenResult` returns `false` when `ApproovServiceMutator.isNetworkFailure(status)` is `true`.
- **Breaking:** `setApproovInterceptorExtensions`, `getApproovInterceptorExtensions` and the `ApproovInterceptorExtensions` interface. Use `setServiceMutator`, `getServiceMutator` and an `ApproovServiceMutator`. Rename your `processedRequest` method to `handleInterceptorProcessedRequest`.
- BouncyCastle, which the package no longer bundles.

## [3.5.7] - 2026-11-27

### Added
- Integration tests that run the package against a test Approov SDK.
- CHANGELOG-vs-tag validation in the publish workflow: a release fails fast if the top `## [x.y.z]` CHANGELOG entry does not match the pushed git tag.
- The runtime Approov user-property now reports the service-layer version (`approov-service-httpsurlconn/<version>`): a `BuildConfig.APPROOV_SERVICE_VERSION` field (default `dev`) is baked from `-PapproovServiceVersion`, the Maven publish workflow passes the release tag (`-PapproovServiceVersion=${{ github.ref_name }}`), and `setUserProperty` appends it. Previously a bare, version-less string was reported.
- Full `build_and_test.yml` CI (builds the AAR and runs the unit and integration tests on push to `main` and on PRs), plus automatic release tagging gated behind it (`tag-release` job): once tests pass, the top CHANGELOG entry drives a matching git tag, which triggers the Maven publish workflow. Skipped if the tag already exists.

### Changed
- Android build migrated from the unmaintained `com.github.johnrengelman.shadow` 8.1.1 plugin to the maintained fork `com.gradleup.shadow` 8.3.11 for Gradle 9 compatibility (Gradle 9 removed `FileCopyDetails.mode`, making the old plugin fail with a `MissingPropertyException`). Shaded BouncyCastle jar verified byte-identical; minimum supported Gradle remains 8.3.
- Removed the defunct `jcenter()` repository from the root build — JCenter is shut down and the `jcenter()` method is removed in Gradle 9.
- **`NO_APPROOV_SERVICE`**: the request now proceeds with an **empty** `Approov-Token` header (and a trace ID if the SDK provides one) as evidence that Approov processing occurred, instead of omitting the headers.

### Removed
- **Automated query parameter substitution** (`addSubstitutionQueryParam`, `removeSubstitutionQueryParam`, `getSubstitutionQueryParams`, `substituteQueryParams`, `substituteQueryParam`) — Issue #14. `java.net.URL` is immutable once the connection is opened, and the automated path broke the request-mutation tracking that message signing relies on. Fetch secure-string query values with `fetchSecureString()` and build the URL before `openConnection()` (see USAGE.md / REFERENCE.md).

### Fixed
- Message signing: a signature-base build failure and a `Signature`/`Signature-Input` serialization failure now fail open (log at error, proceed unsigned) to match the fail-open policy of the other Approov service layers; a required body digest and an unsupported algorithm remain fail-closed.
- A **required** body digest that cannot be generated now fails closed via `ApproovException` (the documented `addApproov` contract) rather than a raw `IllegalStateException`.
- **Empty config after a valid config is now ignored** — it no longer resets state / downgrades a protected layer to bypass. Approov protection remains active under the original config and the empty call is not forwarded to the SDK.
- `setApproovHeader(header, null)` no longer prepends the literal string `"null"` to the token — a `null` prefix is treated as no prefix.
- Bypass-mode hostname verification now delegates to the default/OS verifier instead of accepting unconditionally, so OS certificate/hostname trust validation is never skipped.
- An empty trace ID returned by the SDK is now emitted as an empty header value rather than omitted.

## [3.5.6] - 2026-05-30

### Added
- `addApproov(HttpsURLConnection, byte[])` overload that computes the message-signing `Content-Digest` over the supplied repeatable body bytes and covers it with the signature. The legacy `addApproov(HttpsURLConnection)` still gracefully skips the body digest when no body is available.

### Improved
- Tightened SDK initialization: service-layer state is now only reset and committed after the native SDK confirms success, preserving the prior operating mode (protected or bypass) if initialization fails.
- `null` config now throws `IllegalArgumentException` instead of being silently coerced to bypass mode; pass `""` explicitly for bypass.

### Changed
- **Dependency isolation**: BouncyCastle is now shaded and relocated into `io.approov.internal.httpsurlconn.bouncycastle` (via the Shadow plugin) so it is no longer an exposed/transitive dependency and cannot clash with an app's own copy. Added consumer ProGuard/R8 rules (`consumer-rules.pro`) preserving the `com.criticalblue.approovsdk` SDK and its native methods. BouncyCastle bumped to `bcprov-jdk15to18:1.84`.

### Fixed
- **Message-signing fail-open conformance**: the account-signature branch, base64 decode, and ASN.1/DER ES256 decode now **fail open** (proceed unsigned, logged at error level) instead of aborting the request. Only a required body digest that cannot be generated and an unsupported signing algorithm still fail closed. The backend remains the enforcement point for signatures.

---

## [3.5.5] - 2026-05-22

### Added
- Public visibility getter methods `isInitialized()` and `isApproovEnabled()`.
- Overhauled and restructured `README.md` based on the standard `3.5.3` quickstart template, with original reference links migrated to the bottom.
- Overloaded `initialize(Context, String, String)` support to allow passing custom initialization options and reinitialization comments.

### Fixed
- Corrected parameter mapping in `initialize(Context, String, String)` to map the `comment` argument correctly to the 4th parameter of the native SDK instead of the 3rd (`updateConfig`) parameter.
- Added safety checks for `null` and empty config strings during initialization to normalize parameters and prevent native initialization conflicts.
- Aligned default `initialize` method to pass `null` comment instead of `""` to prevent initialization mismatches.
- Added strict gating to all native API calls to prevent `IllegalStateException` crashes when called before initialization or during bypass mode.
- Cleaned up static state between unit tests using a new `@VisibleForTesting` static `reset()` method.

## [3.5.4] - 2026-05-21

### Added
- `ApproovServiceMutator` support to centralize decision points in the `HttpsURLConnection` service flow.
- `USAGE.md`, `REFERENCE.md`, and `CHANGELOG.md` at the repository root.
- `setUseApproovStatusIfNoToken` support for propagating fetch status in the Approov token header when no token is available.
- `Approov-TraceID` configuration helpers.
- Configurable query parameter substitution APIs.
- `addApproovToConnection(HttpsURLConnection)` for flows that need to continue with a wrapped connection.

### Changed
- `ApproovService` now routes request-preparation decisions through the service mutator.
- `addApproov(HttpsURLConnection)` preserves the original in-place API, while `addApproovToConnection(HttpsURLConnection)` supports mutator-driven signing, optional URL substitution, and deferred body-aware processing.
- Message signing now supports the `HttpsURLConnection` request path, including optional body digest generation when request buffering is used.

### Deprecated
- `ApproovInterceptorExtensions` in favor of `ApproovServiceMutator`.
- `setProceedOnNetworkFail()` and `getProceedOnNetworkFail()` in favor of `ApproovServiceMutator`.
- `getMessageSignature()` in favor of `getAccountMessageSignature()`.

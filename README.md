# unimo-sdk-java

[![ci](https://code.nolog.cz/thinking.tools/unimo-sdk-java/actions/workflows/ci.yml/badge.svg?branch=main&label=ci)](https://code.nolog.cz/thinking.tools/unimo-sdk-java/actions?workflow=ci.yml)
[![coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fcode.nolog.cz%2Fthinking.tools%2Funimo-sdk-java%2Fraw%2Fbranch%2Fbadges%2Fcoverage.json)](https://code.nolog.cz/thinking.tools/unimo-sdk-java/actions?workflow=ci.yml)
[![Release](https://jitpack.io/v/org.codeberg.thinking_tools/unimo-sdk-java.svg)](https://jitpack.io/#org.codeberg.thinking_tools/unimo-sdk-java)

Java/Android port of the TypeScript E2EE client SDK (`sdk/ts`). Post-quantum (ML-DSA-87 +
ML-KEM-1024), HKDF-SHA-384-derived keys, SHA-384 names, AES-256-GCM content encryption (crypto suite 2,
CNSA 2.0 algorithms only) — wire-compatible
with the gateway and the TS SDK.

## Status

| Phase | Scope | State |
|---|---|---|
| 0 | Scaffold + cross-language conformance harness | ✅ done |
| 1 | `crypto` + `shared` (byte-exact interop foundation) | ✅ done |
| 2 | Identity: `Members`, `Validators`, register/login, `deriveKeys` unlock, `ApiClient` (OkHttp) | ✅ done — **live-verified** vs gateway (register→login→unlock) |
| 3 | `VaultController`: manifest CAS PUT/GET, member add/remove + key rotation, reauth | ✅ done — **live-verified** (addMember+rotation, new-member login, reauth, removeMember) |
| 4 | `Tasker`: chunked storage upload/download/delete + CAS | ✅ done — **live-verified** (single + multi-chunk 8.4 MiB round-trips, CAS bump) |
| 5 | Collections/KV + `ReactiveValue` observable (dependency-free) | ✅ done — **live-verified** (create/persist/reload + survives key rotation) |
| 6a | Billing + Invites (manager-area read/write) | ✅ done — **live-verified** (create→claim→finalize→login; billing catalog) |
| 6b | WebSocket `Connection` (`vault:event` push) + minimal `Account` + collection watch | ✅ done — **live-verified** (real blob_put push received; Account upload/download; another device's edit merged live and after a reconnect) |
| 7 | WebSocket `Search` (typing suggestions + full web search) + `Connection` request/response | ✅ done — **live-verified** (suggest round-trip + error-frame path; full results need gateway search providers) |
| 8 | WebSocket `LLM` (streamed text turns, cancel) | ✅ ported from TS `LLM.ts` — the live round-trip self-skips when the gateway has no model configured |

**Feature-complete** vs the TypeScript SDK (the only TS gaps are also stubs there: `LIST`/`CRDTLIST` collection types, and the Tasker reactive task-queue/progress UI convenience). `Search` is a **Java-first** addition — the TS SDK has no search client yet; it speaks the gateway's WS `search` domain directly.

Live coverage: **48 checks** in `IntegrationRunner` (email OTP → register/login/unlock · member add/remove + key rotation · reauth · single + multi-chunk encrypted storage + CAS · KV collection create/reload/rotate · billing catalog · the meter (with a login, read anew over the socket and on every reconnect) · full invite create→claim→finalize→login · WebSocket `vault:event` push · search suggest round-trip · model turn round-trip · Account wrapper · collection watch: live edit, reconnect catch-up, manifest update; the full search-results checks self-skip loudly when the gateway lacks working search providers, the model turn when it has no model, the billing catalog when it has billing off; set `UNIMO_SEARCH_LIVE=1` / `UNIMO_LLM_LIVE=1` to FAIL instead). Offline cross-language conformance: **45/45**.

**UI binding:** `ReactiveValue<T>` is a neutral, dependency-free observable (`get`/`set`/`update`/`subscribe`/`onChange`). Adapt at the UI edge — `MutableLiveData` (`rv.subscribe(ld::postValue)`) for Views/Java, or `MutableStateFlow` (`rv.subscribe { flow.value = it }`, read via `collectAsState()`) for Compose. The core stays Android-free and pure-JVM-testable.

## Dependencies (two)

- **`org.bouncycastle:bcprov-jdk18on:1.81`** — ML-DSA-87, ML-KEM-1024, HKDF-SHA-384. Used via
  **low-level APIs** (no JCA provider registration) to avoid clashing with Android's bundled
  `com.android.org.bouncycastle`.
- **`com.squareup.okhttp3:okhttp:4.12.0`** — HTTP + WebSocket (Phase 2+).

Everything else is core JVM: AES-GCM/SHA-384 (`javax.crypto`/`java.security`), Base64/Hex
(BouncyCastle encoders), JSON (hand-rolled `shared/Json` — canonical writer + parser),
`CompletableFuture` for the async network surface.

### Why not native PQC?

`javax.crypto.KEM` (JDK 21) is only a generic API; ML-KEM/ML-DSA *implementations* are
JDK 24+ (SunJCE) and Android 17 (Keystore) only. Neither works here: **Android's providers have
no HKDF**, and the SDK requires **seed-derived,
exportable** keypairs (recovery devices re-derive keys from a seed) — the opposite of
Android Keystore's non-exportable, hardware-bound keys. BouncyCastle is the only fit.

## Layout (mirrors `sdk/ts/src_ts`)

```
src/main/java/com/unimo/sdk/
├── crypto/   CryptoPQ (ML-DSA/ML-KEM), AEAD (AES-GCM), CryptoUtils (sha384, hkdf384, hashName,
│             derivations), SeedRandom (deterministic keygen), CodedException
├── shared/   Consts, Helpers (hex/base64/concat), Json (canonical + parse)
└── client/   (Phase 2+)
conformance/  ConformanceRunner + vectors.json (golden oracle from the TS SDK)
```

## Install (JitPack)

Published from this Codeberg repo via [JitPack](https://jitpack.io/#org.codeberg.thinking_tools/unimo-sdk-java).
Add the JitPack repository, then the dependency — BouncyCastle and OkHttp come in transitively.

**Gradle**

```gradle
repositories {
    mavenCentral()
    maven { url 'https://jitpack.io' }
}

dependencies {
    implementation 'org.codeberg.thinking_tools:unimo-sdk-java:v0.0.1'
}
```

**Maven**

```xml
<repositories>
  <repository>
    <id>jitpack.io</id>
    <url>https://jitpack.io</url>
  </repository>
</repositories>

<dependency>
  <groupId>org.codeberg.thinking_tools</groupId>
  <artifactId>unimo-sdk-java</artifactId>
  <version>v0.0.1</version>
</dependency>
```

Any pushed tag, `main-SNAPSHOT` (latest commit), or a commit hash works as the version.

## Web search

Search rides the same authenticated WebSocket as `vault:event` push (there is no HTTP search
route). `search:typing` → suggestions (free); `search:query` → full results (counted against
the vault's search quota).

```java
Account account = new Account(serviceUrl, vault, true); // keepAlive=true opens the WS
Search search = account.search();

List<String> suggestions = search.suggest("post-quantum").get();

Search.Response res = search.search("post-quantum cryptography",
    early -> System.out.println("suggestions: " + early)).get();
for (Search.Result r : res.results) {
  System.out.println(r.title + " — " + r.url);
}
```

Failures reject the future with a `CodedException`: the gateway's error code (or `WS_ERROR`)
for server-side errors, `WS_TIMEOUT` after 20s without a reply, `CONNECTION_CLOSED` when the
socket is down or drops mid-request, `BAD_FRAME` when a `search:results` reply is malformed
(missing `data`), `EMPTY_QUERY` (thrown synchronously) for blank queries.
A throwing `onSuggestions` callback rejects the future with a `HANDLER_ERROR` `CodedException`
wrapping it — keep the early-frame handler cheap and non-throwing.

## Model turns

On an account with a live connection (`keepAlive=true`), `account.llm()` streams one text turn
through the gateway's model proxy over the same WebSocket (`llm:request` → `llm:delta`… →
`llm:end`; quota-counted). No tools; a turn cut at the token cap ends with `finishReason`
`"length"`; a gateway fault rejects with a `CodedException` carrying its code (`LLM_DISABLED`,
`UPSTREAM`, `RATE_LIMITED`, `TIER_UNAVAILABLE`, …); `EMPTY_MESSAGES` is thrown synchronously.
Cancelling the future (`turn.cancel(false)`) tells the gateway with `llm:cancel`.

```java
LLM.Options o = new LLM.Options();
o.onDelta = piece -> System.out.print(piece); // socket reader thread, in order
LLM.Turn turn = account.llm().complete(Arrays.asList(
    new LLM.Message("system", "Answer briefly."),
    new LLM.Message("user", "What is unimo?")), o).get();
turn.text; // every delta, joined
```

## Connection recovery (Android wiring — required)

A dropped socket reconnects on its own (exponential backoff, 250 ms → 30 s), and client pings
detect a half-open one within 20–40 s. OS events make recovery immediate instead of waiting on
backoff or ping timeouts — feed them into the connection:

```java
ConnectivityManager cm =
    (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
Connection conn = account.connection();
cm.registerDefaultNetworkCallback(new ConnectivityManager.NetworkCallback() {
  @Override public void onAvailable(Network network) { conn.networkAvailable(); }
  @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
    // onAvailable can fire before the network is validated (DNS not yet working) — this
    // second trigger retries once validation lands. networkAvailable() is idempotent.
    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) conn.networkAvailable();
  }
  @Override public void onLost(Network network) { conn.networkLost(); }
});
```

Requires `ACCESS_NETWORK_STATE`. Also call `conn.probe()` from `onResume()` — it covers drops
that happen with no network change (e.g. a gateway restart while the app sits in the
background), and leaves a handshake or reauth already under way alone. `networkLost()` kills the
transport at once instead of waiting minutes for TCP timeouts; `networkAvailable()` reconnects
immediately, or cancels a half-dead attempt and retries once. On a socket that looks open but has
been quiet, both send a `ping` it must answer within 4 s, as the connection also does after the
device slept. Search and LLM requests made while the socket is down wait up to 3 s for it.
Auth-expiry recovery (401 upgrade rejection / `1008` close → reauth → reopen) stays automatic and
needs no wiring.

## Staying current (collection watch)

With `keepAlive`, a collection loaded through `Account.getCollection` stays current by itself —
no polling, no reload on resume:

```java
KVContent notes = account.getCollection("notes").join(); // first load downloads, then watches
account.onRemoteChange(name -> {                           // SDK thread — marshal to main
  if ("notes".equals(name)) runOnUiThread(this::render);   // null = manifest changed
});
```

- **Live:** a `vault:event` frame for the collection carries its new version; the SDK downloads
  and merges only when that version is newer than the local copy (its own uploads cost nothing).
- **Reconnect:** frames are live-only, so on every (re)open the SDK refetches the manifest and
  sends one body-less `HEAD` per loaded collection, downloading only what moved while the socket
  was down.
- **Reload:** calling `getCollection` again on a loaded collection is a `HEAD`, not a download.

`onRemoteChange` fires only when newer remote state was merged: with the collection's name for
its content, or with null for the manifest (members, collections list — re-call `getCollection`
to pick up a collection another device just created). Pending local edits survive every merge.

## Build & test

```bash
# Gradle (consumer path)
gradle test

# No-Gradle path (what CI/dev can run with just a JDK): fetch the 4 compile jars into libs/
M=https://repo1.maven.org/maven2
curl -sLo libs/bcprov-jdk18on-1.81.jar  $M/org/bouncycastle/bcprov-jdk18on/1.81/bcprov-jdk18on-1.81.jar
curl -sLo libs/okhttp-4.12.0.jar        $M/com/squareup/okhttp3/okhttp/4.12.0/okhttp-4.12.0.jar
curl -sLo libs/okio-jvm-3.6.0.jar       $M/com/squareup/okio/okio-jvm/3.6.0/okio-jvm-3.6.0.jar
curl -sLo libs/kotlin-stdlib-1.9.10.jar $M/org/jetbrains/kotlin/kotlin-stdlib/1.9.10/kotlin-stdlib-1.9.10.jar
CP=$(printf 'libs/%s:' bcprov-jdk18on-1.81.jar okhttp-4.12.0.jar okio-jvm-3.6.0.jar kotlin-stdlib-1.9.10.jar)
javac -cp "$CP" -d out $(find src/main/java -name '*.java') conformance/ConformanceRunner.java conformance/IntegrationRunner.java
java -cp "out:$CP" conformance.ConformanceRunner conformance/vectors.json

# Live end-to-end test (needs the `bun run dev:local` gateway up on :3000):
java -cp "out:$CP" conformance.IntegrationRunner http://localhost:3000
# Registration is email-OTP gated and dev gateways never mail: the runner reads the code off Valkey
# (UNIMO_VALKEY, default redis://:devpass@127.0.0.1:6379 = the dev:local bundled instance).
```

## Conformance workflow

`conformance/vectors.json` is generated from the **real** noble/WebCrypto crypto:

```bash
bun tools/gen-conformance.ts   # in ts-sdk: regenerate after any TS crypto change
```

The Java port must reproduce every vector byte-for-byte (keygen-from-seed public keys,
SHA-384 and HKDF outputs, canonical JSON, AEAD wire bytes with associated data, the multi-chunk head,
cross-language sign/verify + decapsulate).

## Interop contract (verified)

- **ML-DSA-87**: FIPS-204 pure, empty context (`0x00‖0x00‖M`), hedged signing, over the UTF-8
  bytes of the canonical JSON.
- **ML-KEM-1024**: FIPS-203; 64-byte seed = `d‖z`.
- **HKDF-SHA-384**: no salt, info = the label string (RFC 5869). Names (memberId, KV keys, chunk ids)
  are the first 32 bytes of SHA-384, as hex.
- **AEAD**: AES-256-GCM, `[12B IV][ciphertext][16B tag]`.
- **Canonical JSON**: recursive key sort + compact `JSON.stringify`.

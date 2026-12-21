package com.unimo.sdk.client;

import com.unimo.sdk.client.Members.MemberInfoBasics;
import com.unimo.sdk.client.collections.KVContent;
import com.unimo.sdk.crypto.AEAD;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoPQ;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import com.unimo.sdk.shared.Validators;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Port of {@code sdk/ts/src_ts/client/Vault.ts}: login, the held manifest and what this member's
 * keys open in it, manifest updates (members, collections, invites) and reauth.
 *
 * <p>Threads (Java only; the TS original has one). Two things keep the held manifest whole:
 *
 * <ol>
 *   <li>turns ({@link #exclusive}): updates and refreshes of the manifest run one at a time.
 *   <li>{@link #lock}: a turn moves the manifest, the keys and the collections list under it, and a
 *       reader outside a turn (a pending invite looked up, logout) takes it, so it never sees a
 *       manifest next to keys that do not open it. Never held across a network call.
 * </ol>
 */
public final class VaultController {
  /** How often an update is applied again on top of a manifest another device committed first. */
  private static final int MANIFEST_CAS_RETRIES = 3;

  private final String serviceUrl;
  private final String vaultId;
  private final MemberInfoBasics activeMember;
  private volatile String authToken;
  /** Where the manifest this device trusts is kept between logins; null keeps nothing. */
  private final CacheStore cache;
  /** What that manifest is sealed under: made from the seed at login, which is not kept. Guarded by
   *  {@code lock}; zeroed and null once the account is destroyed. */
  private byte[] sealKey;

  private final Object lock = new Object();
  private volatile Map<String, Object> vaultManifest;
  private volatile int manifestVersion;
  private volatile String etag;
  private volatile byte[] aeadVaultKey;
  private volatile boolean isManagerMember;
  private volatile byte[] managersKey;
  private volatile byte[] collectionsKey;
  private volatile List<Map<String, Object>> memberList;
  /** The last turn: the next one starts when it has ended. */
  private final AtomicReference<CompletableFuture<Void>> manifestTurn =
      new AtomicReference<>(CompletableFuture.completedFuture(null));
  /** Collections being created: their first blob is on its way and no manifest lists them yet, but
   *  their names are taken. Logout empties it, which abandons them. */
  private final Set<CollectionController> pendingCollections = ConcurrentHashMap.newKeySet();
  /** Serializes {@link #reauth()} dispatch so concurrent 401s share one POST and one token. */
  private final Object reauthLock = new Object();
  /** Non-null while a reauth is in flight; {@link #reauth()} joins it instead of re-dispatching. */
  private CompletableFuture<ReauthOutcome> inFlightReauth;
  /** Fired once when a reauth comes back {@link ReauthOutcome#REVOKED}: a manager removed this
   *  device. Wired by {@link Account}. */
  volatile Runnable onRevoked;
  /** Fired whenever a reauth mints a new auth token. Wired by {@link Account}. */
  volatile Runnable onTokenRefreshed;
  /** Fired when a reauth is definitively refused ({@link ReauthOutcome#REJECTED}: 401/403/404/426,
   *  or 2xx without a usable token). Wired by {@link Account#onAuthRejected}. */
  volatile Consumer<CodedException> onAuthRejected;
  /** Run when an update here had to take in a manifest another device committed first. Nothing else
   *  announces that one: its frame finds the version already held. Wired by {@link Tasker#hookVault}. */
  volatile Runnable onAdopted;
  /** Told when the gateway is caught handing out what no member wrote: a manifest no manager of this device
   *  signed, or a collection older than one this device holds. What was asked for fails with the same error.
   *  Wired by {@link Account#onUntrusted}. */
  volatile Consumer<CodedException> onUntrusted;

  /** Observable list of this vault's collections (decrypted from the manifest at unlock). Listeners
   *  run inside the update that changed the list: they must not wait for another update of this vault. */
  public final ReactiveValue<List<CollectionController>> collections = new ReactiveValue<>(new ArrayList<>());
  /** The collections listed, held here: {@link #collections} and {@link #listCollections} hand out the list
   *  unmodifiable, and what is set on {@link #collections} reaches neither the manifest nor a key. */
  private volatile List<CollectionController> listedCollections = Collections.emptyList();

  /** The meter as the gateway last told it (see {@link Account#quota}); null until it has. */
  public final ReactiveValue<Map<String, Object>> quota = new ReactiveValue<>(null);

  private VaultController(
      String serviceUrl,
      String vaultId,
      String etag,
      String authToken,
      MemberInfoBasics activeMember,
      CacheStore cache,
      byte[] sealKey) {
    this.serviceUrl = serviceUrl;
    this.vaultId = vaultId;
    this.etag = etag;
    this.authToken = authToken;
    this.activeMember = activeMember;
    this.cache = cache;
    this.sealKey = sealKey;
  }

  /**
   * Sign a login request, POST it, and hold the manifest the server answers with: the manifests after
   * the one this device saved last time, each checked against the one before ({@link
   * Validators#follows}), or, with nothing saved, the server's as it is. The {@code seed} is not kept: the
   * session holds the keys made from it, and the caller's seed stays the caller's to zero.
   */
  @SuppressWarnings("unchecked")
  public static CompletableFuture<VaultController> init(
      String serviceUrl, String accountName, byte[] seed, CacheStore cache) {
    MemberInfoBasics member = Members.buildMember(seed);
    byte[] sealKey = cache == null ? null : CryptoUtils.hkdf384(seed, "unimo-cache-v1", 32);
    String name = accountName.trim();
    ManifestResult saved = readSaved(cache, sealKey, member.memberId, name);
    Map<String, Object> loginPayload =
        Json.obj(
            "accountName", name,
            "memberId", member.memberId,
            "timestamp", System.currentTimeMillis(),
            "knownVersion", saved == null ? 0 : saved.version);
    Map<String, Object> loginBody =
        Json.obj(
            "payload", loginPayload,
            "signerId", member.memberId,
            "signature", Helpers.base64(CryptoPQ.sign(member.dsaKeys.secretKey, Helpers.utf8(Json.canonical(loginPayload)))));

    return ApiClient.makeRequest("POST", serviceUrl + "/api/auth/login", loginBody)
        .exceptionally(
            failure -> {
              // The gateway no longer lists this device in the account: removed, and its word is taken for it.
              Throwable cause = failure instanceof CompletionException ? failure.getCause() : failure;
              if (saved != null
                  && cause instanceof CodedException
                  && "NOT_A_MEMBER".equals(((CodedException) cause).getCode())) {
                throw new CodedException("This device is no longer a member of \"" + name + "\".", "MEMBER_REVOKED", cause);
              }
              throw failure instanceof CompletionException ? (CompletionException) failure : new CompletionException(failure);
            })
        .thenCompose(
            resp -> {
              if (!Boolean.TRUE.equals(resp.get("ok"))) {
                throw new CodedException(String.valueOf(resp.getOrDefault("message", "Login failed")), "LOGIN_FAILED");
              }
              Map<String, Object> head = (Map<String, Object>) resp.get("accountVault");
              int headVersion = intOr(resp.get("manifestVersion"), 1);
              if (head == null || !(head.get("payload") instanceof Map) || !name.equals(payloadOf(head).get("name"))) {
                throw new CodedException("Invalid vault manifest received from server", "INVALID_MANIFEST");
              }
              if (saved != null && headVersion < saved.version) {
                throw new CodedException(
                    "Manifest rollback: server " + headVersion + " < saved " + saved.version, "MANIFEST_ROLLBACK");
              }
              if (saved != null && headVersion == saved.version && !Json.canonical(head).equals(Json.canonical(saved.vault))) {
                throw new CodedException("The server holds another manifest under the saved version", "MANIFEST_UNTRUSTED");
              }
              // shortcut: a device without a saved manifest trusts the one the server hands it if a manager it
              // lists signed it; an anchor sealed into the invite (the inviter's version and manifest hash) would close that.
              if (saved == null && !Validators.isValidVaultManifest(head, Consts.VAULT_TYPE_ACCOUNT)) {
                throw new CodedException("Invalid vault manifest received from server", "INVALID_MANIFEST");
              }
              // Behind the server: the latest is taken in one step when a manager this device trusts signed it.
              boolean signedByTrusted =
                  saved != null && headVersion > saved.version && Validators.follows(saved.vault, saved.version, head, headVersion);
              ManifestResult start = saved != null && !signedByTrusted ? saved : new ManifestResult(head, headVersion);
              VaultController vc =
                  new VaultController(
                      serviceUrl,
                      (String) payloadOf(start.vault).get("id"),
                      (String) resp.get("vaultEtag"),
                      (String) resp.get("authToken"),
                      member,
                      cache,
                      sealKey);
              vc.hold(start);
              vc.takeQuota(resp);
              // Signed by a manager it does not know: the manifests in between show who added that one.
              CompletableFuture<Boolean> caughtUp =
                  headVersion > start.version ? vc.exclusive(() -> vc.adoptFrom(start)) : CompletableFuture.completedFuture(false);
              return caughtUp.thenApply(
                  adopted -> {
                    vc.save();
                    return vc;
                  });
            })
        .whenComplete(
            (vc, failure) -> {
              if (failure != null && sealKey != null) Arrays.fill(sealKey, (byte) 0); // no session keeps it
            });
  }

  private static String savedKey(String memberId) {
    return "unimo-manifest-" + memberId;
  }

  /** The manifest this device saved, still valid and of {@code accountName}; null when there is none. An
   *  entry that does not open is dropped. Same entry as the TS SDK's cache. */
  @SuppressWarnings("unchecked")
  private static ManifestResult readSaved(CacheStore cache, byte[] sealKey, String memberId, String accountName) {
    if (cache == null) return null;
    String sealed = cache.getItem(savedKey(memberId));
    if (sealed == null) return null;
    try {
      Map<String, Object> entry =
          Json.parseObject(new String(AEAD.decrypt(sealKey, Helpers.fromBase64(sealed)), StandardCharsets.UTF_8));
      Map<String, Object> vault = (Map<String, Object>) entry.get("vault");
      if (!Validators.isValidVaultManifest(vault, Consts.VAULT_TYPE_ACCOUNT) || !accountName.equals(payloadOf(vault).get("name"))) {
        return null;
      }
      return new ManifestResult(vault, ((Number) entry.get("version")).intValue());
    } catch (RuntimeException unreadable) {
      System.err.println("[Vault] saved manifest unreadable, dropping: " + unreadable);
      cache.removeItem(savedKey(memberId));
      return null;
    }
  }

  /** Best effort: seal the manifest held into the cache, where the next login's chain starts. */
  private void save() {
    if (cache == null) return;
    try {
      byte[] sealed;
      synchronized (lock) {
        if (sealKey == null) return; // destroyed
        Map<String, Object> entry = Json.obj("vault", vaultManifest, "version", manifestVersion, "etag", etag);
        sealed = AEAD.encrypt(sealKey, Helpers.utf8(Json.canonical(entry)));
      }
      cache.setItem(savedKey(activeMember.memberId), Helpers.base64(sealed));
    } catch (RuntimeException e) {
      System.err.println("[Vault] saving the manifest failed: " + e);
    }
  }

  /** Zero the key the saved manifest is sealed under: nothing is saved after. */
  void wipeSealKey() {
    synchronized (lock) {
      if (sealKey != null) Arrays.fill(sealKey, (byte) 0);
      sealKey = null;
    }
  }

  /**
   * Take the meter a gateway answer carries: a login, a reauth, a {@code quota:status} frame. An
   * answer without one (the gateway could not read it) leaves the last.
   */
  @SuppressWarnings("unchecked")
  void takeQuota(Map<String, Object> answer) {
    Object sent = answer.get("quota");
    if (sent instanceof Map) quota.set((Map<String, Object>) sent);
  }

  /** A manifest and the version the server has it under. */
  private static final class ManifestResult {
    final Map<String, Object> vault;
    final int version;

    ManifestResult(Map<String, Object> vault, int version) {
      this.vault = vault;
      this.version = version;
    }
  }

  /**
   * Make {@code confirmed} the manifest held: this member's keys are unwrapped from its slot, and the
   * member and collections lists are read with them. Everything is derived first and the vault moves
   * in the block at the end, which cannot fail part-way: a manifest this device cannot open leaves
   * the vault as it was.
   */
  @SuppressWarnings("unchecked")
  private void hold(ManifestResult confirmed) {
    Map<String, Object> payload = payloadOf(confirmed.vault);
    Map<String, Object> slot =
        Validators.getMemberFromMemberSlots((List<Object>) payload.get("memberSlots"), activeMember.memberId);
    if (slot == null) throw new CodedException("Active member slot not found in manifest", "NO_MEMBER_SLOT");

    byte[] shared =
        CryptoPQ.decapsulate(activeMember.kemKeys, Helpers.fromBase64((String) slot.get("memberKemCiphertext")));
    byte[] roleKey;
    try {
      roleKey = AEAD.decrypt(shared, Helpers.fromBase64((String) slot.get("memberVaultKeyWrapped")));
    } finally {
      Arrays.fill(shared, (byte) 0);
    }
    boolean isManager = Consts.isManagerRole((String) slot.get("memberRole"));
    byte[] managerKey = isManager ? Members.getManagerKey(roleKey) : null;
    List<Map<String, Object>> members =
        isManager
            ? Members.decryptMemberList((String) payload.get("managerOnlyMemberList"), managerKey)
            : Collections.emptyList();
    byte[] listKey = isManager ? Members.getCollectionsKey(roleKey) : roleKey;
    List<CollectionController> listed = decryptCollectionsList(payload, listKey);

    synchronized (lock) {
      this.vaultManifest = confirmed.vault;
      this.manifestVersion = confirmed.version;
      this.aeadVaultKey = roleKey;
      this.isManagerMember = isManager;
      this.managersKey = managerKey;
      this.memberList = members;
      this.collectionsKey = listKey;
      mergeCollections(listed);
    }
  }

  // ── manifest updates (PUT /api/auth/manifest), one at a time ──

  /**
   * Everything that changes or replaces the held manifest takes its turn here. An update reads the
   * manifest, changes it and puts it, and on failure goes back to the one it started from: that only
   * holds while nothing else moves the manifest in between.
   *
   * <p>The returned future completes inside the turn, before the next one starts, so what a caller
   * chains on it sees the vault as its own update left it. That code must not wait for another turn
   * of this vault. Cancelling the future does not end the turn.
   */
  private <T> CompletableFuture<T> exclusive(Supplier<CompletableFuture<T>> task) {
    CompletableFuture<T> result = new CompletableFuture<>();
    CompletableFuture<Void> ended = new CompletableFuture<>();
    manifestTurn
        .getAndSet(ended)
        .thenCompose(free -> task.get())
        .whenComplete(
            (value, failure) -> {
              if (failure == null) result.complete(value);
              else result.completeExceptionally(failure);
              ended.complete(null);
            });
    return result;
  }

  /** {@code err}, told to {@link #onUntrusted} first: for a refusal the caller throws. */
  public CodedException untrusted(CodedException err) {
    Consumer<CodedException> listener = onUntrusted;
    if (listener != null) listener.accept(err);
    return err;
  }

  /** Apply {@code change} to the held manifest and put it: see {@link #applyAndPut}. */
  private CompletableFuture<Void> saveUpdate(BooleanSupplier change) {
    return exclusive(() -> applyAndPut(change, 0));
  }

  /**
   * Apply a change to the held manifest and put it. A change that finds the manifest already says
   * what it wants returns false, and nothing is sent. When the server's manifest turns out to be
   * ahead of the one changed, the change is applied again on top of that one, so it must be written
   * to run more than once. Whatever fails (the change itself, the request, a refusal that stands),
   * the vault is left on the manifest the server last confirmed: a failed update neither blocks the
   * next one nor rides along with it.
   */
  private CompletableFuture<Void> applyAndPut(BooleanSupplier change, int attempt) {
    ManifestResult confirmed = heldCopy();
    return CompletableFuture.completedFuture(null) // a change that throws fails the future like anything after it
        .thenCompose(start -> applied(change) ? put(confirmed, attempt) : CompletableFuture.completedFuture(true))
        .whenComplete(
            (taken, failure) -> {
              if (failure != null) hold(confirmed);
            })
        .thenCompose(
            taken -> taken ? CompletableFuture.<Void>completedFuture(null) : applyAndPut(change, attempt + 1));
  }

  /** What is held, out of reach of a change. */
  private ManifestResult heldCopy() {
    Map<String, Object> copy = new HashMap<>(vaultManifest);
    copy.put("payload", Json.parseObject(Json.canonical(payload())));
    return new ManifestResult(copy, manifestVersion);
  }

  private boolean applied(BooleanSupplier change) {
    synchronized (lock) {
      return change.getAsBoolean();
    }
  }

  /**
   * Sign and put the held manifest, which was changed from {@code base}. True when the server took
   * it. False when the server's manifest was ahead of {@code base}: that one is held now, for the
   * change to be applied again. Every refusal is checked for that, not only a version mismatch: a
   * gateway that was busy with another update answers 503, and one from before it compared versions
   * first tells a device one key rotation behind that its key epoch is too low. A refusal from a
   * server that is not ahead stands.
   */
  private CompletableFuture<Boolean> put(ManifestResult base, int attempt) {
    Map<String, Object> signed = signHeld();
    return send(signed)
        .thenCompose(
            answer -> {
              if (Boolean.TRUE.equals(answer.get("ok"))) {
                int version = intOr(answer.get("version"), 0);
                // Versions are the server's numbers: one not above the base would let an older manifest follow it.
                if (version <= base.version) {
                  throw untrusted(new CodedException("Manifest update answered as version " + version, "MANIFEST_UNTRUSTED"));
                }
                synchronized (lock) {
                  vaultManifest = signed;
                  manifestVersion = version;
                  etag = (String) answer.get("etag");
                  // New collection keys from a key rotation are taken only now that the server holds them: a
                  // save made under one before would be lost with an update that is refused.
                  mergeCollections(decryptCollectionsList(payloadOf(signed), collectionsKey));
                }
                save();
                return CompletableFuture.completedFuture(true);
              }
              CodedException refused =
                  new CodedException(
                      "Manifest update failed: " + answer.get("statusCode") + " " + answer.get("message"),
                      "MANIFEST_UPDATE_FAILED");
              if (attempt >= MANIFEST_CAS_RETRIES) throw refused;
              return adoptFrom(base)
                  .handle(
                      (adopted, unreachable) -> {
                        if (unreachable != null || !adopted) throw refused;
                        Runnable announce = onAdopted;
                        if (announce != null) announce.run();
                        return false;
                      });
            });
  }

  /** The held manifest signed as the update of the version held: what the server holds once it takes it. */
  private Map<String, Object> signHeld() {
    Map<String, Object> payload = payload();
    synchronized (lock) {
      payload.put("prevVersion", manifestVersion); // signed: an old update can't be put again
      payload.put("updatedAt", Helpers.isoNow());
    }
    return Json.obj(
        "payload", payload,
        "signerId", activeMember.memberId,
        "signature", Helpers.base64(CryptoPQ.sign(activeMember.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));
  }

  private CompletableFuture<Map<String, Object>> send(Map<String, Object> signed) {
    // Tokens expire while the app stays open: on 401 the token is refreshed and the same signed manifest sent once more.
    String url = serviceUrl + "/api/auth/manifest";
    return Tasker.withReauth(
            () -> authToken,
            token -> ApiClient.authRequest("PUT", url, token, signed, authedHeaders(), this),
            this::reauth)
        .thenApply(ApiClient.ApiResponse::jsonObject);
  }

  // ── manifest refresh (GET /api/auth/manifest?after=N) + reauth ──

  /** The latest manifest, or with {@code after} the manifests after that version, oldest first; not yet checked. */
  @SuppressWarnings("unchecked")
  private CompletableFuture<List<ManifestResult>> fetchManifests(Integer after) {
    String url = serviceUrl + "/api/auth/manifest" + (after == null ? "" : "?after=" + after);
    return Tasker.withReauth(
            () -> authToken,
            token -> ApiClient.authRequest("GET", url, token, null, authedHeaders(), this),
            this::reauth)
        .thenApply(
            resp -> {
              // HTTP_<status>: a 5xx (the gateway's own 503, a proxy's 502) is one the watch asks again (Tasker#isTransient)
              if (!resp.ok()) throw new CodedException("Manifest fetch failed: " + resp.status, "HTTP_" + resp.status);
              Map<String, Object> body = resp.jsonObject();
              if (body == null || !Boolean.TRUE.equals(body.get("ok")) || !(body.get("manifests") instanceof List)) {
                throw new CodedException("Manifest fetch failed: " + resp.status, "MANIFEST_FETCH_FAILED");
              }
              List<ManifestResult> chain = new ArrayList<>();
              for (Object o : (List<Object>) body.get("manifests")) {
                Map<String, Object> m = (Map<String, Object>) o;
                chain.add(new ManifestResult((Map<String, Object>) m.get("accountVault"), intOr(m.get("version"), 0)));
              }
              return chain;
            });
  }

  /**
   * Take in the server's latest manifest when a manager of {@code from} signed it ({@link
   * Validators#follows}); when not, the manifests in between, each checked against the one before it,
   * show who added its signer. Holds the last; false when there was none. Inside an update {@code from}
   * is the manifest the update started from, since the change edits the held one.
   */
  private CompletableFuture<Boolean> adoptFrom(ManifestResult from) {
    return fetchManifests(null)
        .thenCompose(
            latest -> {
              ManifestResult head = latest.isEmpty() ? from : latest.get(0);
              if (head.version == from.version) return CompletableFuture.completedFuture(Collections.<ManifestResult>emptyList());
              return Validators.follows(from.vault, from.version, head.vault, head.version)
                  ? CompletableFuture.completedFuture(Collections.singletonList(head))
                  : fetchManifests(from.version);
            })
        .thenApply(
            chain -> {
              if (chain.isEmpty()) return false;
              ManifestResult trusted = from;
              for (ManifestResult next : chain) {
                if (!Validators.follows(trusted.vault, trusted.version, next.vault, next.version)) {
                  throw untrusted(
                      new CodedException("The server sent a manifest no manager of this device signed", "MANIFEST_UNTRUSTED"));
                }
                trusted = next;
              }
              hold(trusted);
              save();
              return true;
            });
  }

  /**
   * Refresh local state from the server. True when the server's manifest was newer than the one held
   * when this refresh got its turn: an update of this device that was on its way when the refresh was
   * asked for is not reported as a change from elsewhere. Fails when no manifest this device can hold
   * came back.
   */
  public CompletableFuture<Boolean> timeToFetchUpdate() {
    return exclusive(() -> adoptFrom(new ManifestResult(vaultManifest, manifestVersion)));
  }

  /** Outcome of a reauth attempt, classifying the gateway response by retryability. */
  enum ReauthOutcome {
    /** 2xx with a fresh authToken — reconnect/retry with it. */
    REFRESHED,
    /** 404/401/403, or a 2xx with no usable token — genuine rejection; halting the chain is correct. */
    REJECTED,
    /** A rejection carrying the gateway's {@code NOT_A_MEMBER} code: a manager removed this
     *  member. Halts like REJECTED and fires {@link #onRevoked} so the app can wipe the account. */
    REVOKED,
    /** 400 catch-all / 409 replay / 429 / 5xx / transport failure — momentary; retry on backoff. */
    TRANSIENT
  }

  /**
   * Pure classification of a {@code POST /api/auth/reauth} response (route in
   * {@code secure.gateway.unimo/src/users/routes.ts}). Package-private + static so the
   * retryability rules are unit-testable in isolation.
   * {@code body} is the parsed JSON when the response parses, else null.
   */
  static ReauthOutcome classifyReauth(int status, Map<String, Object> body) {
    if (status >= 200 && status < 300) {
      // TS does `if (response.ok && response.authToken)` — JS truthiness, so "" is rejected. Match
      // that with a non-empty String, and require String so the (String) cast in dispatchReauth can't throw
      // (a non-String would otherwise ClassCastException into a swallowed TRANSIENT = infinite retry).
      if (body != null && Boolean.TRUE.equals(body.get("ok"))) {
        Object tok = body.get("authToken");
        if (tok instanceof String && !((String) tok).isEmpty()) return ReauthOutcome.REFRESHED;
      }
      // 2xx without a usable non-empty String authToken: gateway/version skew — treat as not-refreshed.
      return ReauthOutcome.REJECTED;
    }
    // The gateway's NOT_A_MEMBER (a 401 for a member it no longer lists). Apps wipe the account on it,
    // so a bare 401 (bad signature, clock skew) must not be promoted.
    if (body != null && "NOT_A_MEMBER".equals(body.get("code"))) return ReauthOutcome.REVOKED;
    // 404 account gone, 401 bad signature/clock skew, 403 role unknown, 426 app too old: definitive, don't spin.
    if (status == 404 || status == 401 || status == 403 || status == 426) return ReauthOutcome.REJECTED;
    // 400 (catch-all incl. infra), 409 (replay — a duplicated POST can trip this), 429, 5xx: retry.
    return ReauthOutcome.TRANSIENT;
  }

  /**
   * Single-flight reauth: concurrent callers (a Connection upgrade-401, {@link #invokeAuthed}'s
   * 401, {@link #fetchManifests}'s 401) share one {@code POST /api/auth/reauth} and adopt one
   * refreshed token, instead of racing N signed reauths whose token regenerations invalidate each
   * other. The per-vault gateway rate limit (429) and this single-flight together replace the old
   * 3-in-5s client-side throttle, which folded transient failures into a permanent halt.
   */
  CompletableFuture<ReauthOutcome> reauth() {
    return reauth(null);
  }

  /**
   * Single-flight reauth with stale-token deduplication. When {@code failedToken} is non-null and
   * another caller has already rotated past it (with no newer refresh in flight), returns
   * {@link ReauthOutcome#REFRESHED} without calling {@code /api/auth/reauth}, avoiding overwriting
   * the newer token in the gateway's single token slot.
   */
  CompletableFuture<ReauthOutcome> reauth(String failedToken) {
    synchronized (reauthLock) {
      if (inFlightReauth != null) return inFlightReauth;
      if (failedToken != null && authToken != null && !failedToken.equals(authToken)) {
        return CompletableFuture.completedFuture(ReauthOutcome.REFRESHED);
      }
      CompletableFuture<ReauthOutcome> started;
      try {
        started = dispatchReauth();
      } catch (RuntimeException e) {
        // a sync throw (the sign preamble, send()'s sync part) must still yield a future, or
        // Connection's reconnect .whenComplete never attaches and the WebSocket stalls silently
        started = CompletableFuture.completedFuture(ReauthOutcome.TRANSIENT);
      }
      final CompletableFuture<ReauthOutcome> f = started;
      inFlightReauth = f;
      f.whenComplete(
          (r, e) -> {
            synchronized (reauthLock) {
              if (inFlightReauth == f) inFlightReauth = null;
            }
          });
      return f;
    }
  }

  private CompletableFuture<ReauthOutcome> dispatchReauth() {
    long nowTime = System.currentTimeMillis();
    Map<String, Object> payload =
        Json.obj(
            "memberId", activeMember.memberId,
            "vaultId", getId(),
            "timestamp", nowTime,
            "reqId", UUID.randomUUID().toString(),
            "knownVersion", manifestVersion);
    Map<String, Object> body =
        Json.obj(
            "payload", payload,
            "signature", Helpers.base64(CryptoPQ.sign(activeMember.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));
    // send() (not makeRequest) so the HTTP status survives for classification.
    return ApiClient.send(
            "POST", serviceUrl + "/api/auth/reauth", Helpers.utf8(Json.canonical(body)), Collections.emptyMap(), this)
        .<ReauthOutcome>thenApply(
            resp -> {
              Map<String, Object> parsed;
              try {
                parsed = resp.jsonObject();
              } catch (RuntimeException parseError) {
                // 2xx with an unparseable body is a gateway/version bug — retry, don't halt.
                if (resp.ok()) return ReauthOutcome.TRANSIENT;
                parsed = null;
              }
              ReauthOutcome outcome = classifyReauth(resp.status, parsed);
              if (outcome == ReauthOutcome.REFRESHED) {
                // Safe: classifyReauth returns REFRESHED only when authToken is a non-empty String.
                this.authToken = (String) parsed.get("authToken");
                takeQuota(parsed);
                notifySafely(onTokenRefreshed, "onTokenRefreshed");
              } else if (outcome == ReauthOutcome.REVOKED) {
                Runnable r = onRevoked;
                onRevoked = null; // fire once
                notifySafely(r, "onRevoked");
              } else if (outcome == ReauthOutcome.REJECTED) {
                Consumer<CodedException> listener = onAuthRejected;
                if (listener != null) {
                  CodedException err =
                      resp.ok()
                          ? new CodedException(
                              String.valueOf(
                                  parsed != null ? parsed.getOrDefault("message", "Reauth returned no token") : "Reauth returned no token"),
                              "AUTH_REJECTED")
                          : new CodedException("HTTP " + resp.status + ": " + resp.text(), ApiClient.errorCode(resp));
                  notifySafely(() -> listener.accept(err), "onAuthRejected");
                }
              }
              return outcome;
            })
        .exceptionally(e -> ReauthOutcome.TRANSIENT);
  }

  private static void notifySafely(Runnable callback, String name) {
    if (callback == null) return;
    try {
      callback.run();
    } catch (RuntimeException e) {
      System.err.println("[Vault] " + name + " listener error: " + e);
    }
  }

  /**
   * Boolean view of {@link #reauth()} for callers that only need "did the token refresh, should I
   * retry". This is the public surface; {@link #reauth(String)} is package-private and exposes the
   * full outcome to in-package callers (e.g. {@link Connection}, {@link Tasker}).
   */
  public CompletableFuture<Boolean> handleAuthError() {
    return handleAuthError(null);
  }

  /** Like {@link #handleAuthError()}, skipping {@code /api/auth/reauth} when another caller has
   *  already rotated past {@code failedToken}. */
  public CompletableFuture<Boolean> handleAuthError(String failedToken) {
    return reauth(failedToken).thenApply(o -> o == ReauthOutcome.REFRESHED);
  }

  // ── members (add / remove → key rotation + signed manifest PUT) ──

  /** Generate a fresh vault key, rewrap the manager area, and re-encapsulate the vault key for
   *  every member slot under its KEM public key. Everything is computed first, and the vault moves to
   *  the new key in the block at the end, which cannot fail part-way: a failure before it (a member
   *  whose KEM key cannot be used) leaves the vault exactly as it was. */
  private void rotateAndRewrapForMembers(List<Object> newSlots, List<Map<String, Object>> newDetails) {
    if (!isManagerMember || managersKey == null) {
      throw new CodedException("Only manager members can rotate vault keys", "NOT_MANAGER");
    }
    byte[] newVaultKey = AEAD.generateRawAEADKeyData();
    byte[] newManagerKey = Members.getManagerKey(newVaultKey);
    byte[] newCollectionsKey = Members.getCollectionsKey(newVaultKey);
    boolean moved = false;
    try {
      Map<String, Object> payload = payload();
      long newEpoch = keyEpoch(payload) + 1;

      // The manager-only area moves under the new managersKey: the rotation would otherwise orphan it
      // under the discarded one.
      Object managerOnlyArea = payload.get("managerOnlyArea");
      if (managerOnlyArea instanceof String && !((String) managerOnlyArea).isEmpty()) {
        byte[] areaPlain = AEAD.decrypt(managersKey, Helpers.fromBase64((String) managerOnlyArea));
        try {
          managerOnlyArea = Helpers.base64(AEAD.encrypt(newManagerKey, areaPlain));
        } finally {
          Arrays.fill(areaPlain, (byte) 0); // it holds the account seed
        }
      }

      List<Object> rewrappedSlots = new ArrayList<>();
      Map<Object, Object> roles = new HashMap<>();
      for (Object so : newSlots) {
        @SuppressWarnings("unchecked")
        Map<String, Object> slot = new HashMap<>((Map<String, Object>) so); // a copy: the held slot stays as it is
        Map<String, Object> detail = Validators.getMemberFromMemberSlots(newDetails, slot.get("memberId"));
        if (detail == null) throw new CodedException("Missing detail for " + slot.get("memberId"), "MISSING_DETAIL");
        CryptoPQ.Encapsulated enc = CryptoPQ.encapsulate(Helpers.fromBase64((String) detail.get("memberKemPubkey")));
        // The slot's role is public, so any other role comes from the list; but any manager writes the list
        // unchecked, while the gateway lets only an OWNER make or unmake an OWNER in a slot: OWNER is the slot's.
        Object held = slot.get("memberRole");
        String listed = (String) detail.get("memberRole");
        String role = Consts.ROLE_OWNER.equals(held) || Consts.ROLE_OWNER.equals(listed) ? (String) held : listed;
        byte[] roleKey = CryptoUtils.deriveKeyForRole(role, newVaultKey);
        byte[] wrapped = AEAD.encrypt(enc.sharedSecret, roleKey);
        if (roleKey != newVaultKey) Arrays.fill(roleKey, (byte) 0); // never zero the shared master-key reference
        Arrays.fill(enc.sharedSecret, (byte) 0);
        roles.put(slot.get("memberId"), role);
        slot.put("memberRole", role);
        slot.put("memberKemCiphertext", Helpers.base64(enc.cipherText));
        slot.put("memberVaultKeyWrapped", Helpers.base64(wrapped));
        slot.put("updatedAt", System.currentTimeMillis());
        rewrappedSlots.add(slot);
      }
      // The list says what the slots say, or it shows a role the keys do not have.
      List<Map<String, Object>> memberList = new ArrayList<>();
      for (Map<String, Object> d : newDetails) {
        Map<String, Object> detail = new HashMap<>(d); // a copy: the held list stays as it is
        detail.put("memberRole", roles.getOrDefault(d.get("memberId"), d.get("memberRole")));
        memberList.add(detail);
      }
      String managerOnlyMemberList = Members.encryptMemberList(memberList, newManagerKey);
      // Each collection gets a new key with the vault's, so what is written from now on is under keys a removed
      // device never had; the earlier ones stay for what is not saved again yet (it is rewritten whole when it is).
      List<Object> minimal = new ArrayList<>();
      for (CollectionController c : listedCollections) {
        List<byte[]> keys = new ArrayList<>();
        keys.add(AEAD.generateRawAEADKeyData());
        keys.addAll(c.keys());
        minimal.add(c.minimalMap(keys));
      }
      String collectionsEncrypted = encryptList(newCollectionsKey, minimal);

      // The move to the new key: nothing from here on can fail.
      if (managerOnlyArea != null) payload.put("managerOnlyArea", managerOnlyArea);
      payload.put("managerOnlyMemberList", managerOnlyMemberList);
      payload.put("collectionsEncrypted", collectionsEncrypted);
      payload.put("memberSlots", rewrappedSlots);
      payload.put("keyEpoch", newEpoch);
      // newVaultKey is retained as aeadVaultKey (not zeroed): unlike the TS WebCrypto path that
      // imports a copy then wipes the raw, this port uses the raw bytes directly as the key.
      this.aeadVaultKey = newVaultKey;
      this.managersKey = newManagerKey;
      this.collectionsKey = newCollectionsKey;
      this.memberList = memberList;
      moved = true;
    } finally {
      // A rotation that fails keeps none of them: on success they are the vault's keys from now on.
      if (!moved) for (byte[] k : new byte[][] {newVaultKey, newManagerKey, newCollectionsKey}) Arrays.fill(k, (byte) 0);
    }
  }

  /** Add a member by its KEM+DSA public keys (rotates keys, re-wraps for all, PUTs the manifest).
   *  A member the manifest already lists is left as it is and its slot returned: adding it again,
   *  after a retry or because another manager was first, would list it twice. */
  public CompletableFuture<Map<String, Object>> addMemberByPublicKeys(
      String kemPubkeyB64, String dsaPubkeyB64, String memberName, String memberRole, String privateNote) {
    if (!isManagerMember || managersKey == null) {
      throw new CodedException("Only manager members can add members", "NOT_MANAGER");
    }
    if (!Validators.validateDeviceName(memberName)) {
      throw new CodedException("Invalid member name", "INVALID_MEMBER_NAME");
    }
    // Half a character (a surrogate without its pair) makes the Swift SDK refuse the whole member list.
    if (privateNote != null && !Json.isWellFormed(privateNote)) {
      throw new CodedException("Invalid private note", "INVALID_PRIVATE_NOTE");
    }
    String memberId = CryptoUtils.getMemberIdFromPubkey(Helpers.fromBase64(dsaPubkeyB64));
    long ts = System.currentTimeMillis();
    Map<String, Object> newSlot =
        Json.obj(
            "memberId", memberId,
            "memberRole", memberRole,
            "memberStatus", Consts.STATUS_ACTIVE,
            "memberKemCiphertext", "",
            "memberVaultKeyWrapped", "",
            "memberDsaPubkey", dsaPubkeyB64,
            "createdAt", ts,
            "updatedAt", ts);
    Map<String, Object> newDetail =
        Json.obj(
            "memberId", memberId,
            "memberRole", memberRole,
            "memberName", memberName,
            "memberKemPubkey", kemPubkeyB64,
            "memberAddedBy", activeMember.memberId,
            "memberAddedAt", ts);
    if (privateNote != null) newDetail.put("memberPrivateNote", privateNote);

    return saveUpdate(
            () -> {
              if (Validators.getMemberFromMemberSlots(slots(), memberId) != null) return false;
              List<Object> newSlots = new ArrayList<>(slots());
              newSlots.add(newSlot);
              List<Map<String, Object>> newDetails = new ArrayList<>(memberList);
              newDetails.add(newDetail);
              rotateAndRewrapForMembers(newSlots, newDetails);
              return true;
            })
        .thenApply(
            x -> {
              Map<String, Object> slot = Validators.getMemberFromMemberSlots(slots(), memberId);
              return slot == null ? null : new LinkedHashMap<>(slot); // a copy: the held slot is signed with the next update
            });
  }

  /** Add a member from a seed (derives its keypair, then {@link #addMemberByPublicKeys}). */
  public CompletableFuture<Map<String, Object>> addMemberWithSeed(
      byte[] memberSeed, String memberName, String memberRole, String privateNote) {
    MemberInfoBasics m = Members.buildMember(memberSeed);
    return addMemberByPublicKeys(
        Helpers.base64(m.kemKeys.publicKey), Helpers.base64(m.dsaKeys.publicKey), memberName, memberRole, privateNote);
  }

  public CompletableFuture<Boolean> removeMember(String memberId) {
    if (!isManagerMember || managersKey == null) {
      throw new CodedException("Only manager members can remove members", "NOT_MANAGER");
    }
    if (memberId.equals(activeMember.memberId)) {
      throw new CodedException("Cannot remove yourself", "REMOVE_SELF");
    }
    if (Validators.getMemberFromMemberSlots(slots(), memberId) == null) {
      throw new CodedException("Member not found", "MEMBER_NOT_FOUND");
    }
    return saveUpdate(
            () -> {
              // Gone from a newer manifest (a retry whose first answer was lost, or another manager was first): done.
              if (Validators.getMemberFromMemberSlots(slots(), memberId) == null) return false;
              List<Object> newSlots = new ArrayList<>();
              for (Object s : slots()) if (!memberId.equals(((Map<?, ?>) s).get("memberId"))) newSlots.add(s);
              List<Map<String, Object>> newDetails = new ArrayList<>();
              for (Map<String, Object> d : memberList) if (!memberId.equals(d.get("memberId"))) newDetails.add(d);
              rotateAndRewrapForMembers(newSlots, newDetails);
              return true;
            })
        .thenApply(x -> true);
  }

  // ── collections ──

  /** The collections {@code payload} lists, read with {@code key}. */
  @SuppressWarnings("unchecked")
  private List<CollectionController> decryptCollectionsList(Map<String, Object> payload, byte[] key) {
    Object enc = payload.get("collectionsEncrypted");
    if (!(enc instanceof String) || ((String) enc).isEmpty() || key == null) return new ArrayList<>();
    byte[] plain = AEAD.decrypt(key, Helpers.fromBase64((String) enc));
    List<CollectionController> out = new ArrayList<>();
    for (Object o : (List<Object>) Json.parse(Helpers.fromUtf8(plain))) {
      Map<String, Object> c = (Map<String, Object>) o;
      CollectionController listed =
          new CollectionController(
              (String) c.get("colId"),
              (String) c.get("colType"),
              (String) c.get("colName"),
              Helpers.fromBase64((String) c.get("colEncKey")),
              this,
              null);
      if (c.get("colOldKeys") instanceof List) {
        List<byte[]> keys = new ArrayList<>(listed.keys());
        for (Object k : (List<Object>) c.get("colOldKeys")) keys.add(Helpers.fromBase64((String) k));
        listed.adoptKeys(keys);
      }
      out.add(listed);
    }
    return out;
  }

  private static String encryptList(byte[] key, List<Object> minimal) {
    return Helpers.base64(AEAD.encrypt(key, Helpers.utf8(Json.canonical(minimal))));
  }

  private void encryptAndUpdateCollectionsList(List<CollectionController> listed) {
    if (collectionsKey == null) throw new CodedException("Collections key not available", "NO_COLLECTIONS_KEY");
    List<Object> minimal = new ArrayList<>();
    for (CollectionController c : listed) minimal.add(c.minimalMap());
    payload().put("collectionsEncrypted", encryptList(collectionsKey, minimal));
  }

  /**
   * The collections the held manifest lists. A controller already handed out is kept, its tasker and
   * loaded content with it, under the name the manifest gives it. One the manifest no longer lists is
   * disposed, unless it is still being created. Called with {@link #lock} held.
   */
  private void mergeCollections(List<CollectionController> listed) {
    Map<String, CollectionController> unlisted = new HashMap<>();
    for (CollectionController c : listedCollections) unlisted.put(c.getId(), c);
    List<CollectionController> merged = new ArrayList<>();
    for (CollectionController fresh : listed) {
      CollectionController existing = unlisted.remove(fresh.getId());
      if (existing != null) {
        existing.adoptName(fresh.getName());
        existing.adoptKeys(fresh.keys());
      }
      merged.add(existing != null ? existing : fresh);
    }
    setCollections(merged);
    for (CollectionController c : unlisted.values()) if (!pendingCollections.contains(c)) c.dispose();
  }

  private void setCollections(List<CollectionController> list) {
    listedCollections = Collections.unmodifiableList(new ArrayList<>(list));
    collections.set(listedCollections);
  }

  public List<CollectionController> listCollections() {
    return listedCollections;
  }

  /**
   * Create a collection: upload its initial blob (CAS first-write), then sign the manifest with
   * the updated collections list. Manager-only. Until the manifest lists it the collection is in
   * no list: a create that fails leaves nothing behind for a later update to commit.
   */
  public CompletableFuture<KVContent> createCollection(String name, String type, Tasker tasker) {
    if (!Validators.isValidCollectionName(name)) throw new CodedException("Invalid collection name", "INVALID_COLLECTION_NAME");
    if (!Validators.isValidCollectionType(type)) throw new CodedException("Invalid collection type", "INVALID_COLLECTION_TYPE");
    requireUnusedName(name, listedCollections);
    requireUnusedName(name, pendingCollections);
    if (!isManagerMember || collectionsKey == null) {
      throw new CodedException("Only manager members can create collections", "NOT_MANAGER");
    }
    CollectionController col = CollectionController.createNew(name, type, this, activeMember.memberId);
    byte[] blob = col.serialize();
    pendingCollections.add(col);
    return tasker
        .upload(this, col.getId(), blob, col.getEncKey(), 0)
        .thenCompose(
            up -> {
              col.setInitialVersion(up.version, blob);
              return saveUpdate(() -> list(col));
            })
        .whenComplete(
            (listed, failure) -> {
              pendingCollections.remove(col);
              // It was in the list while its manifest was on its way: whoever loaded it then must not keep saving it.
              if (failure != null) col.dispose();
            })
        .thenApply(
            listed -> {
              col.attachTasker(tasker, true);
              return col.content();
            });
  }

  /** The change that lists a created collection. The name is checked again: another device may have
   *  listed one of that name since the create began. */
  private boolean list(CollectionController col) {
    if (!pendingCollections.contains(col)) {
      throw new CodedException("Logged out while the collection was created", "CREATE_ABANDONED");
    }
    requireUnusedName(col.getName(), listedCollections);
    // A new list, never an edit in place: other threads iterate the one they hold.
    List<CollectionController> grown = new ArrayList<>(listedCollections);
    grown.add(col);
    setCollections(grown);
    encryptAndUpdateCollectionsList(grown);
    return true;
  }

  private static void requireUnusedName(String name, Iterable<CollectionController> among) {
    for (CollectionController c : among) {
      if (name.equals(c.getName())) throw new CodedException("Collection name must be unique", "DUPLICATE_COLLECTION");
    }
  }

  public CompletableFuture<KVContent> getCollectionByName(Tasker tasker, String name) {
    for (CollectionController c : listedCollections) if (name.equals(c.getName())) return c.load(tasker, true);
    return CompletableFuture.completedFuture(null);
  }

  public CompletableFuture<KVContent> getCollectionById(Tasker tasker, String colId) {
    for (CollectionController c : listedCollections) if (colId.equals(c.getId())) return c.load(tasker, true);
    return CompletableFuture.completedFuture(null);
  }

  public CompletableFuture<Boolean> renameCollectionById(String colId, String newName) {
    if (!Validators.isValidCollectionName(newName)) {
      throw new CodedException("Invalid collection name", "INVALID_COLLECTION_NAME");
    }
    return saveUpdate(
            () -> {
              CollectionController col = findCollection(colId);
              if (col == null) throw new CodedException("Collection not found", "COLLECTION_NOT_FOUND");
              if (!newName.equals(col.getName())) requireUnusedName(newName, listedCollections);
              col.setName(newName, activeMember.memberId);
              encryptAndUpdateCollectionsList(listedCollections);
              return true;
            })
        .thenApply(x -> true);
  }

  public CompletableFuture<Boolean> removeCollectionById(Tasker tasker, String colId) {
    if (!isManagerMember || collectionsKey == null) {
      throw new CodedException("Only manager members can remove collections", "NOT_MANAGER");
    }
    // Unlisted first, then trashed: a refused update leaves the collection listed over its blob, as it was.
    // Once the update is taken, the merge it ends with disposes the controller.
    return saveUpdate(
            () -> {
              List<CollectionController> kept = new ArrayList<>(listedCollections);
              if (!kept.removeIf(c -> colId.equals(c.getId()))) return false; // not listed (any more): another device was first
              encryptAndUpdateCollectionsList(kept);
              return true;
            })
        // Soft-delete via Tasker (reauth-on-401). A blob already gone (NOT_FOUND) or trashed (TRASHED) is what was asked for.
        // shortcut: a blob whose delete fails stays in storage, counted against the plan; a sweep of blobs no
        // manifest lists would reclaim it.
        .thenCompose(
            x ->
                tasker
                    .delete(this, colId)
                    .handle(
                        (deleted, err) -> {
                          if (err != null && !isAlreadyGone(err)) {
                            System.err.println("[Vault] collection unlisted, its blob not deleted: " + colId + ": " + err);
                          }
                          return true;
                        }));
  }

  private static boolean isAlreadyGone(Throwable err) {
    Throwable t = err instanceof CompletionException && err.getCause() != null ? err.getCause() : err;
    if (!(t instanceof CodedException)) return false;
    String code = ((CodedException) t).getCode();
    return "NOT_FOUND".equals(code) || "TRASHED".equals(code);
  }

  /**
   * The end of the collections this vault has handed out (see {@link CollectionController#dispose}):
   * none of them saves or pulls again. After this alone the vault stays usable: whoever asks next
   * gets collections loaded afresh. {@link Account#destroy} goes on to end the vault's requests.
   */
  public void disposeCollections() {
    List<CollectionController> ended;
    synchronized (lock) {
      pendingCollections.clear();
      ended = listedCollections;
      setCollections(decryptCollectionsList(payload(), collectionsKey));
    }
    for (CollectionController c : ended) c.dispose();
  }

  private CollectionController findCollection(String colId) {
    for (CollectionController c : listedCollections) if (colId.equals(c.getId())) return c;
    return null;
  }

  private Map<String, Object> payload() {
    return payloadOf(vaultManifest);
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> payloadOf(Map<String, Object> manifest) {
    return (Map<String, Object>) manifest.get("payload");
  }

  private static long keyEpoch(Map<String, Object> payload) {
    return ((Number) payload.get("keyEpoch")).longValue();
  }

  @SuppressWarnings("unchecked")
  private List<Object> slots() {
    return (List<Object>) payload().get("memberSlots");
  }

  // ── manager-only area + invites ──

  /** Bearer-authed request with stale-token + single reauth retry on 401 (shared by invites + billing). */
  public CompletableFuture<ApiClient.ApiResponse> invokeAuthed(String method, String path, Map<String, Object> body) {
    if (authToken == null) throw new CodedException("Not authenticated", "NOT_AUTHENTICATED");
    String url = serviceUrl + path;
    return Tasker.withReauth(
        () -> authToken,
        token -> ApiClient.authRequest(method, url, token, body, authedHeaders(), this),
        this::reauth);
  }

  private Map<String, Object> readManagerArea() {
    byte[] plain;
    synchronized (lock) {
      if (managersKey == null) throw new CodedException("Only manager members can access the manager area", "NOT_MANAGER");
      plain = AEAD.decrypt(managersKey, Helpers.fromBase64((String) payload().get("managerOnlyArea")));
    }
    Map<String, Object> area = Json.parseObject(Helpers.fromUtf8(plain));
    if (!(area.get("v") instanceof Number) || ((Number) area.get("v")).intValue() != Consts.MANAGER_AREA_VERSION) {
      throw new CodedException("Unsupported managerOnlyArea version", "BAD_AREA_VERSION");
    }
    return area;
  }

  /** Read the manager-only area, change it and put it. A change that leaves it as it was returns
   *  false, and nothing is sent. */
  private CompletableFuture<Void> updateManagerArea(Predicate<Map<String, Object>> change) {
    return saveUpdate(
        () -> {
          Map<String, Object> area = readManagerArea();
          if (!change.test(area)) return false;
          payload().put("managerOnlyArea", Helpers.base64(AEAD.encrypt(managersKey, Helpers.utf8(Json.canonical(area)))));
          return true;
        });
  }

  @SuppressWarnings("unchecked")
  private static List<Object> invitesOf(Map<String, Object> area) {
    return area.get("invites") instanceof List ? (List<Object>) area.get("invites") : new ArrayList<>();
  }

  @SuppressWarnings("unchecked")
  public CompletableFuture<Void> addPendingInvite(Map<String, Object> entry) {
    return updateManagerArea(
        area -> {
          long cutoff = System.currentTimeMillis() - Consts.INVITE_MAX_TTL_SECONDS * 1000;
          List<Object> next = new ArrayList<>();
          for (Object o : invitesOf(area)) {
            Map<String, Object> i = (Map<String, Object>) o;
            if (((Number) i.get("createdAt")).longValue() > cutoff) next.add(i);
          }
          next.add(entry);
          area.put("invites", next);
          return true;
        });
  }

  @SuppressWarnings("unchecked")
  public Map<String, Object> getPendingInvite(String inviteId) {
    for (Object o : invitesOf(readManagerArea())) {
      Map<String, Object> i = (Map<String, Object>) o;
      if (inviteId.equals(i.get("inviteId"))) return i;
    }
    return null;
  }

  /** Remove a consumed or cancelled invite. An invite that is not there: nothing is sent. */
  @SuppressWarnings("unchecked")
  public CompletableFuture<Void> removePendingInvite(String inviteId) {
    return updateManagerArea(
        area -> {
          List<Object> invites = invitesOf(area);
          List<Object> next = new ArrayList<>();
          for (Object o : invites) {
            Map<String, Object> i = (Map<String, Object>) o;
            if (!inviteId.equals(i.get("inviteId"))) next.add(i);
          }
          area.put("invites", next);
          return next.size() != invites.size();
        });
  }

  public static final class InviteCreated {
    public final String inviteId;
    public final String code;
    public final long expiresAt;

    InviteCreated(String inviteId, String code, long expiresAt) {
      this.inviteId = inviteId;
      this.code = code;
      this.expiresAt = expiresAt;
    }
  }

  /** Create a pending invite: persist the secret into the manager area, register the server
   *  record, and return the shareable code (hand to the invitee in person). Manager-only. A refusal
   *  fails with the gateway's code where it gives one ({@code SEAT_REQUIRED}: an account waiting
   *  for a free seat adds no device), else {@code HTTP_<status>}. */
  public CompletableFuture<InviteCreated> createInvite(String role, Integer ttlSeconds) {
    if (!isManagerMember) throw new CodedException("Only managers can create invites", "NOT_MANAGER");
    byte[] secret = CryptoUtils.generateRandomBytes(Consts.INVITE_SECRET_LENGTH_BYTES);
    String inviteId = Invites.deriveInviteId(secret);
    Map<String, Object> entry =
        Json.obj("inviteId", inviteId, "inviteSecret", Helpers.base64(secret), "role", role, "createdAt", System.currentTimeMillis());
    Map<String, Object> body =
        ttlSeconds != null
            ? Json.obj("inviteId", inviteId, "role", role, "ttlSeconds", ttlSeconds)
            : Json.obj("inviteId", inviteId, "role", role);
    return addPendingInvite(entry)
        .thenCompose(x -> invokeAuthed("POST", "/api/auth/invite", body))
        .thenApply(
            resp -> {
              Map<String, Object> b = resp.ok() ? resp.jsonObject() : null;
              if (b == null || !Boolean.TRUE.equals(b.get("ok"))) {
                throw new CodedException("createInvite failed: " + resp.status, ApiClient.errorCode(resp));
              }
              long expiresAt = b.get("expiresAt") instanceof Number ? ((Number) b.get("expiresAt")).longValue() : 0;
              return new InviteCreated(inviteId, Invites.encodeInviteCode(secret), expiresAt);
            });
  }

  /** What {@link Invites#deriveInviteId} makes, and the gateway takes. */
  private static final Pattern INVITE_ID = Pattern.compile("[0-9a-f]{32}");

  /** An invite's gateway path. Any manager can list an invite in the manager area, and {@code ../} in its id would
   *  send this device's bearer token to another path. */
  private static String invitePath(String inviteId) {
    if (inviteId == null || !INVITE_ID.matcher(inviteId).matches()) {
      throw new CodedException("Not an invite id", "INVALID_INVITE_ID");
    }
    return "/api/auth/invite/" + inviteId;
  }

  /** Fetch the sealed claim, verify proof-of-possession, enrol the member (rotates keys), prune
   *  the invite, and delete the server record. Returns the new member slot. */
  public CompletableFuture<Map<String, Object>> finalizeInvite(String inviteId) {
    String path = invitePath(inviteId);
    Map<String, Object> pending = getPendingInvite(inviteId);
    if (pending == null) throw new CodedException("No pending invite for this inviteId", "NO_PENDING_INVITE");
    byte[] inviteSecret = Helpers.fromBase64((String) pending.get("inviteSecret"));
    String role = (String) pending.get("role");
    return invokeAuthed("GET", path, null)
        .thenCompose(
            resp -> {
              Map<String, Object> got = resp.ok() ? resp.jsonObject() : null;
              if (got == null || !Boolean.TRUE.equals(got.get("ok"))) {
                throw new CodedException("invite fetch failed: " + resp.status, "INVITE_FETCH_FAILED");
              }
              if (!"claimed".equals(got.get("status")) || got.get("sealed") == null) {
                throw new CodedException("Invite not yet claimed", "INVITE_NOT_CLAIMED");
              }
              Invites.OpenedClaim opened =
                  Invites.openClaim(Invites.deriveChannelKey(inviteSecret), (String) got.get("sealed"));
              if (!opened.verified) throw new CodedException("Invite proof-of-possession failed", "INVITE_POP_FAILED");
              if (!inviteId.equals(opened.payload.get("inviteId"))) {
                throw new CodedException("Invite id mismatch in claim", "INVITE_ID_MISMATCH");
              }
              return addMemberByPublicKeys(
                  (String) opened.payload.get("kemPub"),
                  (String) opened.payload.get("dsaPub"),
                  (String) opened.payload.get("requestedName"),
                  role,
                  null);
            })
        .thenCompose(slot -> removePendingInvite(inviteId).thenApply(x -> slot))
        .thenCompose(slot -> invokeAuthed("DELETE", path, null).exceptionally(e -> null).thenApply(x -> slot));
  }

  /** Cancel a pending invite: prune it from the manager area and delete the server record. */
  public CompletableFuture<Void> cancelInvite(String inviteId) {
    String path = invitePath(inviteId);
    return removePendingInvite(inviteId)
        .thenCompose(x -> invokeAuthed("DELETE", path, null))
        .thenAccept(
            resp -> {
              if (!resp.ok()) throw new CodedException("cancelInvite failed: " + resp.status, "INVITE_CANCEL_FAILED");
            });
  }

  // ── accessors ──
  public String getId() {
    return vaultId;
  }

  public String getAuthToken() {
    return authToken;
  }

  public String getEtag() {
    return etag;
  }

  public int getManifestVersion() {
    return manifestVersion;
  }

  public boolean isManagerMember() {
    return isManagerMember;
  }

  /** The manifest held, live: for the SDK and its tests, since a change to it is signed with the next update. */
  Map<String, Object> getManifest() {
    return vaultManifest;
  }

  /** The member list as copies: what an app does to them does not reach the keys a rotation wraps. */
  public List<Map<String, Object>> getMemberList() {
    List<Map<String, Object>> copies = new ArrayList<>();
    for (Map<String, Object> d : memberList) copies.add(new LinkedHashMap<>(d));
    return copies;
  }

  /** Headers required by the authenticated routes ({@code x-vault-id} / {@code x-member-id}), and
   *  the API version every gateway request states: the app sends these on requests it makes itself. */
  public Map<String, String> authedHeaders() {
    Map<String, String> h = new java.util.HashMap<>();
    h.put("x-vault-id", getId());
    h.put("x-member-id", activeMember.memberId);
    h.put(Consts.HEADER_API_VERSION, String.valueOf(Consts.API_VERSION));
    return h;
  }

  public String getMemberId() {
    return activeMember.memberId;
  }

  private static int intOr(Object v, int dflt) {
    return v instanceof Number ? ((Number) v).intValue() : dflt;
  }
}

package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.Client;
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
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Security boundaries, permission enforcement, cache corruption/equivocation, and manifest edge
 * cases in {@link VaultController}.
 */
class VaultSecurityAndEdgeCasesTest {
  private static final String ACCOUNT = "vaultsec";

  private StandInGateway gateway;
  private Client client;
  private byte[] deviceSeed;

  @BeforeEach
  void setUp() throws Exception {
    gateway = new StandInGateway();
    client = new Client(gateway.url());
    deviceSeed = CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
    await(client.register(ACCOUNT, "a@example.com", "laptop", deviceSeed));
  }

  @AfterEach
  void tearDown() {
    gateway.stop();
  }

  // ── Login manifest validation, cache equivocation, corrupted cache, and chain adoption ──

  @Test
  void loginRefusesNotOkMalformedWrongAccountAndUncachedTamperedManifests() {
    gateway.nextLoginAnswer = Json.obj("ok", false, "statusCode", 200, "message", "denied");
    assertEquals("LOGIN_FAILED", codeOf(client.login(ACCOUNT, deviceSeed)));

    gateway.nextLoginAnswer = Json.obj("ok", true, "statusCode", 200, "accountVault", null, "manifestVersion", 1, "authToken", "t");
    assertEquals("INVALID_MANIFEST", codeOf(client.login(ACCOUNT, deviceSeed)));

    // Validly structured manifest for a DIFFERENT account name -> INVALID_MANIFEST.
    Map<String, Object> wrongAccount = Json.parseObject(Json.canonical(gateway.committed()));
    StandInGateway.payload(wrongAccount).put("name", "otheraccount");
    gateway.nextLoginAnswer = Json.obj("ok", true, "statusCode", 200, "accountVault", wrongAccount, "manifestVersion", 1, "authToken", "t");
    assertEquals("INVALID_MANIFEST", codeOf(client.login(ACCOUNT, deviceSeed)));

    // Uncached login with tampered manifest (signature no longer verifies) -> INVALID_MANIFEST.
    Map<String, Object> tampered = Json.parseObject(Json.canonical(gateway.committed()));
    StandInGateway.payload(tampered).put("keyEpoch", 99);
    gateway.nextLoginAnswer = Json.obj("ok", true, "statusCode", 200, "accountVault", tampered, "manifestVersion", 1, "authToken", "t");
    assertEquals("INVALID_MANIFEST", codeOf(client.login(ACCOUNT, deviceSeed)));
  }

  @Test
  void loginRefusesServerEquivocationAtSameCachedVersionAndFollowsIntermediateChainAtLogin() throws Exception {
    MapStore store = new MapStore();
    Client cached = new Client(gateway.url(), store);
    VaultController v1 = await(cached.login(ACCOUNT, deviceSeed));
    assertEquals("e", v1.getEtag());

    // Server serves a DIFFERENT manifest under the exact same version 1 -> MANIFEST_UNTRUSTED.
    Map<String, Object> equivocated = Json.parseObject(Json.canonical(gateway.committed()));
    StandInGateway.payload(equivocated).put("updatedAt", "2099-01-01T00:00:00.000Z");
    gateway.nextLoginAnswer = Json.obj("ok", true, "statusCode", 200, "accountVault", equivocated, "manifestVersion", 1, "authToken", "t");
    assertEquals("MANIFEST_UNTRUSTED", codeOf(cached.login(ACCOUNT, deviceSeed)));

    // Another manager added in v2 signs v3: login with cached v1 cannot verify v3 directly, so it fetches the chain.
    byte[] adminSeed = CryptoUtils.generateRandomBytes(32);
    await(v1.addMemberWithSeed(adminSeed, "admin2", Consts.ROLE_ADMIN, null));
    VaultController admin2 = await(client.login(ACCOUNT, adminSeed));
    await(admin2.addPendingInvite(Json.obj("inviteId", String.join("", Collections.nCopies(16, "ab")), "inviteSecret", "AA==", "role", "MEMBER", "createdAt", System.currentTimeMillis())));

    // Reset cache back to v1 by using a fresh store seeded before admin2 signed v3.
    MapStore behindStore = new MapStore();
    byte[] sealKey = CryptoUtils.hkdf384(deviceSeed, "unimo-cache-v1", 32);
    String key = "unimo-manifest-" + Members.buildMember(deviceSeed).memberId;
    Map<String, Object> entry = Json.obj("vault", gateway.manifests.get(0), "version", 1, "etag", "e");
    behindStore.setItem(key, Helpers.base64(AEAD.encrypt(sealKey, Helpers.utf8(Json.canonical(entry)))));

    int chainsBefore = gateway.chainFetches.get();
    VaultController caughtUp = await(new Client(gateway.url(), behindStore).login(ACCOUNT, deviceSeed));
    assertEquals(3, caughtUp.getManifestVersion());
    assertEquals(chainsBefore + 1, gateway.chainFetches.get());
  }

  @Test
  void corruptedOrWrongAccountCachedManifestIsDroppedAndSaveFailureIsNonFatal() throws Exception {
    String key = "unimo-manifest-" + Members.buildMember(deviceSeed).memberId;

    // 1. Unreadable garbage in cache is removed and login succeeds cleanly.
    MapStore corrupt = new MapStore();
    corrupt.put(key, "not-valid-base64-ciphertext");
    VaultController vc = await(new Client(gateway.url(), corrupt).login(ACCOUNT, deviceSeed));
    assertEquals(1, vc.getManifestVersion());
    assertTrue(corrupt.removed.get(), "corrupt entry should be removed");
    assertNotNull(corrupt.get(key), "fresh manifest sealed after login");

    // 2. Validly sealed cache entry belonging to a DIFFERENT account name is ignored.
    MapStore wrongName = new MapStore();
    byte[] sealKey = CryptoUtils.hkdf384(deviceSeed, "unimo-cache-v1", 32);
    Map<String, Object> otherManifest = Json.parseObject(Json.canonical(gateway.committed()));
    StandInGateway.payload(otherManifest).put("name", "different");
    Map<String, Object> badEntry = Json.obj("vault", otherManifest, "version", 99, "etag", "e");
    wrongName.put(key, Helpers.base64(AEAD.encrypt(sealKey, Helpers.utf8(Json.canonical(badEntry)))));
    assertEquals(1, await(new Client(gateway.url(), wrongName).login(ACCOUNT, deviceSeed)).getManifestVersion());

    // 3. Throwing CacheStore.setItem does not fail login or updates.
    CacheStore flaky = new CacheStore() {
      @Override public String getItem(String k) { return null; }
      @Override public void setItem(String k, String v) { throw new IllegalStateException("disk full"); }
      @Override public void removeItem(String k) {}
    };
    assertEquals(1, await(new Client(gateway.url(), flaky).login(ACCOUNT, deviceSeed)).getManifestVersion());
  }

  // ── Non-manager role enforcement & member/collection input guards ──

  @Test
  void nonManagerIsRefusedEveryManagerOnlyOperationUnsent() throws Exception {
    VaultController manager = await(client.login(ACCOUNT, deviceSeed));
    byte[] memberSeed = CryptoUtils.generateRandomBytes(32);
    await(manager.addMemberWithSeed(memberSeed, "phone-01", Consts.ROLE_MEMBER, null));
    VaultController member = await(client.login(ACCOUNT, memberSeed));
    assertFalse(member.isManagerMember());

    MemberInfoBasics other = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    String kem = Helpers.base64(other.kemKeys.publicKey);
    String dsa = Helpers.base64(other.dsaKeys.publicKey);
    Tasker tasker = new Tasker(gateway.url());
    int reqs = gateway.requests.size();

    assertEquals("NOT_MANAGER", assertThrows(CodedException.class, () -> member.addMemberByPublicKeys(kem, dsa, "tablet", Consts.ROLE_MEMBER, null)).getCode());
    assertEquals("NOT_MANAGER", assertThrows(CodedException.class, () -> member.removeMember(manager.getMemberId())).getCode());
    assertEquals("NOT_MANAGER", assertThrows(CodedException.class, () -> member.createCollection("notes", Consts.COLLECTION_TYPE_KV, tasker)).getCode());
    assertEquals("NOT_MANAGER", assertThrows(CodedException.class, () -> member.removeCollectionById(tasker, "any")).getCode());
    assertEquals("NOT_MANAGER", assertThrows(CodedException.class, () -> member.createInvite(Consts.ROLE_MEMBER, null)).getCode());
    assertEquals("NOT_MANAGER", assertThrows(CodedException.class, () -> member.getPendingInvite("any")).getCode());
    assertEquals(reqs, gateway.requests.size(), "non-manager refusals must happen locally before sending requests");
  }

  @Test
  void memberAndCollectionGuardsRejectBadNamesNotesSelfRemovalMissingTargetsAndBadTypes() throws Exception {
    VaultController vault = await(client.login(ACCOUNT, deviceSeed));
    MemberInfoBasics phone = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    String kem = Helpers.base64(phone.kemKeys.publicKey);
    String dsa = Helpers.base64(phone.dsaKeys.publicKey);

    // Invalid device name and invalid lone-surrogate privateNote (breaks Swift JSON decoder).
    assertEquals("INVALID_MEMBER_NAME", assertThrows(CodedException.class, () -> vault.addMemberByPublicKeys(kem, dsa, "ab", Consts.ROLE_MEMBER, null)).getCode());
    assertEquals("INVALID_PRIVATE_NOTE", assertThrows(CodedException.class, () -> vault.addMemberByPublicKeys(kem, dsa, "phone", Consts.ROLE_MEMBER, "bad \uD83D")).getCode());
    // Valid privateNote is encrypted into the member list and round-trips.
    await(vault.addMemberByPublicKeys(kem, dsa, "phone", Consts.ROLE_MEMBER, "work phone"));
    boolean foundNote = false;
    for (Map<String, Object> m : await(client.login(ACCOUNT, deviceSeed)).getMemberList()) {
      if (phone.memberId.equals(m.get("memberId")) && "work phone".equals(m.get("memberPrivateNote"))) foundNote = true;
    }
    assertTrue(foundNote);

    // removeMember self & unknown member.
    assertEquals("REMOVE_SELF", assertThrows(CodedException.class, () -> vault.removeMember(vault.getMemberId())).getCode());
    assertEquals("MEMBER_NOT_FOUND", assertThrows(CodedException.class, () -> vault.removeMember(String.join("", Collections.nCopies(64, "0")))).getCode());

    // Collection validation, lookup by id/name, duplicate, rename missing, remove already-gone & blob delete errors.
    Tasker tasker = new Tasker(gateway.url());
    assertEquals("INVALID_COLLECTION_TYPE", assertThrows(CodedException.class, () -> vault.createCollection("notes", "BOGUS", tasker)).getCode());
    KVContent notes = await(vault.createCollection("notes", Consts.COLLECTION_TYPE_KV, tasker));
    String notesId = vault.listCollections().get(0).getId();
    assertEquals("DUPLICATE_COLLECTION", assertThrows(CodedException.class, () -> vault.createCollection("notes", Consts.COLLECTION_TYPE_KV, tasker)).getCode());
    assertSame(notes, await(vault.getCollectionById(tasker, notesId)));
    assertNull(await(vault.getCollectionById(tasker, "nonexistent")));
    assertEquals("COLLECTION_NOT_FOUND", codeOf(vault.renameCollectionById("nonexistent", "renamed")));

    // Remove collection when server blob DELETE answers 404 (NOT_FOUND), 409 (TRASHED), and 500 (logged, still succeeds).
    for (int status : new int[] {404, 409, 500}) {
      await(vault.createCollection("c" + status, Consts.COLLECTION_TYPE_KV, tasker));
      String cid = vault.listCollections().get(vault.listCollections().size() - 1).getId();
      gateway.nextStorageDeleteStatus = status;
      assertTrue(await(vault.removeCollectionById(tasker, cid)));
    }
    // Removing an id that is not listed returns true without sending a manifest PUT.
    int manifestsBefore = gateway.manifests.size();
    assertTrue(await(vault.removeCollectionById(tasker, "already-unlisted")));
    assertEquals(manifestsBefore, gateway.manifests.size());
  }

  @Test
  void createCollectionAbandonedByDisposeCollectionsFailsWithCreateAbandoned() throws Exception {
    VaultController vault = await(client.login(ACCOUNT, deviceSeed));
    CountDownLatch arrived = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    // First verify duplicate-name guard while create is in flight.
    StandInGateway slowGw = new StandInGateway();
    try {
      Client c2 = new Client(slowGw.url());
      await(c2.register(ACCOUNT, "a@example.com", "laptop", deviceSeed));
      VaultController v2 = await(c2.login(ACCOUNT, deviceSeed));
      Tasker t2 = new Tasker(slowGw.url());
      // Use a custom handler that pauses storage PUT until disposeCollections() clears pendingCollections, then answers 201.
      CountDownLatch storageHit = slowGw.leaveUnanswered("/api/storage/", 1);
      CompletableFuture<KVContent> cancelled = v2.createCollection("notes", Consts.COLLECTION_TYPE_KV, t2);
      assertTrue(storageHit.await(5, TimeUnit.SECONDS));
      assertEquals("DUPLICATE_COLLECTION", assertThrows(CodedException.class, () -> v2.createCollection("notes", Consts.COLLECTION_TYPE_KV, t2)).getCode());
      v2.disposeCollections();
      ApiClient.cancelCalls(v2);
      assertThrows(ExecutionException.class, () -> await(cancelled));
      assertTrue(v2.listCollections().isEmpty());
    } finally {
      slowGw.stop();
    }

    // Second: blob upload succeeds to storage, then disposeCollections() runs before manifest PUT -> CREATE_ABANDONED.
    StandInGateway storageGw = new StandInGateway();
    try {
      gateway.onNextPut = () -> {
        arrived.countDown();
        try {
          release.await(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        }
      };
      CompletableFuture<Void> holdingTurn = vault.addPendingInvite(Json.obj("inviteId", "hold", "inviteSecret", "AA==", "role", "MEMBER", "createdAt", System.currentTimeMillis()));
      assertTrue(arrived.await(5, TimeUnit.SECONDS));
      CompletableFuture<KVContent> abandoned = vault.createCollection("notes", Consts.COLLECTION_TYPE_KV, new Tasker(storageGw.url()));
      // Wait until the initial blob PUT finished and createCollection queued its manifest turn behind holdingTurn.
      long deadline = System.currentTimeMillis() + 5_000;
      while (storageGw.requests.stream().noneMatch(r -> r.startsWith("PUT /api/storage/")) && System.currentTimeMillis() < deadline) {
        Thread.sleep(10);
      }
      vault.disposeCollections();
      release.countDown();
      await(holdingTurn);
      assertEquals("CREATE_ABANDONED", codeOf(abandoned));
      assertTrue(vault.listCollections().isEmpty());
    } finally {
      storageGw.stop();
    }
  }

  // ── Reauth non-JSON, manifest fetch malformed, CAS retry exhaustion, managerArea version ──

  @Test
  void reauth2xxNonJsonIsTransientAndManifestFetchMalformedFails() throws Exception {
    VaultController vault = await(client.login(ACCOUNT, deviceSeed));

    // 200 with HTML/garbage body must be classified TRANSIENT, never REJECTED/halted.
    gateway.reauthStatus = 0;
    gateway.nextReauthRawBody = "<html>proxy error</html>";
    assertEquals(VaultController.ReauthOutcome.TRANSIENT, await(vault.reauth()));

    // Non-2xx with non-JSON body still classifies by HTTP status.
    gateway.reauthStatus = 401;
    gateway.nextReauthRawBody = "Unauthorized";
    assertEquals(VaultController.ReauthOutcome.REJECTED, await(vault.reauth()));
    gateway.reauthStatus = 0;

    // Manifest GET returning ok:false -> MANIFEST_FETCH_FAILED.
    gateway.badManifestFetchBody = true;
    assertEquals("MANIFEST_FETCH_FAILED", codeOf(vault.timeToFetchUpdate()));
  }

  @Test
  void manifestCasRetryExhaustionFailsAndRestoresConfirmedManifest() throws Exception {
    VaultController here = await(client.login(ACCOUNT, deviceSeed));
    MemberInfoBasics laptop = Members.buildMember(deviceSeed);

    // Every time `here` attempts PUT, another device's signed manifest lands first so `here` hits 412 across all retries.
    AtomicReference<Runnable> bump = new AtomicReference<>();
    bump.set(() -> {
      Map<String, Object> next = Json.parseObject(Json.canonical(gateway.committed()));
      Map<String, Object> payload = StandInGateway.payload(next);
      payload.put("prevVersion", gateway.manifests.size());
      payload.put("updatedAt", "2026-12-22T00:00:0" + gateway.manifests.size() + ".000Z");
      next.put("signerId", laptop.memberId);
      next.put("signature", Helpers.base64(CryptoPQ.sign(laptop.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));
      gateway.manifests.add(next);
      gateway.refuseNextPut(412);
      gateway.onNextPut = bump.get();
    });
    gateway.onNextPut = bump.get();

    assertEquals("MANIFEST_UPDATE_FAILED", codeOf(here.addPendingInvite(Json.obj("inviteId", "mine", "inviteSecret", "AA==", "role", "MEMBER", "createdAt", System.currentTimeMillis()))));
    gateway.onNextPut = null;
    assertNull(here.getPendingInvite("mine"), "failed update must not linger in held manifest");
  }

  @Test
  void unsupportedManagerAreaVersionIsRefused() throws Exception {
    VaultController vault = await(client.login(ACCOUNT, deviceSeed));
    MemberInfoBasics laptop = Members.buildMember(deviceSeed);
    Map<String, Object> manifest = Json.parseObject(Json.canonical(gateway.committed()));
    Map<String, Object> payload = StandInGateway.payload(manifest);
    @SuppressWarnings("unchecked")
    Map<String, Object> slot = Validators.getMemberFromMemberSlots((java.util.List<Object>) payload.get("memberSlots"), laptop.memberId);
    byte[] shared = CryptoPQ.decapsulate(laptop.kemKeys, Helpers.fromBase64((String) slot.get("memberKemCiphertext")));
    byte[] root = AEAD.decrypt(shared, Helpers.fromBase64((String) slot.get("memberVaultKeyWrapped")));
    byte[] mgrKey = Members.getManagerKey(root);

    payload.put("prevVersion", gateway.manifests.size());
    payload.put("managerOnlyArea", Helpers.base64(AEAD.encrypt(mgrKey, Helpers.utf8(Json.canonical(Json.obj("v", 99, "invites", Json.arr()))))));
    manifest.put("signerId", laptop.memberId);
    manifest.put("signature", Helpers.base64(CryptoPQ.sign(laptop.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));
    gateway.manifests.add(manifest);

    assertTrue(await(vault.timeToFetchUpdate()));
    assertEquals("BAD_AREA_VERSION", assertThrows(CodedException.class, () -> vault.getPendingInvite("x")).getCode());
  }

  private static String codeOf(CompletableFuture<?> f) {
    ExecutionException e = assertThrows(ExecutionException.class, () -> await(f));
    return ((CodedException) e.getCause()).getCode();
  }

  private static <T> T await(CompletableFuture<T> pending) throws Exception {
    return pending.get(20, TimeUnit.SECONDS);
  }

  private static final class MapStore extends HashMap<String, String> implements CacheStore {
    final AtomicBoolean removed = new AtomicBoolean();
    @Override public String getItem(String key) { return get(key); }
    @Override public void setItem(String key, String value) { put(key, value); }
    @Override public void removeItem(String key) { removed.set(true); remove(key); }
  }
}

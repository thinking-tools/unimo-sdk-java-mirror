package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.Client;
import com.unimo.sdk.client.collections.KVContent;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * End-to-end app-facing tests for {@link Client}, {@link Account}, {@link Billing},
 * {@link ReactiveValue} and {@link ApiClient} — mirrors ts-sdk's {@code tests/account-api.test.ts}
 * and {@code tests/billing.test.ts}.
 */
class ClientAndAccountTest {
  private static final String ACCOUNT = "accountapi";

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

  // ── Client: email OTP + registration error/auto-seed paths ──

  @Test
  void emailCodeNormalizesAddressAndCodeAndPropagatesGatewayRefusal() throws Exception {
    await(client.requestEmailCode("  Alice@Example.COM "));
    await(client.verifyEmailCode("Alice@Example.com", " 123456\n"));

    assertEquals(Json.obj("email", "alice@example.com"), gateway.requestBodies.get("POST /api/auth/email/start"));
    assertEquals(
        Json.obj("email", "alice@example.com", "code", "123456"),
        gateway.requestBodies.get("POST /api/auth/email/verify"));

    gateway.nextEmailStatus = 400;
    assertEquals("INVALID_CODE", codeOf(client.verifyEmailCode("a@example.com", "000000")));
  }

  @Test
  void registerValidatesEmailGeneratesRandomSeedWhenOmittedAndRefusesNotOkAnswer() throws Exception {
    int reqs = gateway.requests.size();
    assertEquals("INVALID_EMAIL", assertThrows(CodedException.class, () -> client.register("freshacct", "bad-email", "laptop", null)).getCode());
    assertEquals(reqs, gateway.requests.size());

    StandInGateway second = new StandInGateway();
    try {
      Client c2 = new Client(second.url());
      Client.RegisterResult reg = await(c2.register("freshacct", "A@Example.com", "laptop", null));
      assertTrue(reg.ok);
      assertEquals(Consts.DEFAULT_SEED_LENGTH_BYTES, reg.thisDeviceSeed.length);
      assertEquals(Consts.DEFAULT_SEED_LENGTH_BYTES, reg.recoverySeed.length);

      second.nextRegisterAnswer = Json.obj("ok", false, "statusCode", 200, "message", "already taken");
      assertEquals("REGISTER_FAILED", codeOf(c2.register("freshacct2", "a@example.com", "laptop", null)));
    } finally {
      second.stop();
    }
  }

  // ── Account: collections, members, invites, storage, destroy guards, live WS wiring ──

  @Test
  void accountSurfaceDelegatesCollectionsStorageMembersInvitesAndRejectsAfterDestroy() throws Exception {
    gateway.keepUploads = true;
    Account account = await(client.loginAccount(ACCOUNT, deviceSeed, false));
    assertTrue(account.isManagerMember());
    assertEquals(gateway.url(), account.getServiceUrl());
    assertNotNull(account.billing());
    assertNull(account.connection());
    assertNull(account.search());
    assertNull(account.llm());
    // onVaultEvent is a safe no-op when keepAlive=false.
    account.onVaultEvent(m -> {}).close();

    // Collections: missing returns null; create + reload uses HEAD rather than re-downloading.
    assertNull(await(account.getCollection("missing")));
    KVContent notes = await(account.createNewCollection("notes", Consts.COLLECTION_TYPE_KV));
    notes.set("k", "v");
    await(account.listCollections().get(0).flush());
    int downloadsBefore = gateway.downloads.get();
    assertSame(notes, await(account.getCollection("notes")));
    assertEquals(downloadsBefore, gateway.downloads.get(), "reload of unchanged loaded collection should HEAD, not GET");

    // Storage upload + download + delete through Account.
    String fileId = String.format("%064x", 7);
    byte[] fileKey = CryptoUtils.generateRandomBytes(32);
    Tasker.UploadResult up = await(account.upload(fileId, Helpers.utf8("hello"), fileKey, 0));
    assertEquals(1, up.version);
    assertEquals("hello", Helpers.fromUtf8(await(account.download(fileId, fileKey)).data));
    assertEquals(30, await(account.delete(fileId)).retentionDays);

    // Members + invites through Account.
    byte[] phoneSeed = CryptoUtils.generateRandomBytes(32);
    Map<String, Object> phoneSlot = await(account.addMemberWithSeed(phoneSeed, "phone-01", Consts.ROLE_MEMBER, "note"));
    assertTrue(await(account.removeMember((String) phoneSlot.get("memberId"))));
    VaultController.InviteCreated inv = await(account.createInvite(Consts.ROLE_MEMBER, 60));
    Client.InviteClaim claim = await(client.claimInvite(inv.code, "tablet-01", null));
    assertEquals(Consts.ROLE_MEMBER, await(account.finalizeInvite(inv.inviteId)).get("memberRole"));
    assertFalse(await(client.login(ACCOUNT, claim.deviceSeed)).isManagerMember());

    // refreshToken(failedToken) delegates stale-token dedup.
    String t0 = account.vault().getAuthToken();
    assertTrue(await(account.refreshToken(t0)));
    int reauthsAfterFirst = gateway.reauths.get();
    assertTrue(await(account.refreshToken(t0)));
    assertEquals(reauthsAfterFirst, gateway.reauths.get());

    // After destroy(): createNewCollection and getCollection reject with DESTROYED.
    account.destroy();
    assertEquals("DESTROYED", codeOf(account.createNewCollection("after", Consts.COLLECTION_TYPE_KV)));
    assertEquals("DESTROYED", codeOf(account.getCollection("notes")));
  }

  @Test
  void liveAccountTranslatesRemoteChangesHandlesVaultEventsAndRefreshesQuotaOverSocket() throws Exception {
    gateway.keepUploads = true;
    Account account = await(client.loginAccount(ACCOUNT, deviceSeed, true));
    try {
      assertNotNull(account.connection());
      assertNotNull(account.search());
      assertNotNull(account.llm());

      // Swap the connection's socket factory with a controllable FakeSocket and restart cleanly.
      List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
      account.connection().stop();
      account.connection().socketFactory = (req, listener) -> {
        ConnectionRecoveryTest.FakeSocket s = new ConnectionRecoveryTest.FakeSocket(req, listener);
        sockets.add(s);
        return s;
      };
      account.connection().start();
      ConnectionRecoveryTest.FakeSocket ws = sockets.get(0);
      ws.open();

      // onVaultEvent forwards vault:event frames until unsubscribed.
      List<Object> kinds = new CopyOnWriteArrayList<>();
      ReactiveValue.Subscription eventSub = account.onVaultEvent(m -> kinds.add(m.get("kind")));
      ws.message(Json.canonical(Json.obj("type", "vault:event", "vaultId", account.vault().getId(), "kind", "presence")));
      assertEquals(Collections.singletonList("presence"), kinds);
      eventSub.close();

      // refreshQuota sends quota:request over the open socket and stores quota:status into quota().
      CompletableFuture<Void> qf = account.refreshQuota();
      Map<String, Object> qReq = null;
      for (String raw : ws.sent) {
        Map<String, Object> parsed = Json.parseObject(raw);
        if ("quota:request".equals(parsed.get("type"))) qReq = parsed;
      }
      assertNotNull(qReq, "quota:request was not sent");
      Map<String, Object> quotaPayload = Json.obj("asOf", 99L, "storage", Json.obj("used", 12L));
      ws.message(Json.canonical(Json.obj("type", "quota:status", "id", qReq.get("id"), "quota", quotaPayload)));
      await(qf);
      assertEquals(quotaPayload, account.quota().get());

      // onRemoteChange translates collection id -> collection name (and null -> null for manifest).
      KVContent notes = await(account.createNewCollection("notes", Consts.COLLECTION_TYPE_KV));
      CollectionController localCol = account.listCollections().get(0);
      List<String> changes = new CopyOnWriteArrayList<>();
      ReactiveValue.Subscription sub = account.onRemoteChange(changes::add);

      // Simulate another device writing version 2 of "notes" and gateway pushing blob_put.
      VaultController elsewhere = await(client.login(ACCOUNT, deviceSeed));
      KVContent remoteNotes = await(elsewhere.getCollectionByName(new Tasker(gateway.url()), "notes"));
      remoteNotes.set("from", "elsewhere");
      await(elsewhere.listCollections().get(0).flush());
      ws.message(Json.canonical(Json.obj(
          "type", "vault:event", "vaultId", account.vault().getId(), "kind", "blob_put",
          "fileId", localCol.getId(), "version", 2L)));

      long deadline = System.currentTimeMillis() + 5_000;
      while (!changes.contains("notes") && System.currentTimeMillis() < deadline) Thread.sleep(10);
      assertTrue(changes.contains("notes"), "expected collection name in onRemoteChange: " + changes);
      assertEquals("elsewhere", notes.get("from"));

      // Another device creates a new collection -> manifest_updated -> onRemoteChange(null).
      await(elsewhere.createCollection("todo", Consts.COLLECTION_TYPE_KV, new Tasker(gateway.url())));
      ws.message(Json.canonical(Json.obj(
          "type", "vault:event", "vaultId", account.vault().getId(), "kind", "manifest_updated",
          "version", (long) gateway.manifests.size())));
      deadline = System.currentTimeMillis() + 5_000;
      while (!changes.contains(null) && System.currentTimeMillis() < deadline) Thread.sleep(10);
      assertTrue(changes.contains(null));
      sub.close();
    } finally {
      account.destroy();
    }
  }

  @Test
  void destroySkipsLogoutWhenOffline() throws Exception {
    Account offline = await(client.loginAccount(ACCOUNT, deviceSeed, false));
    Field tokenField = VaultController.class.getDeclaredField("authToken");
    tokenField.setAccessible(true);
    tokenField.set(offline.vault(), null);
    int reqs = gateway.requests.size();
    offline.destroy();
    assertEquals(reqs, gateway.requests.size(), "offline session has no token to log out");
  }

  // ── Billing: listPlans + error cases ──

  @Test
  void billingListPlansAndErrorHandling() throws Exception {
    VaultController vault = await(client.login(ACCOUNT, deviceSeed));
    Billing billing = new Billing(gateway.url() + "///", vault);

    List<Object> plans = await(billing.listPlans());
    assertEquals(1, plans.size());
    assertTrue(gateway.requests.contains("GET /api/billing/plans"));

    // ok:false -> BILLING_FAILED
    gateway.billingPlansAnswer = Json.obj("ok", false, "statusCode", 200, "error", "stripe down");
    assertEquals("BILLING_FAILED", codeOf(billing.listPlans()));

    // HTTP 429 with gateway code -> propagates RATE_LIMITED
    gateway.billingPlansAnswer = Json.obj("ok", false, "statusCode", 429, "code", "RATE_LIMITED");
    assertEquals("RATE_LIMITED", codeOf(billing.listPlans()));

    // createCheckout / createPortal non-2xx, ok:false, or missing url -> BILLING_FAILED
    gateway.billingUrl = Json.obj("ok", false, "statusCode", 500, "error", "boom");
    assertEquals("BILLING_FAILED", codeOf(billing.createCheckout("core")));
    gateway.billingUrl = Json.obj("ok", false, "statusCode", 200, "error", "disabled");
    assertEquals("BILLING_FAILED", codeOf(billing.createPortal()));
    gateway.billingUrl = null;
    assertEquals("BILLING_FAILED", codeOf(billing.createPortal()));
  }

  // ── ReactiveValue ──

  @Test
  void reactiveValueSubscribeUpdateUnsubscribeAndListenerErrorIsolation() {
    ReactiveValue<List<String>> rv = new ReactiveValue<>(new ArrayList<>(Collections.singletonList("a")));
    assertFalse(rv.observed());

    List<Integer> sizes = new ArrayList<>();
    ReactiveValue.Subscription bad = rv.subscribe(v -> { throw new RuntimeException("bad listener"); });
    ReactiveValue.Subscription good = rv.subscribe(v -> sizes.add(v.size()));
    assertTrue(rv.observed());
    assertEquals(Collections.singletonList(1), sizes, "subscribe delivers current value immediately");

    rv.update(list -> list.add("b"));
    assertEquals(Arrays.asList(1, 2), sizes);

    good.close();
    bad.close();
    assertFalse(rv.observed());
    rv.set(Collections.emptyList());
    assertEquals(Arrays.asList(1, 2), sizes, "unsubscribed listener receives nothing further");
  }

  // ── ApiClient methods & errorCode ──

  @Test
  void apiClientSupportsHeadDeleteWithBodyRejectsUnsupportedMethodAndFallsBackErrorCode() throws Exception {
    // Unsupported method throws synchronously.
    assertThrows(
        IllegalArgumentException.class,
        () -> ApiClient.send("PATCH", gateway.url() + "/x", null, Collections.emptyMap(), null));

    // HEAD request works cleanly.
    ApiClient.ApiResponse head = await(ApiClient.send("HEAD", gateway.url() + "/api/storage/v/f", null, Collections.emptyMap(), null));
    assertEquals(404, head.status);

    // DELETE with a request body works cleanly.
    ApiClient.ApiResponse del =
        await(ApiClient.send("DELETE", gateway.url() + "/api/storage/v/f", Helpers.utf8("{}"), Collections.emptyMap(), null));
    assertEquals(200, del.status);

    // errorCode extracts JSON code and falls back to HTTP_<status> for non-JSON bodies.
    assertEquals("NOT_A_MEMBER", ApiClient.errorCode(new ApiClient.ApiResponse(401, Helpers.utf8("{\"code\":\"NOT_A_MEMBER\"}"), Collections.emptyMap())));
    assertEquals("HTTP_502", ApiClient.errorCode(new ApiClient.ApiResponse(502, Helpers.utf8("<html>502</html>"), Collections.emptyMap())));
  }

  private static String codeOf(CompletableFuture<?> f) {
    ExecutionException e = assertThrows(ExecutionException.class, () -> await(f));
    return ((CodedException) e.getCause()).getCode();
  }

  private static <T> T await(CompletableFuture<T> pending) throws Exception {
    return pending.get(20, TimeUnit.SECONDS);
  }
}

package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.Client;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Json;
import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * Protocol, lifecycle and edge-case tests for {@link Connection}, {@link Tasker} watches and
 * {@link CollectionController} live wiring — complements {@link ConnectionRecoveryTest},
 * {@link TaskerWatchTest} and {@link CollectionControllerTest}.
 */
class ConnectionProtocolTest {

  private static Connection makeConn(
      List<ConnectionRecoveryTest.FakeSocket> sockets,
      AtomicReference<String> token,
      AtomicLong clock,
      java.util.function.Function<String, CompletableFuture<VaultController.ReauthOutcome>> reauth) {
    Connection c = new Connection("https://gw.test", "vid", "mid", token::get, reauth);
    c.clock = clock::get;
    c.socketFactory = (req, listener) -> {
      ConnectionRecoveryTest.FakeSocket s = new ConnectionRecoveryTest.FakeSocket(req, listener);
      sockets.add(s);
      return s;
    };
    return c;
  }

  private static String codeOf(CompletableFuture<?> f) {
    ExecutionException e = assertThrows(ExecutionException.class, () -> f.get(2, TimeUnit.SECONDS));
    return ((CodedException) e.getCause()).getCode();
  }

  @Test
  void networkLostCancelsLiveSocketAndNoOpsWhenDisconnected() {
    List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
    Connection c = makeConn(sockets, new AtomicReference<>("t1"), new AtomicLong(1_000L),
        f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));

    c.networkLost(); // no socket yet: safe no-op
    c.start();
    sockets.get(0).open();
    assertTrue(c.isOpen());

    c.networkLost();
    assertTrue(sockets.get(0).canceled);
    assertFalse(c.isOpen());
    c.stop();
  }

  @Test
  void wsRequestHandlesErrorFramesWithAndWithoutCodeTimeoutThrowingHandlerAndMismatchedIds() throws Exception {
    List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
    Connection c = makeConn(sockets, new AtomicReference<>("t1"), new AtomicLong(1_000L),
        f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    c.start();
    ConnectionRecoveryTest.FakeSocket ws = sockets.get(0);
    ws.open();

    // 1. Error frame with code, ignoring mismatched id first.
    CompletableFuture<Map<String, Object>> r1 = c.request("done", Json.obj("type", "go")).send();
    Object id1 = Json.parseObject(ws.sent.get(0)).get("id");
    ws.message(Json.canonical(Json.obj("type", "error", "id", "other", "code", "IGNORED", "error", "no")));
    ws.message(Json.canonical(Json.obj("type", "done", "id", "other")));
    assertFalse(r1.isDone());
    ws.message(Json.canonical(Json.obj("type", "error", "id", id1, "code", "RATE_LIMITED", "error", "slow down")));
    assertEquals("RATE_LIMITED", codeOf(r1));

    // 2. Error frame without code defaults to WS_ERROR.
    CompletableFuture<Map<String, Object>> r2 = c.request("done", Json.obj("type", "go")).send();
    Object id2 = Json.parseObject(ws.sent.get(1)).get("id");
    ws.message(Json.canonical(Json.obj("type", "error", "id", id2, "error", "generic failure")));
    assertEquals("WS_ERROR", codeOf(r2));

    // 3. Timeout rejects with WS_TIMEOUT.
    CompletableFuture<Map<String, Object>> r3 = c.request("done", Json.obj("type", "go")).timeoutMs(30).send();
    assertEquals("WS_TIMEOUT", codeOf(r3));

    // 4. Throwing onFrame handler rejects with HANDLER_ERROR (and mismatched intermediate id is ignored).
    CompletableFuture<Map<String, Object>> r4 =
        c.request("done", Json.obj("type", "go"))
            .onFrame("step", m -> { throw new RuntimeException("handler exploded"); })
            .send();
    Object id4 = Json.parseObject(ws.sent.get(3)).get("id");
    ws.message(Json.canonical(Json.obj("type", "step", "id", "wrong-id")));
    assertFalse(r4.isDone());
    ws.message(Json.canonical(Json.obj("type", "step", "id", id4)));
    assertEquals("HANDLER_ERROR", codeOf(r4));
    c.stop();
  }

  @Test
  void closeBeforeOpenTriggersReauthOnClosingCompletesHandshakeAndNullTokenTransientAndErrorReauthBackOff() throws Exception {
    List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
    AtomicReference<String> token = new AtomicReference<>(null);
    AtomicLong clock = new AtomicLong(1_000L);
    AtomicReference<CompletableFuture<VaultController.ReauthOutcome>> nextReauth =
        new AtomicReference<>(CompletableFuture.completedFuture(VaultController.ReauthOutcome.TRANSIENT));
    AtomicInteger reauthCalls = new AtomicInteger();
    Connection c = makeConn(sockets, token, clock, f -> {
      reauthCalls.incrementAndGet();
      return nextReauth.get();
    });

    // Null token schedules backoff reconnect instead of opening a socket with token=null.
    c.start();
    assertTrue(sockets.isEmpty());
    assertNotNull(c.reconnectTask);

    // Once token is available, networkAvailable opens immediately.
    token.set("t1");
    c.networkAvailable();
    assertEquals(1, sockets.size());

    // Close-before-open triggers reauth; TRANSIENT schedules backoff reconnect.
    sockets.get(0).closeFromServer(1000, "dropped before open");
    assertEquals(1, reauthCalls.get());
    assertNotNull(c.reconnectTask);

    // Reauth future failing exceptionally also schedules backoff reconnect rather than wedging.
    CompletableFuture<VaultController.ReauthOutcome> broken = new CompletableFuture<>();
    broken.completeExceptionally(new RuntimeException("unexpected"));
    nextReauth.set(broken);
    c.networkAvailable();
    assertEquals(2, sockets.size());
    sockets.get(1).failUpgrade(401);
    assertEquals(2, reauthCalls.get());
    assertNotNull(c.reconnectTask);

    // onClosing completes the close handshake; stable uptime (>= 30s) resets backoff on close.
    c.networkAvailable();
    assertEquals(3, sockets.size());
    ConnectionRecoveryTest.FakeSocket ws = sockets.get(2);
    ws.open();
    ws.listener.onClosing(ws, 1000, "bye");
    assertTrue(ws.closed);
    clock.addAndGet(35_000L);
    ws.closeFromServer(1000, "bye");
    assertTrue(c.reconnectTask.getDelay(TimeUnit.MILLISECONDS) <= 315, "stable connection should reset backoff to initial window");
    c.stop();
  }

  @Test
  void malformedFramesAndThrowingHandlersOrOpenListenersDoNotBreakDispatch() {
    List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
    Connection c = makeConn(sockets, new AtomicReference<>("t1"), new AtomicLong(1_000L),
        f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    AtomicInteger goodOpen = new AtomicInteger();
    AtomicInteger goodMsg = new AtomicInteger();
    c.onOpen(() -> { throw new RuntimeException("bad open"); });
    c.onOpen(goodOpen::incrementAndGet);
    c.on("ping-test", m -> { throw new RuntimeException("bad handler"); });
    c.on("ping-test", m -> goodMsg.incrementAndGet());

    c.start();
    ConnectionRecoveryTest.FakeSocket ws = sockets.get(0);
    ws.open();
    assertEquals(1, goodOpen.get());

    // Malformed JSON, non-object JSON, missing/non-String type are all safely ignored.
    ws.message("{not json");
    ws.message("[1,2,3]");
    ws.message("{\"type\":123}");
    ws.message("{\"type\":\"ping-test\",\"id\":\"1\"}");
    assertEquals(1, goodMsg.get());
    c.stop();
  }

  @Test
  void taskerWatchReplacementUnwatchAndThrowingCallbacksAreIsolated() throws Exception {
    StandInGateway gateway = new StandInGateway();
    try {
      Client client = new Client(gateway.url());
      byte[] seed = CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
      client.register("watchiso", "a@example.com", "laptop", seed).get(20, TimeUnit.SECONDS);
      VaultController vault = client.login("watchiso", seed).get(20, TimeUnit.SECONDS);

      List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
      Connection conn = ConnectionRecoveryTest.fakeConnection(sockets);
      sockets.get(0).open();
      Tasker tasker = new Tasker(gateway.url(), conn);

      // hookVault skips manifest fetch when frame version <= held version, fetches when newer.
      tasker.hookVault(vault);
      int reqsBefore = gateway.requests.size();
      tasker.route(Json.obj("vaultId", vault.getId(), "kind", "manifest_updated", "version", 1L));
      assertEquals(reqsBefore, gateway.requests.size(), "known <= held version must skip fetch");

      // Watch failing transiently schedules retry; replacing or unwatching cancels that retry.
      Tasker.Watch failing = known -> {
        CompletableFuture<Boolean> f = new CompletableFuture<>();
        f.completeExceptionally(new IOException("offline"));
        return f;
      };
      tasker.watchCollection(vault, "col1", failing);
      tasker.route(Json.obj("vaultId", vault.getId(), "kind", "blob_put", "fileId", "col1", "version", 2L));
      ScheduledFuture<?> retry1 = tasker.retries.get(failing);
      assertNotNull(retry1);

      // Replacing watch cancels old retry.
      Tasker.Watch throwingSync = known -> { throw new RuntimeException("sync boom"); };
      tasker.watchCollection(vault, "col1", throwingSync);
      assertTrue(retry1.isCancelled());
      // Synchronous throw from refresh is caught without crashing route().
      tasker.route(Json.obj("vaultId", vault.getId(), "kind", "blob_put", "fileId", "col1", "version", 3L));

      // Throwing remote-change listener does not block other listeners.
      AtomicInteger heard = new AtomicInteger();
      tasker.onRemoteChange(id -> { throw new RuntimeException("listener boom"); });
      tasker.onRemoteChange(id -> heard.incrementAndGet());
      tasker.watchCollection(vault, "col2", known -> CompletableFuture.completedFuture(true));
      tasker.route(Json.obj("vaultId", vault.getId(), "kind", "blob_put", "fileId", "col2", "version", 1L));
      assertEquals(1, heard.get());

      // unwatchCollection removes watch and cancels any pending retry.
      tasker.watchCollection(vault, "col3", failing);
      tasker.route(Json.obj("vaultId", vault.getId(), "kind", "blob_put", "fileId", "col3", "version", 1L));
      ScheduledFuture<?> retry3 = tasker.retries.get(failing);
      assertNotNull(retry3);
      tasker.unwatchCollection(vault.getId(), "col3");
      assertTrue(retry3.isCancelled());
      conn.stop();
    } finally {
      gateway.stop();
    }
  }

  @Test
  void collectionControllerNotLoadedTypeLiveWatchDisposeAndVaultUntrustedNotification() throws Exception {
    StandInGateway gateway = new StandInGateway();
    try {
      gateway.keepUploads = true;
      Client client = new Client(gateway.url());
      byte[] seed = CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
      client.register("colwire", "a@example.com", "laptop", seed).get(20, TimeUnit.SECONDS);
      VaultController vault = client.login("colwire", seed).get(20, TimeUnit.SECONDS);

      // content() before load throws NOT_LOADED.
      CollectionController unloaded = new CollectionController("id1", Consts.COLLECTION_TYPE_KV, "n", new byte[32], vault, null);
      assertEquals(Consts.COLLECTION_TYPE_KV, unloaded.getType());
      assertEquals("NOT_LOADED", assertThrows(CodedException.class, unloaded::content).getCode());

      // Live auto-sync registers watch with Tasker and dispose() unregisters it.
      List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
      Connection conn = ConnectionRecoveryTest.fakeConnection(sockets);
      sockets.get(0).open();
      Tasker liveTasker = new Tasker(gateway.url(), conn);
      vault.createCollection("notes", Consts.COLLECTION_TYPE_KV, liveTasker).get(20, TimeUnit.SECONDS);
      CollectionController col = vault.listCollections().get(0);

      // Rollback detected on a vault-attached controller fires vault.onUntrusted.
      AtomicReference<CodedException> untrusted = new AtomicReference<>();
      vault.onUntrusted = untrusted::set;
      assertEquals("COLLECTION_ROLLBACK", assertThrows(CodedException.class, () -> col.setInitialVersion(0, col.serialize())).getCode());
      assertNotNull(untrusted.get());
      assertEquals("COLLECTION_ROLLBACK", untrusted.get().getCode());

      // Calling load() on an already-loaded collection probes version (HEAD) and stays up to date.
      assertNotNull(col.load(liveTasker, true).get(20, TimeUnit.SECONDS));
      assertTrue(gateway.requests.contains("HEAD /api/storage/" + vault.getId() + "/" + col.getId()));

      // Dispose cleanly unwatches from live Tasker.
      col.dispose();
      assertFalse(col.pullIfNewer(99).join());
      conn.stop();
    } finally {
      gateway.stop();
    }
  }
}

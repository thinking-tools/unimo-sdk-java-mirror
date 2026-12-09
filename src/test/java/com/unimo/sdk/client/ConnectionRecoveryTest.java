package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;
import org.junit.jupiter.api.Test;

/**
 * Reauth-classification predicates and state-machine recovery for {@link Connection}: upgrade
 * failures, proactive token refresh backoff, {@link Connection#noteTokenRefreshed()}, stale reauth
 * generation guards, and immediate reopen on {@link Connection#networkAvailable()}.
 */
class ConnectionRecoveryTest {

  private static final class FakeSocket implements WebSocket {
    final Request req;
    final WebSocketListener listener;
    volatile boolean canceled;
    volatile boolean closed;

    FakeSocket(Request req, WebSocketListener listener) {
      this.req = req;
      this.listener = listener;
    }

    String url() {
      return req.url().toString();
    }

    void open() {
      listener.onOpen(this, response(101));
    }

    void closeFromServer(int code, String reason) {
      listener.onClosed(this, code, reason);
    }

    void failUpgrade(int status) {
      listener.onFailure(this, new IOException("HTTP " + status), status == 0 ? null : response(status));
    }

    private Response response(int code) {
      return new Response.Builder()
          .request(req)
          .protocol(Protocol.HTTP_1_1)
          .code(code)
          .message("status " + code)
          .build();
    }

    @Override
    public Request request() {
      return req;
    }

    @Override
    public long queueSize() {
      return 0;
    }

    @Override
    public boolean send(String text) {
      return true;
    }

    @Override
    public boolean send(ByteString bytes) {
      return true;
    }

    @Override
    public boolean close(int code, String reason) {
      closed = true;
      return true;
    }

    @Override
    public void cancel() {
      canceled = true;
      listener.onFailure(this, new IOException("Canceled"), null);
    }
  }

  private static final class Harness {
    final AtomicReference<String> token = new AtomicReference<>("t1");
    final AtomicLong now = new AtomicLong(1_000_000L);
    final List<FakeSocket> sockets = new CopyOnWriteArrayList<>();
    final List<String> reauthArgs = Collections.synchronizedList(new ArrayList<>());
    final Connection conn;

    Harness(Function<String, CompletableFuture<VaultController.ReauthOutcome>> reauth) {
      this.conn =
          new Connection(
              "https://gw.test",
              "vid",
              "mid",
              token::get,
              failed -> {
                reauthArgs.add(failed);
                return reauth.apply(failed);
              });
      this.conn.clock = now::get;
      this.conn.socketFactory =
          (req, listener) -> {
            FakeSocket s = new FakeSocket(req, listener);
            sockets.add(s);
            return s;
          };
    }

    void awaitSockets(int expected) throws InterruptedException {
      long deadline = System.currentTimeMillis() + 3_000;
      while (sockets.size() < expected && System.currentTimeMillis() < deadline) Thread.sleep(10);
    }
  }

  @Test
  void authRejectionsOnUpgradeTriggerReauth() {
    // 401 = expired/invalid token (the overnight cause); 410 = manifest missing. Both mean the
    // token is bad and reconnecting with it loops forever — reauth instead.
    assertTrue(Connection.shouldReauthAfterUpgradeFailure(401), "401 expired token");
    assertTrue(Connection.shouldReauthAfterUpgradeFailure(410), "410 manifest missing");
  }

  @Test
  void nonAuthUpgradeFailuresDoNotReauth() {
    // Transport errors surface as a null Response (status 0 here); 5xx/403/… are infra/policy —
    // the token is fine, so no reauth: recovery waits for the next network event.
    assertFalse(Connection.shouldReauthAfterUpgradeFailure(0), "transport error (no response)");
    assertFalse(Connection.shouldReauthAfterUpgradeFailure(500), "500");
    assertFalse(Connection.shouldReauthAfterUpgradeFailure(503), "503");
    assertFalse(Connection.shouldReauthAfterUpgradeFailure(403), "403");
  }

  @Test
  void anOpenSocketsTokenIsRefreshedBeforeTheGatewayLetsItExpire() {
    // The gateway's tokens last 2 hours whether used or not, and an open socket is never asked for
    // its token again: refreshed at 90 minutes, no request meets an expired one.
    assertFalse(Connection.isTokenDue(true, TimeUnit.MINUTES.toMillis(89)), "still fresh");
    assertTrue(Connection.isTokenDue(true, TimeUnit.MINUTES.toMillis(90)), "due");
    // A socket that is down has its token refreshed by the rejected upgrade instead.
    assertFalse(Connection.isTokenDue(false, TimeUnit.HOURS.toMillis(3)), "socket down");
  }

  @Test
  void doesNotOpenBeforeStartOnNetworkAvailableOrNoteTokenRefreshed() {
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    h.conn.networkAvailable();
    h.conn.noteTokenRefreshed();
    assertEquals(0, h.sockets.size());
  }

  @Test
  void passesOpenedTokenOnAuthFailuresAndNullOn4001Revocation() throws Exception {
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    h.conn.start();
    assertEquals(1, h.sockets.size());
    h.sockets.get(0).failUpgrade(401);
    h.awaitSockets(2);

    h.sockets.get(1).open();
    h.sockets.get(1).closeFromServer(1008, "policy");
    h.awaitSockets(3);

    h.sockets.get(2).open();
    h.sockets.get(2).closeFromServer(4001, "revoked");
    h.awaitSockets(4);

    assertEquals(3, h.reauthArgs.size());
    assertEquals("t1", h.reauthArgs.get(0));
    assertEquals("t1", h.reauthArgs.get(1));
    assertNull(h.reauthArgs.get(2), "4001 revocation must bypass stale-token dedup");
    h.conn.stop();
  }

  @Test
  void backsOffRejectedProactiveRefreshToFiveMinutesInsteadOfNinety() {
    List<VaultController.ReauthOutcome> answers =
        new ArrayList<>(
            Arrays.asList(
                VaultController.ReauthOutcome.REJECTED, VaultController.ReauthOutcome.REFRESHED));
    Harness h = new Harness(f -> CompletableFuture.completedFuture(answers.remove(0)));
    h.conn.start();
    h.sockets.get(0).open();

    h.now.addAndGet(TimeUnit.MINUTES.toMillis(89));
    h.conn.refreshOldToken();
    assertEquals(0, h.reauthArgs.size());

    h.now.addAndGet(TimeUnit.MINUTES.toMillis(1)); // 90m -> REJECTED
    h.conn.refreshOldToken();
    assertEquals(1, h.reauthArgs.size());

    h.now.addAndGet(TimeUnit.MINUTES.toMillis(4)); // 4m later: backed off, no 20s spin
    h.conn.refreshOldToken();
    assertEquals(1, h.reauthArgs.size());

    h.now.addAndGet(TimeUnit.MINUTES.toMillis(1)); // 5m later: retries before 2h expiry
    h.conn.refreshOldToken();
    assertEquals(2, h.reauthArgs.size());
    h.conn.stop();
  }

  @Test
  void noteTokenRefreshedPushesOutProactiveRefreshAndWakesHaltedConnectionNeverStopped() {
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REJECTED));
    h.conn.start();
    h.sockets.get(0).open();

    // External HTTP refresh at 80m pushes proactive refresh out by another 90m.
    h.now.addAndGet(TimeUnit.MINUTES.toMillis(80));
    h.conn.noteTokenRefreshed();
    h.now.addAndGet(TimeUnit.MINUTES.toMillis(20));
    h.conn.refreshOldToken();
    assertEquals(0, h.reauthArgs.size());

    // 1008 -> REJECTED halts the connection.
    h.sockets.get(0).closeFromServer(1008, "expired");
    assertEquals(1, h.reauthArgs.size());
    assertEquals(1, h.sockets.size());

    // A later successful token refresh wakes the halted connection with the new token.
    h.token.set("t2");
    h.conn.noteTokenRefreshed();
    assertEquals(2, h.sockets.size());
    assertTrue(h.sockets.get(1).url().contains("token=t2"));

    // After stop(), noteTokenRefreshed() never reopens.
    h.conn.stop();
    h.conn.noteTokenRefreshed();
    assertEquals(2, h.sockets.size());
  }

  @Test
  void ignoresStaleRejectedReauthAfterNetworkAvailableOpenedNewerSocket() {
    List<CompletableFuture<VaultController.ReauthOutcome>> waiters = new ArrayList<>();
    Harness h =
        new Harness(
            f -> {
              CompletableFuture<VaultController.ReauthOutcome> p = new CompletableFuture<>();
              waiters.add(p);
              return p;
            });
    h.conn.start();
    h.sockets.get(0).failUpgrade(401); // starts reauth #1
    h.conn.networkAvailable(); // opens ws1 while reauth #1 is still in flight
    assertEquals(2, h.sockets.size());
    h.sockets.get(1).open();

    waiters.get(0).complete(VaultController.ReauthOutcome.REJECTED); // stale from ws0: must not set halted

    h.sockets.get(1).closeFromServer(1008, "expired"); // starts reauth #2 (ws is null, reconnectTask is null)
    h.conn.noteTokenRefreshed(); // must NOT open immediately via a stale halted flag
    assertEquals(2, h.sockets.size());
    h.conn.stop();
  }

  @Test
  void ignoresStaleRefreshedReauthFromWs0EvenWhenWs1AlsoClosedIntoRevocation() {
    List<CompletableFuture<VaultController.ReauthOutcome>> waiters = new ArrayList<>();
    Harness h =
        new Harness(
            f -> {
              CompletableFuture<VaultController.ReauthOutcome> p = new CompletableFuture<>();
              waiters.add(p);
              return p;
            });
    h.conn.start();
    h.sockets.get(0).failUpgrade(401); // starts reauth #1
    h.conn.networkAvailable(); // opens ws1 while reauth #1 is still in flight
    h.sockets.get(1).open();
    h.sockets.get(1).closeFromServer(4001, "revoked"); // starts reauth #2 (ws is null)

    // Stale REFRESHED from ws0 must NOT arm a reconnect timer or suppress ws1's REVOKED halt.
    waiters.get(0).complete(VaultController.ReauthOutcome.REFRESHED);
    waiters.get(1).complete(VaultController.ReauthOutcome.REVOKED);

    assertNull(h.conn.reconnectTask, "stale reauth must not schedule a reconnect");
    assertEquals(2, h.sockets.size());
    h.conn.stop();
  }

  @Test
  void networkAvailableCancelingConnectingSocketReopensImmediatelyWithoutSpuriousReauth() {
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    h.conn.start(); // ws0 is connecting (!connected, !opened)
    assertEquals(1, h.sockets.size());

    h.conn.networkAvailable(); // cancels ws0 and reopens immediately via reopenOnFailure
    assertTrue(h.sockets.get(0).canceled);
    assertEquals(2, h.sockets.size());
    assertEquals(0, h.reauthArgs.size(), "canceling a connecting socket on network switch must not rotate the token");
    h.conn.stop();
  }
}

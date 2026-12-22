package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.shared.Json;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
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
 * generation guards, immediate reopen on {@link Connection#networkAvailable()}, probes of a quiet
 * socket, and requests that wait for the socket to open.
 */
class ConnectionRecoveryTest {
  private static final String PING = "{\"type\":\"ping\"}";

  static final class FakeSocket implements WebSocket {
    final Request req;
    final WebSocketListener listener;
    /** Every frame sent on it. */
    final List<String> sent = new CopyOnWriteArrayList<>();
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

    void message(String text) {
      listener.onMessage(this, text);
    }

    /** What OkHttp reports when the call timeout ends a handshake. */
    void timeOut() {
      listener.onFailure(this, new InterruptedIOException("timeout"), null);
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

    /** Run by {@link #send} before it takes the frame: a test holds a send there. */
    volatile Runnable beforeSend;

    @Override
    public boolean send(String text) {
      Runnable hold = beforeSend;
      if (hold != null) hold.run();
      sent.add(text);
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

  /** A started connection on fake sockets, kept in {@code sockets}, for tests that drive one. */
  static Connection fakeConnection(List<FakeSocket> sockets) {
    Connection c = new Connection("http://localhost", "v1", "m", () -> "t", failed -> new CompletableFuture<>());
    c.socketFactory =
        (req, listener) -> {
          FakeSocket s = new FakeSocket(req, listener);
          sockets.add(s);
          return s;
        };
    c.start();
    return c;
  }

  /** The code and message {@code request} failed with, within a second. */
  private static String failureOf(CompletableFuture<?> request) {
    Throwable cause = assertThrows(ExecutionException.class, () -> request.get(1, TimeUnit.SECONDS)).getCause();
    return ((CodedException) cause).getCode() + ": " + cause.getMessage();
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

  @Test
  void aQuietOpenSocketIsPingedAndDroppedWhenNothingAnswers() throws Exception {
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    h.conn.probeTimeoutMs = 1;
    h.conn.start();
    FakeSocket s = h.sockets.get(0);
    s.open();

    h.conn.networkAvailable(); // heard from just now: left alone
    assertTrue(s.sent.isEmpty());

    h.now.addAndGet(5_000);
    s.beforeSend = () -> s.message("{\"type\":\"pong\"}"); // in time, however slow this machine is
    h.conn.networkAvailable();
    assertEquals(Collections.singletonList(PING), s.sent);
    Connection.SCHED.schedule(() -> {}, h.conn.probeTimeoutMs, TimeUnit.MILLISECONDS).get(); // after the probe's own time
    assertFalse(s.canceled, "an answered probe dropped the socket");

    h.now.addAndGet(5_000);
    s.beforeSend = null;
    h.conn.probe(); // app resume: the same check
    assertEquals(2, s.sent.size());
    h.awaitSockets(2);
    assertTrue(s.canceled, "a socket that did not answer was kept");
    assertEquals(2, h.sockets.size());
    h.conn.stop();
  }

  @Test
  void aSocketTheDeviceMayHaveSleptWithIsPinged() {
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    h.conn.start();
    FakeSocket s = h.sockets.get(0);
    s.open();

    for (int i = 0; i < 3; i++) {
      h.now.addAndGet(20_000);
      h.conn.tick(); // on time
    }
    assertTrue(s.sent.isEmpty());
    h.now.addAndGet(60_000); // a minute late: the device slept
    h.conn.tick();
    assertEquals(Collections.singletonList(PING), s.sent);
    h.conn.stop();
  }

  @Test
  void probeLeavesAFreshHandshakeAndAReauthAloneButReplacesAStuckHandshake() throws Exception {
    List<CompletableFuture<VaultController.ReauthOutcome>> waiters = new CopyOnWriteArrayList<>();
    Harness h =
        new Harness(
            f -> {
              CompletableFuture<VaultController.ReauthOutcome> p = new CompletableFuture<>();
              waiters.add(p);
              return p;
            });
    h.conn.start();
    h.conn.probe();
    assertFalse(h.sockets.get(0).canceled, "a handshake just begun was cut");

    h.now.addAndGet(5_000);
    h.conn.probe();
    assertTrue(h.sockets.get(0).canceled, "a stuck handshake was kept");
    assertEquals(2, h.sockets.size());

    h.sockets.get(1).failUpgrade(401); // a reauth begins
    h.conn.probe();
    assertEquals(2, h.sockets.size(), "a socket raced the reauth");
    waiters.get(0).complete(VaultController.ReauthOutcome.REFRESHED);
    h.awaitSockets(3);
    assertEquals(3, h.sockets.size());
    h.conn.stop();
  }

  @Test
  void aHandshakeThatRanOutOfTimeIsTriedAgainWithoutAReauth() throws Exception {
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    h.conn.start();
    h.sockets.get(0).timeOut();
    h.awaitSockets(2);
    assertEquals(2, h.sockets.size());
    assertTrue(h.reauthArgs.isEmpty(), "a slow network was taken for a bad token");
    h.conn.stop();
  }

  @Test
  void aRequestWaitsForTheSocketOnlyWhenAskedTo() throws Exception {
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    h.conn.start(); // connecting
    assertEquals("CONNECTION_CLOSED: WebSocket not connected", failureOf(h.conn.request("r", Json.obj("type", "q")).send()));

    CompletableFuture<Map<String, Object>> waited = h.conn.request("r", Json.obj("type", "q")).waitForOpen().send();
    CompletableFuture<Map<String, Object>> dropped =
        h.conn.request("r", Json.obj("type", "q")).waitForOpen().cancelWith("c").send();
    dropped.cancel(false);
    FakeSocket s = h.sockets.get(0);
    s.open();
    assertEquals(1, s.sent.size(), "a request cancelled while it waited went out");
    Object id = Json.parseObject(s.sent.get(0)).get("id");
    s.message(Json.canonical(Json.obj("type", "r", "id", id)));
    assertEquals(id, waited.get(1, TimeUnit.SECONDS).get("id"));
    h.conn.stop();
  }

  @Test
  void aCancelThatRacesItsRequestOutFollowsIt() throws Exception {
    // A cancel ahead of its request names an id the gateway does not know yet, and the request then runs to the end.
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    h.conn.start();
    FakeSocket s = h.sockets.get(0);
    CountDownLatch inSend = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    s.beforeSend =
        () -> {
          s.beforeSend = null;
          inSend.countDown();
          try {
            release.await();
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
        };
    CompletableFuture<Map<String, Object>> turn =
        h.conn.request("r", Json.obj("type", "q")).waitForOpen().cancelWith("c").send();
    Thread opener = new Thread(s::open); // the request goes out on the thread that opens the socket
    opener.start();
    assertTrue(inSend.await(1, TimeUnit.SECONDS));

    Thread canceller = new Thread(() -> turn.cancel(false));
    canceller.start();
    while (canceller.isAlive() && canceller.getState() != Thread.State.BLOCKED) Thread.yield(); // waits out the send, or sent first
    release.countDown();
    opener.join(1_000);
    canceller.join(1_000);

    List<Object> types = new ArrayList<>();
    for (String frame : s.sent) types.add(Json.parseObject(frame).get("type"));
    assertEquals(Arrays.asList("q", "c"), types);
    h.conn.stop();
  }

  @Test
  void aWaitingRequestEndsAfterItsWaitAtAHaltAndAtAStop() throws Exception {
    CompletableFuture<VaultController.ReauthOutcome> reauth = new CompletableFuture<>();
    Harness h = new Harness(f -> reauth);
    h.conn.start();
    assertEquals("CONNECTION_CLOSED: WebSocket not connected", failureOf(h.conn.request("r", Json.obj()).waitForOpen(50).send()));

    CompletableFuture<Map<String, Object>> halted = h.conn.request("r", Json.obj()).waitForOpen(60_000).send();
    h.sockets.get(0).failUpgrade(401); // a socket that fails takes no waiting request with it
    assertFalse(halted.isDone());
    reauth.complete(VaultController.ReauthOutcome.REJECTED);
    assertEquals("CONNECTION_CLOSED: WebSocket halted: reauth rejected", failureOf(halted));

    // A request wakes the halted connection, and a stop ends its wait.
    CompletableFuture<Map<String, Object>> stopped = h.conn.request("r", Json.obj()).waitForOpen(60_000).send();
    assertEquals(2, h.sockets.size());
    h.conn.stop();
    assertEquals("CONNECTION_CLOSED: WebSocket closed: client stop", failureOf(stopped));
    assertEquals("CONNECTION_CLOSED: WebSocket not connected", failureOf(h.conn.request("r", Json.obj()).waitForOpen().send()));
  }

  /**
   * A started connection whose every upgrade is refused though every reauth succeeds (a proxy refusing WebSockets),
   * six times over: its streak is past the cap. Requests that wait for the socket probe it meanwhile, which must not
   * start the count over.
   */
  private static Harness pastTheReauthCap() {
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    h.conn.start();
    for (int i = 0; i < 6; i++) {
      h.conn.probe(); // a handshake is under way: left alone
      h.sockets.get(i).failUpgrade(401);
      h.conn.probe(); // the next try waits: made at once
    }
    assertEquals(6, h.sockets.size(), "a probe started the count over");
    return h;
  }

  @Test
  void pastTheReauthCapARequestNeitherReopensNorReauthsButTheNetworkComingBackDoes() throws Exception {
    Harness h = pastTheReauthCap();
    for (int i = 6; i < 8; i++) {
      h.awaitSockets(i + 1);
      h.sockets.get(i).failUpgrade(401);
    }
    assertTrue(h.conn.reconnectTask.getDelay(TimeUnit.MILLISECONDS) > 500, "a refreshed token still reset the backoff");

    h.conn.probe(); // app resume, and every request that waits for the socket
    assertEquals("CONNECTION_CLOSED: WebSocket not connected", failureOf(h.conn.request("r", Json.obj()).waitForOpen(50).send()));
    assertEquals(8, h.sockets.size(), "a request restarted the loop the cap ended");
    assertEquals(8, h.reauthArgs.size());

    h.conn.networkAvailable(); // an OS signal starts over: at once, with the first wait again, and probes count
    assertEquals(9, h.sockets.size());
    h.sockets.get(8).timeOut();
    assertTrue(h.conn.reconnectTask.getDelay(TimeUnit.MILLISECONDS) <= 312);
    h.conn.probe();
    assertEquals(10, h.sockets.size());
    h.conn.stop();
  }

  @Test
  void aSocketThatOpensEndsTheReauthStreak() throws Exception {
    Harness h = pastTheReauthCap();
    h.awaitSockets(7);
    h.sockets.get(6).open();
    h.sockets.get(6).closeFromServer(1008, "expired");

    h.conn.probe();
    assertEquals(8, h.sockets.size());
    h.conn.stop();
  }

  @Test
  void aStartAfterAStopForgetsTheReauthStreakAndTheBackoff() {
    Harness h = pastTheReauthCap();
    h.conn.stop();
    h.conn.start();
    h.sockets.get(6).timeOut();

    assertTrue(h.conn.reconnectTask.getDelay(TimeUnit.MILLISECONDS) <= 312, "not the first wait");
    h.conn.probe();
    assertEquals(8, h.sockets.size());
    h.conn.stop();
  }

  @Test
  void aFrameFromASocketNoLongerInUseReachesNoHandler() {
    Harness h = new Harness(f -> CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED));
    h.conn.start();
    FakeSocket s = h.sockets.get(0);
    s.open();
    AtomicInteger heard = new AtomicInteger();
    h.conn.on("x", m -> heard.incrementAndGet());
    s.message("{\"type\":\"x\"}");
    h.conn.stop();
    s.message("{\"type\":\"x\"}"); // late, from the socket stop() let go of
    assertEquals(1, heard.get());
  }
}

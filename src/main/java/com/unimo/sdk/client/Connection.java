package com.unimo.sdk.client;

import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Json;
import java.io.InterruptedIOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;

/**
 * Port of {@code sdk/ts/src_ts/client/Connection.ts} — a long-lived authenticated WebSocket per
 * vault, over OkHttp. The gateway pushes {@code vault:event} frames (blob put / trash / restore /
 * head change / presence / member revoked / invite claimed / subscription changed). Credentials
 * and the API version ride the URL query (the upgrade can't set headers): {@code
 * wss://host/api/ws?token=&vid=&mid=&api=}.
 *
 * <p>Recovery is layered. A dropped or dead connection retries on exponential backoff (250ms →
 * 30s cap, with jitter — matching the TS original), and client pings make silent network loss
 * detectable: OkHttp's {@code pingInterval} fails the socket when pongs stop arriving, so a
 * half-open connection (gateway restart, NAT timeout, Doze suspension) can't linger as
 * {@code connected=true}. The app can accelerate recovery with OS events via {@link
 * #networkLost()} (kill the transport now instead of waiting for the pong timeout), {@link
 * #networkAvailable()} (reconnect now) and {@link #probe()} (app resume, user action) — all
 * idempotent; an open socket they find quiet gets a {@code ping} it must answer within 4s, as does
 * one the device may have slept with. Each connect attempt is bounded by a call timeout (covers DNS,
 * which {@code connectTimeout} does not), so a hung attempt can never pin the connection; one that
 * runs out retries on backoff, with no reauth. Auth failures recover on their own: the gateway
 * rejects an expired-token upgrade with HTTP 401 (delivered to {@link Listener#onFailure}), a
 * close before open of any code, or a {@code 1008} wiring-fault close; all trigger a single-flight
 * reauth via {@link VaultController#reauth()}. On success the connection reopens with the fresh token
 * (streak-capped so a token the gateway keeps rejecting can't loop unthrottled), a transient
 * failure keeps backing off, and a definitive rejection (404/401/403) halts the chain.
 *
 * <p>The token: the gateway checks it only when the socket opens, and it lasts 2 hours whether used
 * or not, so an open socket outlives its token. The connection therefore has it refreshed once it
 * is 90 minutes old (see {@link #isTokenDue}). Without that the first HTTP request after 2 hours
 * meets a 401: the SDK's own requests recover from one, requests the app sends with the token do not.
 */
public final class Connection {
  public interface Handler {
    void onMessage(Map<String, Object> msg);
  }

  /** Consecutive reauth→reopen cycles without a successful open before halting — the guard
   *  against a fresh token the gateway keeps rejecting (clock skew) looping unthrottled. */
  private static final int REAUTH_STREAK_CAP = 5;
  private static final long RECONNECT_INITIAL_MS = 250;
  private static final long RECONNECT_CAP_MS = 30_000;
  /** A socket open at least this long counts as "stable" — its close resets the backoff counter. */
  private static final long RECONNECT_STABLE_MS = 30_000;
  /** How long a token is used on an open socket before it is refreshed: well inside the gateway's 2 hours. */
  private static final long TOKEN_REFRESH_MS = TimeUnit.MINUTES.toMillis(90);
  /** Backoff before retrying a rejected proactive refresh on an open socket (avoids both 20s spin and waiting past the 2h expiry). */
  private static final long TOKEN_REJECTED_RETRY_MS = TimeUnit.MINUTES.toMillis(5);
  /** How often an open socket's token is looked at: as often as the socket is pinged. */
  private static final long TOKEN_CHECK_MS = 20_000;
  /** A gap this long between those checks means the device slept: the socket may be half-open. */
  private static final long SLEEP_JUMP_MS = 2 * TOKEN_CHECK_MS;
  /** Silence on an open socket, or age of a connecting one, before {@link #probe()} acts on it. */
  private static final long PROBE_QUIET_MS = 5_000;
  private static final long DEFAULT_WAIT_FOR_OPEN_MS = 3_000;
  private static final String NOT_CONNECTED = "WebSocket not connected";
  /** Answered with a {@code pong} frame by the gateway. */
  private static final String PING = "{\"type\":\"ping\"}";
  /** Backs the {@link WsRequest} per-request timeouts, the reconnect schedule and the probes. One thread:
   *  package-private for a test that waits its turn behind them. */
  static final ScheduledExecutorService SCHED =
      Executors.newScheduledThreadPool(
          1,
          r -> {
            Thread t = new Thread(r, "unimo-ws-reconnect");
            t.setDaemon(true);
            return t;
          });
  /** callTimeout bounds each upgrade attempt end-to-end — including DNS, which connectTimeout
   *  does not cover — and stops applying once the socket is established. pingInterval detects
   *  silent network loss: OkHttp fails the socket when pongs stop arriving, which is the only
   *  way to notice a half-open connection (gateway restart, NAT timeout) without an OS event.
   *  The gateway (Bun, {@code sendPings} on) also pings; both directions coexist per RFC 6455. */
  private static final OkHttpClient CLIENT =
      new OkHttpClient.Builder()
          .callTimeout(15, TimeUnit.SECONDS)
          .pingInterval(20, TimeUnit.SECONDS)
          .readTimeout(0, TimeUnit.SECONDS)
          .build();

  private final String wsBase;
  private final String vaultId;
  private final String memberId;
  private final Supplier<String> tokenFn;
  private final Function<String, CompletableFuture<VaultController.ReauthOutcome>> reauthFn;
  private final Map<String, Set<Handler>> handlers = new ConcurrentHashMap<>();
  private final Set<Runnable> openListeners = ConcurrentHashMap.newKeySet();
  /** Requests on the wire: any close of the socket fails them. */
  private final Set<CompletableFuture<Map<String, Object>>> pending = ConcurrentHashMap.newKeySet();
  /** Requests waiting for a socket ({@link WsRequest#waitForOpen}): they outlive a failed try, and
   *  end at a stop or a halt. */
  private final Set<CompletableFuture<Map<String, Object>>> waiting = ConcurrentHashMap.newKeySet();

  /** Package-private test seams. */
  BiFunction<Request, WebSocketListener, WebSocket> socketFactory = CLIENT::newWebSocket;
  LongSupplier clock = System::currentTimeMillis;
  /** How long a probed socket has to answer before it is taken for dead. */
  long probeTimeoutMs = 4_000;

  private volatile WebSocket ws;
  private volatile boolean connected;
  private volatile boolean stopped = true;
  private boolean halted;
  private volatile int generation;
  /** One-shot, armed by {@link #networkAvailable()} before it cancels a half-dead socket: that
   *  socket's terminal callback reopens once. Consumed unconditionally, so a failed reopen cannot
   *  loop without a fresh external event. */
  private volatile boolean reopenOnFailure;
  /** Consecutive REFRESHED-reauth reopens with no intervening onOpen; see {@link #REAUTH_STREAK_CAP}. */
  private volatile int reauthStreak;
  /** Backoff attempt counter — guarded by {@code this} (scheduleReconnect's lock). */
  private int reconnectAttempt;
  ScheduledFuture<?> reconnectTask;
  /** When the token in use was issued, as far as this connection knows: at start (right after the
   *  login) and at each refresh it asked for. Wall-clock, so time spent suspended counts. */
  private volatile long tokenSinceMs;
  private ScheduledFuture<?> tokenCheck;
  /** When the previous token check ran, by the wall clock. */
  private volatile long lastTickMs;
  /** When the current socket was created, opened or last heard from. */
  private volatile long quietSinceMs;
  /** The open socket's unanswered probe, if any: any frame clears it. */
  private volatile Object pendingProbe;

  public Connection(String serviceUrl, VaultController vault) {
    this(serviceUrl, vault.getId(), vault.getMemberId(), vault::getAuthToken, vault::reauth);
  }

  Connection(
      String serviceUrl,
      String vaultId,
      String memberId,
      Supplier<String> tokenFn,
      Function<String, CompletableFuture<VaultController.ReauthOutcome>> reauthFn) {
    this.wsBase = serviceUrl.replaceAll("/+$", "").replaceFirst("^http", "ws"); // http(s) -> ws(s)
    this.vaultId = vaultId;
    this.memberId = memberId;
    this.tokenFn = tokenFn;
    this.reauthFn = reauthFn;
  }

  public synchronized void start() {
    stopped = false;
    reauthStreak = 0; // fresh start = fresh intent
    reconnectAttempt = 0;
    tokenSinceMs = lastTickMs = clock.getAsLong();
    if (tokenCheck != null) tokenCheck.cancel(false);
    tokenCheck = SCHED.scheduleWithFixedDelay(this::tick, TOKEN_CHECK_MS, TOKEN_CHECK_MS, TimeUnit.MILLISECONDS);
    open();
  }

  /** Record that the vault minted a fresh token outside this connection's own timer (e.g. an HTTP
   *  401 refresh): pushes out the next proactive refresh, and wakes a connection halted on a prior
   *  rejected reauth. */
  void noteTokenRefreshed() {
    boolean wake;
    synchronized (this) {
      tokenSinceMs = clock.getAsLong();
      wake = halted;
    }
    if (wake) networkAvailable();
  }

  public void stop() {
    WebSocket w;
    synchronized (this) {
      stopped = true;
      generation++; // any in-flight reauth must not reopen on the restarted connection
      if (reconnectTask != null) {
        reconnectTask.cancel(false);
        reconnectTask = null;
      }
      if (tokenCheck != null) {
        tokenCheck.cancel(false);
        tokenCheck = null;
      }
      w = this.ws;
      this.ws = null;
      connected = false;
      pendingProbe = null;
    }
    if (w != null) w.close(1000, "client stop");
    fail(pending, "WebSocket closed: client stop");
    fail(waiting, "WebSocket closed: client stop");
  }

  /**
   * OS-event entry point: the network just died (Android {@code NetworkCallback.onLost}). Cancels
   * the socket immediately — without pings, OkHttp never notices a silent network loss on its own,
   * so this is what turns an OS signal into the normal failure path (pending requests rejected,
   * state cleared). The connection then stays down until {@link #networkAvailable()}.
   */
  public void networkLost() {
    WebSocket w = this.ws;
    if (w != null) w.cancel();
  }

  /**
   * OS-event entry point: connectivity is back (Android {@code onAvailable} /
   * {@code onCapabilitiesChanged(VALIDATED)}). Reconnects now, with the backoff reset: opens
   * directly when nothing is live, or cancels a connecting socket (it may be stuck on the old
   * network) and arms a one-shot reopen from its failure callback. An open socket quiet for 5s is
   * probed instead: a half-open one fails within 4s. Idempotent, so calling it eagerly and
   * repeatedly is safe.
   */
  public void networkAvailable() {
    reconnectNow(true);
  }

  /** {@link #networkAvailable()}'s work; {@code freshIntent} (an OS signal) also starts the reauth streak over. */
  private void reconnectNow(boolean freshIntent) {
    WebSocket toCancel = null;
    synchronized (this) {
      if (stopped) return;
      if (!connected) {
        if (freshIntent) reauthStreak = 0;
        reconnectAttempt = 0;
        if (reconnectTask != null) { // pending reconnect is superseded by an immediate open
          reconnectTask.cancel(false);
          reconnectTask = null;
        }
        WebSocket w = this.ws;
        if (w == null) {
          open();
        } else {
          reopenOnFailure = true; // consumed (once) by the cancelled socket's terminal callback
          toCancel = w;
        }
      }
    }
    if (toCancel != null) toCancel.cancel();
    else if (connected && clock.getAsLong() - quietSinceMs >= PROBE_QUIET_MS) armProbe();
  }

  /**
   * App resume or user intent: makes sure the socket is live without aborting a handshake younger
   * than 5s or a reauth in flight — those only have their backoff reset, so that if they fail the
   * next try comes soon. Otherwise as {@link #networkAvailable()}: a quiet open socket is probed, a
   * stuck connecting one replaced, a backoff-sleeping or halted connection woken. Unlike it, this
   * never starts the reauth streak over, and does nothing once the streak is past its cap: requests
   * sent often enough would otherwise keep alive the loop the cap ends, and every device of the
   * vault shares the gateway's reauth budget. Idempotent.
   */
  public void probe() {
    synchronized (this) {
      if (stopped || reauthStreak > REAUTH_STREAK_CAP) return;
      boolean underWay =
          ws != null
              ? !connected && clock.getAsLong() - quietSinceMs < PROBE_QUIET_MS
              : (reconnectTask == null || reconnectTask.isDone()) && !halted; // a reauth in flight
      if (underWay) {
        reconnectAttempt = 0;
        return;
      }
    }
    reconnectNow(false);
  }

  /** Register a handler for a server message {@code type}; returns an unsubscribe handle. */
  public ReactiveValue.Subscription on(String type, Handler handler) {
    handlers.computeIfAbsent(type, k -> ConcurrentHashMap.newKeySet()).add(handler);
    return () -> {
      Set<Handler> set = handlers.get(type);
      if (set != null) set.remove(handler);
    };
  }

  /**
   * Run {@code listener} on every successful open — the first and each reconnect — on an OkHttp
   * thread. {@code vault:event} frames are live-only, so anything that happened while the socket
   * was down is only recoverable here (see {@link Tasker#hookVault}). Returns an unsubscribe handle.
   */
  public ReactiveValue.Subscription onOpen(Runnable listener) {
    openListeners.add(listener);
    return () -> openListeners.remove(listener);
  }

  public boolean send(Map<String, Object> msg) {
    WebSocket w = this.ws;
    return w != null && connected && w.send(Json.canonical(msg));
  }

  public boolean isOpen() {
    return connected;
  }

  /**
   * Starts an id-correlated request/response exchange (the gateway echoes the client-generated
   * {@code id} on every reply frame). {@code msg} is sent with a fresh id; the returned builder's
   * {@link WsRequest#send()} future completes with the first {@code terminalType} frame carrying
   * that id. A gateway {@code error} frame rejects with a {@link CodedException} (the frame's
   * {@code code}, or {@code WS_ERROR}); no reply within the timeout rejects with
   * {@code WS_TIMEOUT}; a closed socket rejects immediately (after the wait, with {@link
   * WsRequest#waitForOpen}) — and a socket close or failure mid-exchange rejects the in-flight
   * future — with {@code CONNECTION_CLOSED}. An exception
   * thrown by an {@link WsRequest#onFrame} handler rejects with {@code HANDLER_ERROR}, the
   * throw as cause.
   */
  public WsRequest request(String terminalType, Map<String, Object> msg) {
    return new WsRequest(terminalType, msg);
  }

  /** One request/response exchange over the socket — see {@link #request(String, Map)}. */
  public final class WsRequest {
    private final String terminalType;
    private final Map<String, Object> msg;
    private String intermediateType;
    private Handler intermediateHandler;
    private long timeoutMs = 20_000;
    private long waitOpenMs;
    private String cancelType;

    private WsRequest(String terminalType, Map<String, Object> msg) {
      this.terminalType = terminalType;
      this.msg = msg;
    }

    /** Also deliver non-terminal {@code type} frames carrying this request's id (e.g. the early
     *  {@code search:suggestions} frame the gateway emits before {@code search:results}) — a
     *  throw from {@code handler} rejects the {@link #send()} future with {@code HANDLER_ERROR}. */
    public WsRequest onFrame(String type, Handler handler) {
      this.intermediateType = type;
      this.intermediateHandler = handler;
      return this;
    }

    public WsRequest timeoutMs(long ms) {
      this.timeoutMs = ms;
      return this;
    }

    /** Cancelling the {@link #send()} future tells the gateway with a {@code { type, id }} frame
     *  (e.g. {@code llm:cancel}) — the port of the TS {@code AbortSignal} hook. Null → nothing is sent. */
    public WsRequest cancelWith(String type) {
      this.cancelType = type;
      return this;
    }

    /** When the socket is not open, have it {@link #probe()}d and wait up to {@code ms} for it to
     *  open before sending, instead of failing at once. A stopped connection still fails at once,
     *  and a halt ends the wait. */
    public WsRequest waitForOpen(long ms) {
      this.waitOpenMs = Math.max(0, ms);
      return this;
    }

    /** {@link #waitForOpen(long)} for 3 seconds. */
    public WsRequest waitForOpen() {
      return waitForOpen(DEFAULT_WAIT_FOR_OPEN_MS);
    }

    public CompletableFuture<Map<String, Object>> send() {
      CompletableFuture<Map<String, Object>> future = new CompletableFuture<>();
      boolean open = isOpen();
      if (!open && (waitOpenMs <= 0 || stopped)) {
        future.completeExceptionally(new CodedException(NOT_CONNECTED, "CONNECTION_CLOSED"));
        return future;
      }
      String id = UUID.randomUUID().toString();

      // Register before sending so a fast reply can't slip past the handlers.
      ReactiveValue.Subscription terminal =
          on(terminalType, m -> {
            if (id.equals(m.get("id"))) future.complete(m);
          });
      ReactiveValue.Subscription error =
          on("error", m -> {
            if (!id.equals(m.get("id"))) return;
            Object code = m.get("code");
            future.completeExceptionally(
                new CodedException(String.valueOf(m.get("error")), code != null ? String.valueOf(code) : "WS_ERROR"));
          });
      ReactiveValue.Subscription intermediate =
          intermediateHandler == null
              ? null
              : on(intermediateType, m -> {
                if (!id.equals(m.get("id"))) return;
                try {
                  intermediateHandler.onMessage(m);
                } catch (RuntimeException e) {
                  future.completeExceptionally(
                      new CodedException("onFrame handler threw: " + e, "HANDLER_ERROR", e));
                }
              });
      // Taken once: by the send or by the end of the wait. The send holds its lock until the frame is queued, and the
      // end of the request reads `sent` under it: a cancel frame can only follow the request.
      AtomicBoolean claimed = new AtomicBoolean();
      AtomicBoolean sent = new AtomicBoolean();
      Runnable transmit =
          () -> {
            synchronized (claimed) {
              if (future.isDone() || !claimed.compareAndSet(false, true)) return;
              pending.add(future); // before the send: a close racing it fails the future either way
              waiting.remove(future);
              Map<String, Object> withId = new LinkedHashMap<>(msg);
              withId.put("id", id);
              sent.set(Connection.this.send(withId));
            }
            if (!sent.get()) future.completeExceptionally(new CodedException(NOT_CONNECTED, "CONNECTION_CLOSED"));
          };
      if (!open) waiting.add(future);
      // Armed before the request's own timer, so that it wins when both are due at once.
      ScheduledFuture<?> waitTimer =
          open
              ? null
              : SCHED.schedule(
                  () -> {
                    if (claimed.compareAndSet(false, true)) {
                      future.completeExceptionally(new CodedException(NOT_CONNECTED, "CONNECTION_CLOSED"));
                    }
                  },
                  Math.min(waitOpenMs, timeoutMs),
                  TimeUnit.MILLISECONDS);
      ReactiveValue.Subscription opened = open ? null : onOpen(transmit);
      ScheduledFuture<?> timer =
          SCHED.schedule(
              () -> future.completeExceptionally(
                  new CodedException("no " + terminalType + " within " + timeoutMs + "ms", "WS_TIMEOUT")),
              timeoutMs,
              TimeUnit.MILLISECONDS);

      future.whenComplete(
          (r, e) -> {
            boolean wasSent;
            synchronized (claimed) { // waits out a send under way
              wasSent = sent.get();
            }
            pending.remove(future);
            waiting.remove(future);
            timer.cancel(false);
            if (waitTimer != null) waitTimer.cancel(false);
            if (opened != null) opened.close();
            terminal.close();
            error.close();
            if (intermediate != null) intermediate.close();
            if (cancelType != null && future.isCancelled() && wasSent) {
              Connection.this.send(Json.obj("type", cancelType, "id", id));
            }
          });

      if (waitOpenMs > 0) probe();
      if (open || isOpen()) transmit.run(); // re-checked: it may have opened before onOpen(transmit)
      // stop() sets stopped before it fails what waits: one that ran since the check above may have missed this request
      else if (stopped) future.completeExceptionally(new CodedException(NOT_CONNECTED, "CONNECTION_CLOSED"));
      return future;
    }
  }

  /** Synchronized: with no scheduler funnel, this races start(), networkAvailable(), the OkHttp
   *  terminal callbacks, and the reauth completion — the ws null-check must be atomic with the
   *  assignment. newWebSocket never invokes callbacks synchronously, so no deadlock risk. */
  private synchronized void open() {
    if (stopped || this.ws != null) return;
    int gen = ++generation;
    halted = false;
    String token = tokenFn.get();
    if (token == null) { // pre-login; retry on backoff rather than waiting for an external event
      scheduleReconnect(false);
      return;
    }
    // token (130-hex), vid/mid (64-hex) are all URL-safe — no percent-encoding needed.
    String url =
        wsBase + "/api/ws?token=" + token + "&vid=" + vaultId + "&mid=" + memberId
            + "&" + Consts.QUERY_API_VERSION + "=" + Consts.API_VERSION;
    quietSinceMs = clock.getAsLong();
    this.ws = socketFactory.apply(new Request.Builder().url(url).build(), new Listener(gen, token));
  }

  private void dispatch(String text) {
    Map<String, Object> msg;
    try {
      Object o = Json.parse(text);
      if (!(o instanceof Map)) return;
      @SuppressWarnings("unchecked")
      Map<String, Object> m = (Map<String, Object>) o;
      msg = m;
    } catch (RuntimeException e) {
      return;
    }
    Object type = msg.get("type");
    if (!(type instanceof String)) return;
    Set<Handler> set = handlers.get(type);
    if (set == null) return;
    for (Handler h : set) {
      try {
        h.onMessage(msg);
      } catch (RuntimeException e) {
        System.err.println("[Connection] handler error for " + type + " id=" + msg.get("id") + ": " + e);
      }
    }
  }

  private synchronized void scheduleReconnect(boolean resetBackoff) {
    if (stopped || this.ws != null) return;
    if (resetBackoff) reconnectAttempt = 0;
    if (reconnectTask != null && !reconnectTask.isDone()) return;
    int attempt = reconnectAttempt++;
    double exp = Math.min(RECONNECT_INITIAL_MS * Math.pow(2, attempt), RECONNECT_CAP_MS);
    // Uniform jitter over [0.75·exp, 1.25·exp)
    long delay = (long) (exp * (0.75 + 0.5 * ThreadLocalRandom.current().nextDouble()));
    reconnectTask = SCHED.schedule(this::open, delay, TimeUnit.MILLISECONDS);
  }

  /** Whether a failed WS upgrade with this HTTP status should trigger a reauth before reconnecting.
   *  401 = expired/invalid token; 410 = manifest missing (a false 410 self-heals via reauth; a true
   *  one yields 404 → REJECTED → halt). 0/transport-error/5xx/403… don't reauth — backoff retries
   *  them. Static for testing. */
  static boolean shouldReauthAfterUpgradeFailure(int status) {
    return status == 401 || status == 410;
  }

  /**
   * Reauths (single-flight via {@link VaultController#reauth(String)}) then acts on the outcome.
   * Called from {@link Listener#onFailure} on an HTTP 401/410 upgrade rejection (the expired-token
   * case), from {@link Listener#onClosed} on a {@code 1008}/{@code 4001} close, and from any
   * close-before-open. REFRESHED reconnects promptly (backoff reset), streak-capped by
   * {@link #REAUTH_STREAK_CAP} so a fresh token the gateway keeps rejecting (clock skew) can't loop
   * unthrottled; TRANSIENT keeps backing off; a definitive rejection (404/401/403/426) or
   * revocation halts the chain. The socket's {@code gen} drops the completion if a newer socket
   * opened (via {@link #networkAvailable()} / {@link #start()}) or {@link #stop()} ran meanwhile.
   */
  private void runReauthThenReconnect(int gen, String failedToken) {
    synchronized (this) {
      if (stopped || gen != generation) return;
    }
    refreshToken(failedToken)
        .whenComplete(
            (outcome, err) -> {
              String halt = null;
              synchronized (Connection.this) {
                if (stopped || gen != generation) return;
                if (err != null || outcome == null) {
                  scheduleReconnect(false);
                  return;
                }
                switch (outcome) {
                  case REFRESHED:
                    if (++reauthStreak > REAUTH_STREAK_CAP) {
                      System.err.println(
                          "[Connection] reauth keeps succeeding but the upgrade keeps failing ("
                              + reauthStreak + "x) — reconnects throttled to backoff");
                      scheduleReconnect(false);
                      break;
                    }
                    scheduleReconnect(true); // fresh token — reconnect promptly
                    break;
                  case TRANSIENT:
                    scheduleReconnect(false); // transient failure — retry on backoff
                    break;
                  case REJECTED:
                    halted = true;
                    halt = "rejected";
                    System.err.println(
                        "[Connection] reauth rejected (404/401/403/426 — account/member problem)"
                            + " — connection halted");
                    break;
                  case REVOKED:
                    halted = true;
                    halt = "revoked";
                    System.err.println("[Connection] member revoked — connection halted");
                    break;
                }
              }
              if (halt != null) fail(waiting, "WebSocket halted: reauth " + halt);
            });
  }

  /** Has the vault refresh the token (single-flight). A fresh one resets the 90m window; a rejected
   *  proactive refresh backs off 5m; a transient failure retries at the next check. */
  private CompletableFuture<VaultController.ReauthOutcome> refreshToken(String failedToken) {
    return reauthFn
        .apply(failedToken)
        .thenApply(
            outcome -> {
              if (outcome == VaultController.ReauthOutcome.REFRESHED
                  || outcome == VaultController.ReauthOutcome.REVOKED) {
                tokenSinceMs = clock.getAsLong();
              } else if (outcome == VaultController.ReauthOutcome.REJECTED) {
                tokenSinceMs = clock.getAsLong() - TOKEN_REFRESH_MS + TOKEN_REJECTED_RETRY_MS;
              }
              return outcome;
            });
  }

  /** Every 20s while started: refreshes an old token, and probes a socket the device may have
   *  slept with (OkHttp's pings would take up to 40s more to notice). */
  void tick() {
    long now = clock.getAsLong();
    boolean slept = now - lastTickMs > SLEEP_JUMP_MS;
    lastTickMs = now;
    if (slept) armProbe();
    refreshOldToken();
  }

  void refreshOldToken() {
    if (isTokenDue(connected, clock.getAsLong() - tokenSinceMs)) refreshToken(null);
  }

  /** Pings the open socket and fails it if nothing comes back within {@link #probeTimeoutMs}. */
  private void armProbe() {
    Object token = new Object();
    WebSocket w;
    synchronized (this) {
      w = ws;
      if (pendingProbe != null || w == null || !connected) return;
      pendingProbe = token;
    }
    w.send(PING);
    SCHED.schedule(
        () -> {
          synchronized (this) {
            if (pendingProbe != token) return; // answered, or another socket opened since
            pendingProbe = null;
            if (ws != w) return;
          }
          w.cancel(); // half-open: into the reconnect path
        },
        probeTimeoutMs,
        TimeUnit.MILLISECONDS);
  }

  /** Whether a token of this age is refreshed now: only on an open socket (one that is reconnecting
   *  has its token refreshed when the upgrade is rejected). Static for unit testing. */
  static boolean isTokenDue(boolean socketOpen, long tokenAgeMs) {
    return socketOpen && tokenAgeMs >= TOKEN_REFRESH_MS;
  }

  /** Rejects these requests. For the ones on the wire: the gateway replies on the connection a
   *  request arrived on, so once that socket is gone no reply is coming. Completed futures no-op. */
  private static void fail(Set<CompletableFuture<Map<String, Object>>> requests, String message) {
    for (CompletableFuture<Map<String, Object>> f : requests) {
      f.completeExceptionally(new CodedException(message, "CONNECTION_CLOSED"));
    }
  }

  private final class Listener extends WebSocketListener {
    private final int gen;
    private final String openedToken;
    /** Wall-clock ms when onOpen fired. Per-instance so a rejected upgrade (which never opens)
     *  can't borrow a prior connection's uptime to reset backoff — the hot-loop bug. */
    private long openedAtMs;
    /** True once onOpen fired — a terminal callback before it is an upgrade that never opened. */
    private boolean opened;

    Listener(int gen, String openedToken) {
      this.gen = gen;
      this.openedToken = openedToken;
    }

    @Override
    public void onOpen(WebSocket webSocket, Response response) {
      synchronized (Connection.this) {
        if (webSocket != Connection.this.ws) return; // stale socket (replaced or stop()ed) — no-op
        connected = true;
        reopenOnFailure = false;
        reauthStreak = 0; // a real open clears the reauth-loop streak
        opened = true;
        openedAtMs = quietSinceMs = clock.getAsLong();
        pendingProbe = null;
      }
      // Backoff is reset on close (stability-gated at the close site), NOT here — resetting
      // here would let an accept-then-immediately-die cycle hot-loop at the 250ms floor.
      for (Runnable l : openListeners) {
        try {
          l.run();
        } catch (RuntimeException e) {
          System.err.println("[Connection] open listener error: " + e);
        }
      }
    }

    @Override
    public void onMessage(WebSocket webSocket, String text) {
      if (webSocket != ws) return; // replaced or stop()ed: its requests were already failed
      quietSinceMs = clock.getAsLong();
      pendingProbe = null; // any frame answers a probe
      dispatch(text);
    }

    @Override
    public void onClosing(WebSocket webSocket, int code, String reason) {
      webSocket.close(1000, null); // complete the close handshake
    }

    @Override
    public void onClosed(WebSocket webSocket, int code, String reason) {
      boolean isStopped;
      boolean wasOpened;
      long uptimeMs;
      synchronized (Connection.this) {
        if (webSocket != Connection.this.ws) return; // stale socket (replaced or stop()ed) — no-op
        reopenOnFailure = false; // a clean close disarms a pending reopen
        connected = false;
        Connection.this.ws = null;
        isStopped = stopped;
        wasOpened = opened;
        uptimeMs = clock.getAsLong() - openedAtMs;
      }
      // After connected=false: a send() racing this close either sees the flag (fails fast) or
      // its already-registered future is failed here — no request can slip through unrejected.
      fail(pending, "WebSocket closed: " + code + " " + reason);
      if (isStopped) return;
      if (code == 1008 || code == 4001) {
        // 1008 is a policy/wiring-fault close (the gateway rejects expired auth at the HTTP
        // upgrade as 401, not via 1008); 4001 is the gateway closing the socket because a manager
        // removed this member — pass null so reauth always verifies against /api/auth/reauth.
        runReauthThenReconnect(gen, code == 4001 ? null : openedToken);
        return;
      }
      if (!wasOpened) {
        // Close-before-open (port of the TS 78ccfa1 fix): an upgrade the server accepted then
        // dropped without any auth signal. Refresh the token first — expiry is the common cause —
        // then reconnect regardless of the refresh outcome.
        runReauthThenReconnect(gen, openedToken);
        return;
      }
      scheduleReconnect(uptimeMs >= RECONNECT_STABLE_MS);
    }

    @Override
    public void onFailure(WebSocket webSocket, Throwable t, Response response) {
      boolean reopen;
      boolean isStopped;
      boolean wasOpened;
      long uptimeMs;
      synchronized (Connection.this) {
        if (webSocket != Connection.this.ws) return; // stale socket — no-op
        reopen = reopenOnFailure;
        reopenOnFailure = false; // consume unconditionally: a failed reopen must not loop
        connected = false;
        Connection.this.ws = null;
        isStopped = stopped;
        wasOpened = opened;
        uptimeMs = clock.getAsLong() - openedAtMs;
      }
      fail(pending, "WebSocket failure: " + t);
      if (isStopped) return;
      if (response != null) ApiClient.noteRefusal(response);
      int status = response != null ? response.code() : 0;
      if (shouldReauthAfterUpgradeFailure(status)) {
        // Upgrade rejected: 401 = expired/invalid token; 410 = manifest missing (also revokes the
        // token). Reauth instead of looping on the stale token — this is the expired-token path.
        runReauthThenReconnect(gen, openedToken);
        return;
      }
      if (reopen) {
        // networkAvailable() cancelled a connecting/half-dead socket — reopen now without forcing
        // a redundant reauth (if the token is actually expired, the reopened upgrade gets 401).
        open();
        return;
      }
      if (!wasOpened) {
        if (response == null && t instanceof InterruptedIOException) {
          scheduleReconnect(false); // the handshake ran out of time: the network, not the token
          return;
        }
        // Failure-before-open without an auth status (transport error during upgrade): the TS
        // original reauths here too — a token rejected in a way that surfaces as a plain
        // transport failure otherwise needs a full backoff cycle before the 401 path is hit.
        runReauthThenReconnect(gen, openedToken);
        return;
      }
      scheduleReconnect(uptimeMs >= RECONNECT_STABLE_MS);
    }
  }
}

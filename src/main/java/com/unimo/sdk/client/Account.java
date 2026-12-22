package com.unimo.sdk.client;

import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.client.collections.KVContent;
import com.unimo.sdk.shared.Json;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;

/**
 * Minimal port of {@code sdk/ts/src_ts/client/Account.ts}: wraps a {@link VaultController} with a
 * {@link Tasker}, {@link Billing}, and (when {@code keepAlive}) a live {@link Connection}, exposing
 * the common surface so callers don't thread a Tasker through every call; with a live connection,
 * loaded collections stay current on their own (see {@link #onRemoteChange}). The TS reactive
 * task-list is deferred. Network awareness is the app's job: wire OS connectivity events into
 * {@link Connection#networkLost()} / {@link Connection#networkAvailable()} via {@link
 * #connection()} — see the README; that wiring is what recovers a dropped socket. {@link
 * #onRevoked} tells the app when the gateway no longer accepts this device.
 */
public final class Account {
  private volatile boolean destroyed;
  private final String serviceUrl;
  private final VaultController vault;
  private final Tasker tasker;
  private final Billing billing;
  private final Connection connection; // null when keepAlive=false
  private final Search search; // null when keepAlive=false
  private final LLM llm; // null when keepAlive=false
  private volatile Runnable onRevokedCallback;
  private volatile Runnable onTokenRefreshedCallback;

  public Account(String serviceUrl, VaultController vault, boolean keepAlive) {
    this.serviceUrl = serviceUrl;
    this.vault = vault;
    this.billing = new Billing(serviceUrl, vault);
    if (keepAlive) {
      this.connection = new Connection(serviceUrl, vault);
      this.tasker = new Tasker(serviceUrl, connection);
      this.tasker.hookVault(vault); // before start(): the first open's catch-up must see the hook
      this.tasker.onStorageFull = this::readMeter;
      this.connection.on("vault:event", this::planChanged);
      // Frames are live-only: a plan change pushed while the socket was down is caught up at each open.
      this.connection.onOpen(this::catchUpWithPlan);
      this.search = new Search(this.connection);
      this.llm = new LLM(this.connection);
    } else {
      this.connection = null;
      this.tasker = new Tasker(serviceUrl);
      this.search = null;
      this.llm = null;
    }
    // Always stop the live socket on revocation even if the caller never registered an onRevoked
    // callback, and wire token-refresh recovery before start() opens the socket.
    vault.onRevoked =
        () -> {
          if (this.connection != null) this.connection.stop();
          Runnable cb = onRevokedCallback;
          if (cb != null && !destroyed) cb.run(); // a reauth that answers after destroy() is nobody's
        };
    vault.onTokenRefreshed =
        () -> {
          if (this.connection != null) this.connection.noteTokenRefreshed();
          flushFailedCollections();
          Runnable cb = onTokenRefreshedCallback;
          if (cb != null && !destroyed) cb.run(); // destroy() may have come while it flushed
        };
    if (this.connection != null) this.connection.start();
  }

  /** Called once, from an SDK thread, when the gateway no longer accepts this device because a
   *  manager removed it (a reauth answered {@code NOT_A_MEMBER}); the live connection is stopped
   *  first. The host should drop the session and wipe the account's local data. */
  public void onRevoked(Runnable callback) {
    this.onRevokedCallback = callback;
  }

  /** Called, from an SDK thread, each time the gateway issues this session a new token: what the app
   *  sends with {@code vault().getAuthToken()} must take the new one from then on. */
  public void onTokenRefreshed(Runnable callback) {
    this.onTokenRefreshedCallback = callback;
  }

  /** Called, from an SDK thread, when a reauth is definitively refused (401/403/404/426, or 2xx
   *  without a usable token — e.g. clock skew, deleted account, version skew). */
  public void onAuthRejected(Consumer<CodedException> callback) {
    vault.onAuthRejected = untilDestroyed(callback);
  }

  /** Have the gateway issue a new token, for requests made outside the SDK with {@code authedHeaders}. */
  public CompletableFuture<Boolean> refreshToken() {
    return vault.handleAuthError();
  }

  /** Like {@link #refreshToken()}, skipping {@code /api/auth/reauth} when another caller has
   *  already rotated past {@code failedToken}. */
  public CompletableFuture<Boolean> refreshToken(String failedToken) {
    return vault.handleAuthError(failedToken);
  }

  /** Called, from an SDK thread, when the gateway is caught handing out what no member wrote: {@code
   *  MANIFEST_UNTRUSTED} (a manifest no manager signed) or {@code COLLECTION_ROLLBACK} (a collection older than
   *  the one this device holds). What was asked for fails with the same error. It may run inside the pull that
   *  caught it, under the collection's lock: it must not block. */
  public void onUntrusted(Consumer<CodedException> callback) {
    vault.onUntrusted = untilDestroyed(callback);
  }

  /** {@code callback}, silent from {@link #destroy} on: a reauth or pull that answers after it is nobody's. */
  private Consumer<CodedException> untilDestroyed(Consumer<CodedException> callback) {
    return callback == null ? null : e -> {
      if (!destroyed) callback.accept(e);
    };
  }

  public VaultController vault() {
    return vault;
  }

  public Tasker tasker() {
    return tasker;
  }

  public Billing billing() {
    return billing;
  }

  /**
   * The plan, its limits and what is used of them, as the gateway last told it: at login, at each
   * token refresh, each time the connection opens, on a plan change, and whenever {@link
   * #refreshQuota} is called. Null until the gateway has sent one. It is the gateway's JSON as it came (the {@code Quota} type in ts-sdk
   * {@code Billing.ts}): {@code storage}, {@code usage} and {@code asOf}, and on a server with billing
   * {@code plan}, {@code limits} and, while the account waits for a free seat, {@code waiting} (its
   * place in the line). Listeners run on an SDK thread.
   */
  public ReactiveValue<Map<String, Object>> quota() {
    return vault.quota;
  }

  /**
   * Read the meter now into {@link #quota} (after a refused request, or before showing it). Does
   * nothing without an open connection: {@link #quota} keeps what it had.
   */
  public CompletableFuture<Void> refreshQuota() {
    if (connection == null || !connection.isOpen()) return CompletableFuture.completedFuture(null);
    return connection.request("quota:status", Json.obj("type", "quota:request")).send().thenAccept(vault::takeQuota);
  }

  /** {@link #refreshQuota} for the SDK's own triggers, which nobody awaits: a failure is logged. */
  private void readMeter() {
    refreshQuota()
        .exceptionally(
            e -> {
              System.err.println("[Account] quota refresh failed: " + e);
              return null;
            });
  }

  /** {@code vault:event} handler for a plan change. Package-private for tests. */
  void planChanged(Map<String, Object> msg) {
    if ("subscription_changed".equals(msg.get("kind"))) catchUpWithPlan();
  }

  /** The plan may have changed, and the new one may have the room the old one had not: read the
   *  meter, and what a save was refused goes up now. */
  private void catchUpWithPlan() {
    readMeter();
    for (CollectionController c : vault.listCollections()) {
      c.flush()
          .exceptionally(
              e -> {
                System.err.println("[Account] save on catching up with the plan failed: " + e);
                return null;
              });
    }
  }

  /** Retry collections whose last save failed (e.g. a non-transient 401 while reauth was rejected
   *  or a transient failure waiting on backoff) now that a fresh token has been minted. */
  private void flushFailedCollections() {
    for (CollectionController c : vault.listCollections()) {
      if (!c.hasFailedSave()) continue;
      c.flush()
          .exceptionally(
              e -> {
                System.err.println("[Account] save after token refresh failed: " + e);
                return null;
              });
    }
  }

  /** Live WebSocket (or null when keepAlive=false). */
  public Connection connection() {
    return connection;
  }

  /** WebSocket search over the live connection (or null when keepAlive=false). */
  public Search search() {
    return search;
  }

  /** Streamed model turns over the live connection (or null when keepAlive=false) — see {@link LLM}. */
  public LLM llm() {
    return llm;
  }

  public boolean isManagerMember() {
    return vault.isManagerMember();
  }

  public String getServiceUrl() {
    return serviceUrl;
  }

  // ── storage ──
  /** {@code fileId}: 64 lowercase hex, the only ids the gateway takes; another fails unsent ({@code INVALID_FILE_ID}). */
  public CompletableFuture<Tasker.UploadResult> upload(String fileId, byte[] data, byte[] encKey, Integer expectedVersion) {
    return tasker.upload(vault, fileId, data, encKey, expectedVersion);
  }

  public CompletableFuture<Tasker.DownloadResult> download(String fileId, byte[] encKey) {
    return tasker.download(vault, fileId, encKey);
  }

  /** Soft-delete a file; see {@link Tasker#delete}. */
  public CompletableFuture<Tasker.DeleteResult> delete(String fileId) {
    return tasker.delete(vault, fileId);
  }

  // ── collections ──
  public List<CollectionController> listCollections() {
    return vault.listCollections();
  }

  public CompletableFuture<KVContent> createNewCollection(String name, String type) {
    if (destroyed) return destroyed();
    return vault.createCollection(name, type, tasker);
  }

  public CompletableFuture<KVContent> getCollection(String name) {
    if (destroyed) return destroyed();
    return vault.getCollectionByName(tasker, name);
  }

  /** After {@link #destroy}: nothing is read or written through this account any more. */
  private static <T> CompletableFuture<T> destroyed() {
    CompletableFuture<T> refused = new CompletableFuture<>();
    refused.completeExceptionally(new CodedException("Account destroyed", "DESTROYED"));
    return refused;
  }

  // ── members + invites ──
  public CompletableFuture<Map<String, Object>> addMemberWithSeed(byte[] seed, String name, String role, String note) {
    return vault.addMemberWithSeed(seed, name, role, note);
  }

  public CompletableFuture<Boolean> removeMember(String memberId) {
    return vault.removeMember(memberId);
  }

  public CompletableFuture<VaultController.InviteCreated> createInvite(String role, Integer ttlSeconds) {
    return vault.createInvite(role, ttlSeconds);
  }

  public CompletableFuture<Map<String, Object>> finalizeInvite(String inviteId) {
    return vault.finalizeInvite(inviteId);
  }

  /**
   * Run {@code listener} (on an SDK thread) after remote changes were merged locally — from a live
   * {@code vault:event} push or the catch-up after every WebSocket reconnect. It receives the
   * collection's name for a loaded collection's content (collections are watched once loaded via
   * {@link #getCollection}), or null for the manifest (members, collections list — a collection
   * another device just created shows up here). Never fires when keepAlive=false. For the manifest
   * it runs inside the vault's update, so it must hand off anything that waits for a member,
   * invite or collection-list change of this account.
   */
  public ReactiveValue.Subscription onRemoteChange(Consumer<String> listener) {
    return tasker.onRemoteChange(
        colId -> {
          if (colId == null) {
            listener.accept(null);
            return;
          }
          for (CollectionController c : vault.listCollections()) {
            if (colId.equals(c.getId())) {
              listener.accept(c.getName());
              return;
            }
          }
        });
  }

  /** Subscribe to live {@code vault:event} frames (no-op when keepAlive=false). */
  public ReactiveValue.Subscription onVaultEvent(Connection.Handler handler) {
    return connection != null ? connection.on("vault:event", handler) : () -> {};
  }

  /**
   * Logout: the socket closes, every collection handed out is disposed (a save still queued for one
   * never uploads, and a later one fails as {@code DISPOSED}), and this account gives out no more.
   * Its vault ends with it: a request of that vault still on its way fails at once, as on a lost
   * connection, so nobody waiting for one waits out its timeout, and one made later fails the same
   * way, unsent. The gateway is told to forget the session's token. From here on the account calls none
   * of its callbacks or remote-change listeners (one an SDK thread is calling already may still run).
   * Log in again for a vault that works. Flush what must be kept before calling this.
   */
  public void destroy() {
    destroyed = true;
    tasker.destroy();
    if (connection != null) connection.stop();
    vault.disposeCollections();
    ApiClient.cancelCalls(vault);
    vault.wipeSealKey();
    logout(); // last: whatever it meets, the rest is done
  }

  /** Best effort: a token the gateway was not told to forget lapses by itself within two hours. Not
   *  the vault's call (owner null), so {@link ApiClient#cancelCalls} leaves it to finish. */
  private void logout() {
    String token = vault.getAuthToken();
    if (token == null) return; // an offline session has none
    String url = serviceUrl.replaceAll("/+$", "") + "/api/auth/logout";
    try {
      ApiClient.authRequest("POST", url, token, null, vault.authedHeaders(), null)
          .whenComplete(
              (r, e) -> {
                if (e != null) System.err.println("[Account] logout failed: " + e);
                else if (r.status != 200) System.err.println("[Account] logout refused: HTTP " + r.status);
              });
    } catch (RuntimeException e) { // a token no header can carry (the gateway issued it): nothing was sent
      System.err.println("[Account] logout failed: " + e);
    }
  }
}

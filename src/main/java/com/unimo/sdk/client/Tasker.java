package com.unimo.sdk.client;

import com.unimo.sdk.crypto.AEAD;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.IntFunction;
import java.util.function.LongConsumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Port of the upload/download core of {@code sdk/ts/src_ts/client/Tasker.ts} (storage-v2).
 * The task-queue / reactive-progress control plane is deferred to later phases — this is the
 * encrypted blob transfer plus the WS watch plane ({@link #hookVault}, {@link #watchCollection}):
 *
 * <ul>
 *   <li>Single-chunk (≤ {@link Consts#CHUNK_SIZE}): AEAD-encrypt → CAS head PUT.
 *   <li>Multi-chunk: HEAD probe → chunk PUTs under the version it names, a few at a time ({@link
 *       #inTurns}) → encrypted head-blob commit naming that version.
 *   <li>Download: GET head; if {@code chunkCount>0}, decrypt the head-blob JSON, chunk GETs a few at
 *       a time, concat.
 * </ul>
 *
 * Orchestration runs on a small daemon pool and blocks on the per-call {@link CompletableFuture}s
 * (OkHttp provides the actual concurrency); each public method returns a {@link CompletableFuture}.
 */
public final class Tasker {
  private static final int MAX_CAS_RETRIES = 5;
  private static final int MAX_RESENDS = 3;
  private static final long MAX_BUSY_WAIT_MS = 5_000;
  private static final long MAX_RATE_LIMIT_WAIT_MS = 60_000;
  private static final String OCTET = "application/octet-stream";
  /** What {@link CryptoUtils#hashName} and a collection's id make, and the gateway takes: the only file, collection or
   *  chunk id that goes into a URL. Any member can write a drive node's id (a file's id) or seal a head naming chunks,
   *  and {@code ../} in one would send this device's token elsewhere. */
  private static final Pattern HEX_ID = Pattern.compile("[0-9a-f]{64}");
  /** A watch refresh the gateway did not answer is asked again after this, doubling up to {@link #WATCH_RETRY_MAX_MS}. */
  private static final long WATCH_RETRY_BASE_MS = 2_000;
  private static final long WATCH_RETRY_MAX_MS = 60_000;
  private static final ScheduledExecutorService RETRIES =
      Executors.newSingleThreadScheduledExecutor(
          r -> {
            Thread t = new Thread(r, "unimo-tasker-retry");
            t.setDaemon(true);
            return t;
          });
  private static final ExecutorService POOL =
      Executors.newCachedThreadPool(
          r -> {
            Thread t = new Thread(r, "unimo-tasker");
            t.setDaemon(true);
            return t;
          });

  private final String endpoint;
  private final Connection connection; // null = no live watch (keepAlive=false)
  private final Map<String, VaultWatch> watches = new ConcurrentHashMap<>();
  private final Set<Consumer<String>> remoteChangeListeners = ConcurrentHashMap.newKeySet();
  /** The retry each watch waits on, one at most: dropped with the watch. Package-private for tests. */
  final Map<Watch, ScheduledFuture<?>> retries = new ConcurrentHashMap<>();
  /** Run each time the gateway refuses an upload for the plan's space: the meter has moved. Wired by {@link Account}. */
  volatile Runnable onStorageFull = () -> {};

  public Tasker(String serviceUrl) {
    this(serviceUrl, null);
  }

  /** With a live {@code connection}, {@code vault:event} frames drive the watches and every
   *  (re)open catches them up (see {@link #hookVault}). */
  public Tasker(String serviceUrl, Connection connection) {
    this.endpoint = serviceUrl.replaceAll("/+$", "");
    this.connection = connection;
    if (connection != null) {
      connection.on("vault:event", this::route);
      connection.onOpen(this::catchUp);
    }
  }

  /**
   * Refresh of one watched file: pull when the server holds a newer version than the local copy.
   * {@code knownVersion} is the version a frame announced, or null when unknown (reconnect
   * catch-up) — probe first. Completes true when remote state was merged locally.
   */
  public interface Watch {
    CompletableFuture<Boolean> refresh(Integer knownVersion);
  }

  static final class VaultWatch {
    final Watch manifest;
    final Map<String, Watch> files = new ConcurrentHashMap<>();

    VaultWatch(Watch manifest) {
      this.manifest = manifest;
    }
  }

  public static final class UploadResult {
    public final int version;
    public final String etag;
    public final long totalBytes;
    public final int chunkCount;

    public UploadResult(int version, String etag, long totalBytes, int chunkCount) {
      this.version = version;
      this.etag = etag;
      this.totalBytes = totalBytes;
      this.chunkCount = chunkCount;
    }
  }

  public static final class DownloadResult {
    public final String etag;
    public final byte[] data;
    public final int version;

    public DownloadResult(String etag, byte[] data, int version) {
      this.etag = etag;
      this.data = data;
      this.version = version;
    }
  }

  public static final class DeleteResult {
    /** Epoch ms the file entered trash; restorable until {@link #expiresAt}. */
    public final long trashedAt;
    public final long expiresAt;
    public final int retentionDays;
    /** True while the server is still moving objects to trash; restore refuses until it clears. */
    public final boolean inflight;
    public final int blobsAffected;
    public final long bytesAffected;

    DeleteResult(Map<String, Object> j) {
      this.trashedAt = ((Number) j.get("trashedAt")).longValue();
      this.expiresAt = ((Number) j.get("expiresAt")).longValue();
      this.retentionDays = ((Number) j.get("retentionDays")).intValue();
      this.inflight = Boolean.TRUE.equals(j.get("inflight"));
      this.blobsAffected = ((Number) j.get("blobsAffected")).intValue();
      this.bytesAffected = ((Number) j.get("bytesAffected")).longValue();
    }
  }

  /** Upload encrypted bytes under {@code fileId}. {@code expectedVersion} CAS-pins the current
   *  head (use {@code 0} to assert first-write): when the head is another version the upload fails
   *  with {@code VERSION_MISMATCH} and nothing is committed. {@code null}: the last writer wins. */
  public CompletableFuture<UploadResult> upload(
      VaultController v, String fileId, byte[] data, byte[] encKey, Integer expectedVersion) {
    return CompletableFuture.supplyAsync(
        () ->
            data.length <= Consts.CHUNK_SIZE
                ? singleChunkUpload(v, fileId, data, encKey, expectedVersion)
                : multiChunkUpload(v, fileId, data, encKey, expectedVersion),
        POOL);
  }

  public CompletableFuture<UploadResult> upload(VaultController v, String fileId, byte[] data, byte[] encKey) {
    return upload(v, fileId, data, encKey, null);
  }

  public CompletableFuture<DownloadResult> download(VaultController v, String fileId, byte[] encKey) {
    return download(v, fileId, Collections.singletonList(encKey));
  }

  /** With several keys, newest first: the file is opened with the first that opens it (a collection not
   *  saved since a key rotation is under an earlier one). */
  public CompletableFuture<DownloadResult> download(VaultController v, String fileId, List<byte[]> keys) {
    return CompletableFuture.supplyAsync(() -> doDownload(v, fileId, keys), POOL);
  }

  /** {@code sealed} opened with the first of {@code keys} that opens it, as {key, plain}; the last one's failure otherwise. */
  private static byte[][] openWithAny(List<byte[]> keys, byte[] sealed, byte[] aad) {
    for (int i = 0; ; i++) {
      try {
        return new byte[][] {keys.get(i), AEAD.decrypt(keys.get(i), sealed, aad)};
      } catch (CodedException wrongKey) {
        if (i == keys.size() - 1) throw wrongKey;
      }
    }
  }

  /** Current server version of {@code fileId} via a body-less HEAD ({@code 0} when it has none). */
  public CompletableFuture<Integer> probeVersion(VaultController v, String fileId) {
    return CompletableFuture.supplyAsync(() -> headProbe(v, fileId).head, POOL);
  }

  // ── WS watch plane (port of the TS Tasker hookVault / watchCollection) ──

  /**
   * Keep {@code v}'s manifest current: refetch on {@code manifest_updated} frames newer than the
   * held version, and on every (re)open. Frames are live-only, so the open-time pass — which also
   * probes every {@link #watchCollection watched collection} — is what recovers changes made
   * while the socket was down. No-op without a live connection. Idempotent.
   */
  public void hookVault(VaultController v) {
    if (connection == null) return;
    v.onAdopted = () -> announce(null);
    hook(
        v.getId(),
        known ->
            known != null && known <= v.getManifestVersion()
                ? CompletableFuture.completedFuture(false)
                : v.timeToFetchUpdate());
  }

  /** Package-private seam for tests (a VaultController needs a live login). */
  VaultWatch hook(String vaultId, Watch manifest) {
    return watches.computeIfAbsent(vaultId, id -> new VaultWatch(manifest));
  }

  /** Whether a live connection drives the watches here; without one {@link #watchCollection} does nothing. */
  public boolean isLive() {
    return connection != null;
  }

  /** Route {@code colId}'s change frames (and the reconnect catch-up) to {@code watch}, replacing
   *  any earlier watch for it. No-op without a live connection. */
  public void watchCollection(VaultController v, String colId, Watch watch) {
    if (connection == null) return;
    hookVault(v);
    Watch was = watches.get(v.getId()).files.put(colId, watch);
    if (was != watch) forget(was);
  }

  public void unwatchCollection(String vaultId, String colId) {
    VaultWatch w = watches.get(vaultId);
    if (w != null) forget(w.files.remove(colId));
  }

  /** A watch nothing routes to any more: its retry goes with it. */
  private void forget(Watch watch) {
    if (watch == null) return;
    ScheduledFuture<?> retry = retries.remove(watch);
    if (retry != null) retry.cancel(false);
  }

  /** For {@link Account#destroy}: nothing is watched or asked again from here on, and a refresh or adopted manifest
   *  still on its way tells no listener. */
  void destroy() {
    remoteChangeListeners.clear();
    watches.clear();
    for (ScheduledFuture<?> retry : retries.values()) retry.cancel(false);
    retries.clear();
  }

  private boolean isWatched(Watch watch) {
    for (VaultWatch w : watches.values()) if (w.manifest == watch || w.files.containsValue(watch)) return true;
    return false;
  }

  /** Run {@code listener} (on an SDK thread) whenever a watch merged newer remote state: with the
   *  collection's id for a watched collection's content, with null for the manifest (members, the
   *  collections list). For the manifest it runs inside the vault's update: see {@link Account#onRemoteChange}. */
  public ReactiveValue.Subscription onRemoteChange(Consumer<String> listener) {
    remoteChangeListeners.add(listener);
    return () -> remoteChangeListeners.remove(listener);
  }

  /**
   * {@code vault:event} router. The frame's {@code version} ({@code head} on head_changed /
   * blob_restored) lets a watch skip a change it already holds — e.g. this device's own upload —
   * without a request. Frames without a {@code fileId} (presence, invite_claimed, …) are ignored:
   * none of them changes the manifest, and the TS original's manifest refetch on them would fire
   * on every member connect. Package-private for tests.
   */
  void route(Map<String, Object> msg) {
    VaultWatch w = watches.get(String.valueOf(msg.get("vaultId")));
    if (w == null) return;
    Object v = msg.containsKey("version") ? msg.get("version") : msg.get("head");
    Integer known = v instanceof Number ? ((Number) v).intValue() : null;
    if ("manifest_updated".equals(msg.get("kind"))) {
      run(w.manifest, known, null);
      return;
    }
    String fileId = String.valueOf(msg.get("fileId"));
    Watch f = w.files.get(fileId);
    if (f != null) run(f, known, fileId);
  }

  /** Every (re)open: whatever changed while the socket was down produced frames nobody received. */
  void catchUp() {
    for (VaultWatch w : watches.values()) {
      run(w.manifest, null, null);
      for (Map.Entry<String, Watch> f : w.files.entrySet()) run(f.getValue(), null, f.getKey());
    }
  }

  private void run(Watch watch, Integer known, String fileId) {
    run(watch, known, fileId, 0);
  }

  private void run(Watch watch, Integer known, String fileId, int attempt) {
    CompletableFuture<Boolean> refresh;
    try {
      refresh = watch.refresh(known);
    } catch (RuntimeException e) {
      refresh = new CompletableFuture<>();
      refresh.completeExceptionally(e);
    }
    refresh.whenComplete(
        (changed, err) -> {
          if (err == null) {
            if (Boolean.TRUE.equals(changed)) announce(fileId);
            return;
          }
          if (!isWatched(watch)) return; // unwatched, or the tasker destroyed, meanwhile: nothing to ask again or report
          if (!isTransient(err)) {
            System.err.println("[Tasker] watch refresh failed: " + err);
            return;
          }
          // No frame repeats what this refresh missed. A socket that closed meanwhile catches up when it reopens.
          System.err.println("[Tasker] watch refresh failed, trying again: " + err);
          long delay = Math.min(WATCH_RETRY_BASE_MS << Math.min(attempt, 5), WATCH_RETRY_MAX_MS);
          ScheduledFuture<?> was =
              retries.put(
                  watch,
                  RETRIES.schedule(
                      () -> {
                        if (!isWatched(watch)) retries.remove(watch); // unwatched while it waited
                        else if (connection.isOpen()) run(watch, known, fileId, attempt + 1);
                      },
                      delay,
                      TimeUnit.MILLISECONDS));
          if (was != null) was.cancel(false); // one wait per watch, however many refreshes failed
        });
  }

  /** Whether a failure passes by itself: the gateway did not answer, answered 5xx, or could not renew the token
   *  just now. */
  static boolean isTransient(Throwable err) {
    Throwable t = err;
    while (t instanceof CompletionException && t.getCause() != null) t = t.getCause();
    if (t instanceof IOException) return true;
    if (!(t instanceof CodedException)) return false;
    String code = ((CodedException) t).getCode();
    return "REAUTH_TRANSIENT".equals(code) || (code != null && code.matches("HTTP_5\\d\\d"));
  }

  /** Tell the {@link #onRemoteChange} listeners that newer remote state was merged. */
  private void announce(String fileId) {
    for (Consumer<String> l : remoteChangeListeners) {
      try {
        l.accept(fileId);
      } catch (RuntimeException e) {
        System.err.println("[Tasker] remote-change listener error: " + e);
      }
    }
  }

  /** Soft-delete {@code fileId}: every version moves to trash and stays restorable until
   *  {@link DeleteResult#expiresAt}. 404 → {@code NOT_FOUND}; 409 (already trashed) → {@code TRASHED}; an id
   *  that is not 64 hex fails unsent ({@code INVALID_FILE_ID}). */
  public CompletableFuture<DeleteResult> delete(VaultController v, String fileId) {
    return CompletableFuture.completedFuture(fileId) // a refused id fails the future, as in download and upload
        .thenCompose(id -> authedSend(v, "DELETE", fileUrl(v, id), null, Collections.emptyMap()))
        .thenApply(
            r -> {
              if (r.status == 404) throw new CodedException("Not found", "NOT_FOUND");
              if (r.status == 409) throw new CodedException("File is trashed", "TRASHED");
              if (r.status == 401) throw new CodedException("Unauthorized", "UNAUTHORIZED");
              if (!r.ok()) throw new CodedException("DELETE failed: " + r.status, "DELETE_FAILED");
              return new DeleteResult(r.jsonObject());
            });
  }

  // ── upload paths ──

  /** Associated data per sealed piece (see {@link Consts#AAD_BLOB}): none passes for another. */
  private static final byte[] BLOB = Helpers.utf8(Consts.AAD_BLOB);
  private static final byte[] HEAD = Helpers.utf8(Consts.AAD_HEAD);
  private static final byte[] CHUNK = Helpers.utf8(Consts.AAD_CHUNK);

  private UploadResult singleChunkUpload(
      VaultController v, String fileId, byte[] data, byte[] encKey, Integer expectedVersion) {
    byte[] ciphertext = AEAD.encrypt(encKey, data, BLOB);
    ApiClient.ApiResponse r = commit(v, fileId, ciphertext, singleChunkCommitHeaders(expectedVersion));
    if (r.status == 201) {
      Map<String, Object> j = r.jsonObject();
      return new UploadResult(((Number) j.get("version")).intValue(), (String) j.get("etag"), data.length, 0);
    }
    if (r.status == 412) {
      // A commit with no expectedVersion can never 412 — the server skips CAS — so this only ever
      // fires on a real pinned conflict.
      Object cur;
      try {
        cur = r.jsonObject().get("currentHead");
      } catch (RuntimeException e) {
        cur = null;
      }
      throw casMismatch(expectedVersion, cur);
    }
    if (r.status == 401) throw new CodedException("Unauthorized", "UNAUTHORIZED");
    if (r.status == 402) throw storageFull();
    if (r.status == 409) throw new CodedException("File is trashed", "TRASHED");
    throw new CodedException("head PUT failed: " + r.status, "HTTP_" + r.status);
  }

  /** 402: the plan has no room for these bytes. By the status, so a gateway that still answers with
   *  its older code reads the same. */
  private CodedException storageFull() {
    onStorageFull.run();
    return new CodedException("The plan has no room for this upload", "STORAGE_FULL");
  }

  /**
   * The remote head is not the version the caller pinned (or {@code expectedVersion=0} asserted a
   * first write and the file exists). Committing over it would silently clobber the other writer,
   * so the conflict goes to the caller to pull + merge + retry (CollectionController.save branches
   * on the code).
   */
  private static CodedException casMismatch(Integer expectedVersion, Object remoteHead) {
    return new CodedException(
        "CAS VERSION_MISMATCH: expected version " + expectedVersion + ", remote head "
            + (remoteHead instanceof Number ? remoteHead : "unknown"),
        "VERSION_MISMATCH");
  }

  private UploadResult multiChunkUpload(
      VaultController v, String fileId, byte[] data, byte[] encKey, Integer expectedVersion) {
    int totalChunks = (int) ((data.length + (long) Consts.CHUNK_SIZE - 1) / Consts.CHUNK_SIZE);
    if (totalChunks > Consts.STORAGE_MAX_CHUNKS_PER_FILE) {
      throw new CodedException(
          "File exceeds " + Consts.STORAGE_MAX_CHUNKS_PER_FILE + " chunks", "TOO_MANY_CHUNKS");
    }
    for (int attempt = 0; attempt < MAX_CAS_RETRIES; attempt++) {
      // The caller's pin holds on every attempt: a head that is not the pinned version is a
      // conflict, known before a chunk is uploaded.
      Probe probe = headProbe(v, fileId);
      if (expectedVersion != null && expectedVersion.intValue() != probe.head) {
        throw casMismatch(expectedVersion, probe.head);
      }
      String[] chunkIds = new String[totalChunks];

      // No chunk is encrypted before its turn, and none is started after a refused one.
      AtomicBoolean stale = new AtomicBoolean(false);
      inTurns(
          totalChunks,
          i -> {
            int start = i * Consts.CHUNK_SIZE;
            int end = Math.min(start + Consts.CHUNK_SIZE, data.length);
            byte[] ct = AEAD.encrypt(encKey, Arrays.copyOfRange(data, start, end), CHUNK);
            // A random IV makes every sealed chunk unique, so its content name never collides with another.
            String chunkId = CryptoUtils.hashName(ct);
            chunkIds[i] = chunkId;
            String url = chunkUrl(v, fileId, probe.nextVersion, chunkId);
            return authedSend(v, "PUT", url, ct, Collections.emptyMap())
                .thenAccept(
                    r -> {
                      if (r.status == 201) return;
                      if (r.status == 409) {
                        stale.set(true);
                        return;
                      }
                      if (r.status == 401) throw new CodedException("Unauthorized", "UNAUTHORIZED");
                      if (r.status == 402) throw storageFull();
                      if (r.status == 410) throw new CodedException("File is trashed", "TRASHED");
                      throw new CodedException("chunk PUT failed: " + r.status, "HTTP_" + r.status);
                    });
          },
          stale::get);
      if (stale.get()) continue; // no commit can be issued that version any more — probe again

      // drive-core's layout: the chunk ids in order, each the SHA-384 name of its sealed bytes.
      Map<String, Object> headBlob =
          Json.obj("v", Consts.HEAD_BLOB_SCHEMA_VERSION, "size", data.length, "chunks", Arrays.asList(chunkIds));
      byte[] headCiphertext = AEAD.encrypt(encKey, Helpers.utf8(Json.canonical(headBlob)), HEAD);
      ApiClient.ApiResponse commit =
          commit(v, fileId, headCiphertext, multiChunkCommitHeaders(totalChunks, probe));
      if (commit.status == 201) {
        Map<String, Object> j = commit.jsonObject();
        return new UploadResult(((Number) j.get("version")).intValue(), (String) j.get("etag"), data.length, totalChunks);
      }
      if (commit.status == 401) throw new CodedException("Unauthorized", "UNAUTHORIZED");
      if (commit.status == 402) throw storageFull();
      if (commit.status == 409) throw new CodedException("File is trashed", "TRASHED");
      if (commit.status != 412) throw new CodedException("head commit failed: " + commit.status, "HTTP_" + commit.status);
      // 412: the head moved, or the commit would not be issued probe.nextVersion → probe again
    }
    throw new CodedException("Multi-chunk upload CAS failed after retries", "CAS_FAILED");
  }

  // ── download ──

  private DownloadResult doDownload(VaultController v, String fileId, List<byte[]> keys) {
    ApiClient.ApiResponse head = headSend(v, "GET", fileId, null, Collections.emptyMap());
    if (head.status == 404) throw new CodedException("Not found", "NOT_FOUND");
    if (head.status == 410) throw new CodedException("File is trashed", "TRASHED");
    if (!head.ok()) throw new CodedException("GET failed: " + head.status, "HTTP_" + head.status);

    int chunkCount = headerInt(head, Consts.HEADER_CHUNK_COUNT, 0);
    int version = headerInt(head, Consts.HEADER_STORAGE_VERSION, 0);
    String etag = head.header("etag");

    if (chunkCount == 0) {
      return new DownloadResult(etag, openWithAny(keys, head.body, BLOB)[1], version);
    }

    byte[][] opened = openWithAny(keys, head.body, HEAD);
    byte[] encKey = opened[0];
    Map<String, Object> manifest = Json.parseObject(Helpers.fromUtf8(opened[1]));
    Object v3 = manifest.get("v");
    Object listed = manifest.get("chunks");
    if (!(v3 instanceof Number) || ((Number) v3).intValue() != Consts.HEAD_BLOB_SCHEMA_VERSION || !(listed instanceof List)) {
      throw new CodedException("Head format " + v3 + " is not one this version reads", "HEAD_FORMAT");
    }
    @SuppressWarnings("unchecked")
    List<String> chunkIds = (List<String>) listed;
    for (int i = 0; i < chunkIds.size(); i++) {
      Object id = ((List<?>) listed).get(i);
      if (!(id instanceof String) || !HEX_ID.matcher((String) id).matches()) {
        throw new CodedException("The head names no chunk " + i, "HEAD_FORMAT");
      }
    }

    List<byte[]> chunks =
        inTurns(
            chunkIds.size(),
            i -> {
              String chunkId = chunkIds.get(i);
              return authedSend(v, "GET", chunkUrl(v, fileId, version, chunkId), null, Collections.emptyMap())
                  .thenApply(
                      r -> {
                        if (!r.ok()) throw new CodedException("chunk GET failed: " + r.status, "HTTP_" + r.status);
                        if (!CryptoUtils.hashName(r.body).equals(chunkId)) {
                          throw new CodedException("Chunk " + i + " is not the one the head names", "CHUNK_MISMATCH");
                        }
                        return AEAD.decrypt(encKey, r.body, CHUNK);
                      });
            },
            () -> false);
    byte[] whole = Helpers.concat(chunks.toArray(new byte[0][]));
    if (whole.length != ((Number) manifest.get("size")).longValue()) {
      throw new CodedException("File size differs from its head", "CHUNK_MISMATCH");
    }
    return new DownloadResult(etag, whole, version);
  }

  /**
   * Start {@code job(0)} … {@code job(count - 1)} with at most {@link Consts#TRANSFER_CONCURRENCY} in
   * flight, and wait for them. No further job starts once one has failed or {@code stopped} says so.
   * Returns the results in order; fails as the first failed job did.
   */
  static <T> List<T> inTurns(int count, IntFunction<CompletableFuture<T>> job, BooleanSupplier stopped) {
    Semaphore free = new Semaphore(Consts.TRANSFER_CONCURRENCY);
    AtomicBoolean failed = new AtomicBoolean();
    List<CompletableFuture<T>> started = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      free.acquireUninterruptibly(); // until one in flight has finished
      if (failed.get() || stopped.getAsBoolean()) break;
      started.add(
          job.apply(i)
              .whenComplete(
                  (done, err) -> {
                    if (err != null) failed.set(true);
                    free.release();
                  }));
    }
    CompletableFuture.allOf(started.toArray(new CompletableFuture[0])).join();
    List<T> results = new ArrayList<>(started.size());
    for (CompletableFuture<T> each : started) results.add(each.join());
    return results;
  }

  // ── HTTP helpers (blocking on the orchestration worker) ──

  /**
   * Storage twin of {@link VaultController#invokeAuthed}: on 401 reauth via
   * {@link VaultController#reauth(String)} and retry with the fresh token (at most one stale-token
   * retry when another caller already rotated past the sent token, plus one real reauth). A
   * transient reauth failure fails with {@code REAUTH_TRANSIENT} instead of surfacing raw 401.
   * {@code extra} is merged over fresh auth headers per attempt.
   */
  private CompletableFuture<ApiClient.ApiResponse> authedSend(
      VaultController v, String method, String url, byte[] body, Map<String, String> extra) {
    return withReauth(
        v::getAuthToken,
        token -> {
          Map<String, String> h = authHeaders(v, token);
          h.putAll(extra);
          return ApiClient.send(method, url, body, OCTET, h, v);
        },
        v::reauth);
  }

  /**
   * Pure retry policy: send with the current token; on 401 ask {@code reauth} with the sent token
   * and retry (at most one stale-token retry when another caller already rotated past the sent
   * token, plus one real reauth). A {@link VaultController.ReauthOutcome#TRANSIENT} outcome fails
   * the future with {@code REAUTH_TRANSIENT} so callers treat it as retryable rather than a
   * permanent 401.
   */
  static CompletableFuture<ApiClient.ApiResponse> withReauth(
      Supplier<String> currentToken,
      Function<String, CompletableFuture<ApiClient.ApiResponse>> send,
      Function<String, CompletableFuture<VaultController.ReauthOutcome>> reauth) {
    return withReauthAttempt(currentToken, send, reauth, false, false);
  }

  private static CompletableFuture<ApiClient.ApiResponse> withReauthAttempt(
      Supplier<String> currentToken,
      Function<String, CompletableFuture<ApiClient.ApiResponse>> send,
      Function<String, CompletableFuture<VaultController.ReauthOutcome>> reauth,
      boolean retriedStale,
      boolean reauthed) {
    String sentToken = currentToken.get();
    return send.apply(sentToken)
        .thenCompose(
            r -> {
              if (r.status != 401) return CompletableFuture.completedFuture(r);
              String nowToken = currentToken.get();
              boolean stale = sentToken != null && !sentToken.equals(nowToken);
              if (stale ? retriedStale : reauthed) return CompletableFuture.completedFuture(r);
              return reauth
                  .apply(sentToken)
                  .thenCompose(
                      outcome -> {
                        if (outcome == VaultController.ReauthOutcome.TRANSIENT) {
                          CompletableFuture<ApiClient.ApiResponse> failed = new CompletableFuture<>();
                          failed.completeExceptionally(
                              new CodedException("Auth refresh temporarily unavailable", "REAUTH_TRANSIENT"));
                          return failed;
                        }
                        if (outcome != VaultController.ReauthOutcome.REFRESHED) {
                          return CompletableFuture.completedFuture(r);
                        }
                        return withReauthAttempt(
                            currentToken, send, reauth, retriedStale || stale, reauthed || !stale);
                      });
            });
  }

  private ApiClient.ApiResponse commit(VaultController v, String fileId, byte[] body, Map<String, String> headers) {
    return headSend(v, "PUT", fileId, body, headers);
  }

  /**
   * A request for {@code fileId}'s head (probe, download, commit), sent again while the gateway
   * asks to wait.
   *
   * <p>ponytail: chunk transfers and {@link #delete} are not sent again (they run without a thread
   * to wait on), which only a collection of more than one chunk would meet; give them a timer when
   * this SDK moves file bytes.
   */
  private ApiClient.ApiResponse headSend(
      VaultController v, String method, String fileId, byte[] body, Map<String, String> headers) {
    return sendUntilAnswered(() -> authedSend(v, method, fileUrl(v, fileId), body, headers).join(), Tasker::sleep);
  }

  /**
   * Pure resend policy for the two answers after which the gateway did nothing, so the same request
   * goes again after {@code Retry-After}. 429: the vault used up its requests for this window. 503
   * {@code BUSY}: another write to the same file was still running when the gateway gave up waiting
   * for it, and a head commit that failed here would throw away every chunk already uploaded.
   * {@code sleep} blocks the calling (transfer worker) thread.
   */
  static ApiClient.ApiResponse sendUntilAnswered(Supplier<ApiClient.ApiResponse> send, LongConsumer sleep) {
    for (int resend = 0; ; resend++) {
      ApiClient.ApiResponse r = send.get();
      long longestWaitMs = r.status == 429 ? MAX_RATE_LIMIT_WAIT_MS : isBusy(r) ? MAX_BUSY_WAIT_MS : 0;
      if (resend == MAX_RESENDS || longestWaitMs == 0) return r;
      sleep.accept(Math.min(headerInt(r, "retry-after", 1) * 1000L, longestWaitMs));
    }
  }

  private static boolean isBusy(ApiClient.ApiResponse r) {
    if (r.status != 503) return false;
    try {
      return "BUSY".equals(r.jsonObject().get("code"));
    } catch (RuntimeException e) {
      return false; // not the gateway's JSON: some other 503
    }
  }

  private static void sleep(long ms) {
    try {
      Thread.sleep(ms);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new CodedException("Transfer interrupted", "INTERRUPTED", e);
    }
  }

  static Map<String, String> singleChunkCommitHeaders(Integer expectedVersion) {
    Map<String, String> h = new HashMap<>();
    h.put(Consts.HEADER_CHUNK_COUNT, "0");
    if (expectedVersion != null) h.put(Consts.HEADER_EXPECTED_VERSION, String.valueOf(expectedVersion));
    return h;
  }

  /** A multi-chunk head replaces {@code probe.head} and lands at {@code probe.nextVersion}, the
   *  version directory its chunks are under: the gateway commits it there or answers 412. */
  static Map<String, String> multiChunkCommitHeaders(int chunkCount, Probe probe) {
    Map<String, String> h = new HashMap<>();
    h.put(Consts.HEADER_CHUNK_COUNT, String.valueOf(chunkCount));
    h.put(Consts.HEADER_CHUNK_VERSION, String.valueOf(probe.nextVersion));
    h.put(Consts.HEADER_EXPECTED_VERSION, String.valueOf(probe.head));
    return h;
  }

  /**
   * What a body-less HEAD says about a file: its head version ({@code 0} when it has none yet) and
   * the version its next commit is issued. That is past {@code head + 1} once a commit failed after
   * the gateway took its version; a gateway that does not name it issues {@code head + 1}.
   */
  static final class Probe {
    final int head;
    final int nextVersion;

    private Probe(int head, int nextVersion) {
      this.head = head;
      this.nextVersion = nextVersion;
    }

    static Probe of(ApiClient.ApiResponse r) {
      if (r.status == 410) throw new CodedException("File is trashed", "TRASHED");
      if (!r.ok() && r.status != 404) throw new CodedException("HEAD failed: " + r.status, "HTTP_" + r.status);
      int head = headerInt(r, Consts.HEADER_STORAGE_VERSION, 0); // 404: no version yet
      return new Probe(head, headerInt(r, Consts.HEADER_STORAGE_NEXT_VERSION, head + 1));
    }
  }

  private Probe headProbe(VaultController v, String fileId) {
    return Probe.of(headSend(v, "HEAD", fileId, null, Collections.emptyMap()));
  }

  private Map<String, String> authHeaders(VaultController v, String token) {
    if (token == null) throw new CodedException("Not authenticated", "NOT_AUTHENTICATED");
    Map<String, String> h = v.authedHeaders();
    h.put("Authorization", "Bearer " + token);
    return h;
  }

  private String fileUrl(VaultController v, String fileId) {
    if (fileId == null || !HEX_ID.matcher(fileId).matches()) throw new CodedException("Not a file id", "INVALID_FILE_ID");
    return endpoint + "/api/storage/" + v.getId() + "/" + fileId;
  }

  private String chunkUrl(VaultController v, String fileId, int version, String chunkId) {
    return fileUrl(v, fileId) + "/v" + version + "/chunks/" + chunkId;
  }

  private static int headerInt(ApiClient.ApiResponse r, String name, int dflt) {
    String s = r.header(name);
    return s != null ? Integer.parseInt(s) : dflt;
  }
}

package com.unimo.sdk.client;

import com.unimo.sdk.client.collections.KVContent;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Port of {@code sdk/ts/src_ts/client/collections/Collection.ts}. One synced collection. The
 * on-disk blob is {@code [LE-uint32 metaLen][meta JSON][content bytes]}, AEAD-encrypted with the
 * collection's own key and stored at {@code fileId = colId} via {@link Tasker}. The KV and VFS
 * types are implemented (matching the TS, where LIST/CRDTLIST are stubs).
 *
 * <p>What reads or replaces its keys, or hands them to a {@link Tasker}, is package-private: an app holds these
 * (via {@link VaultController#listCollections}), and only the vault may.
 *
 * <p>Threads (Java only; the TS original has one): the app's thread, the save timer and the network
 * threads all come here. Two locks keep them apart, always taken in the same order:
 *
 * <ol>
 *   <li>the content's own lock ({@link KVContent} is synchronized). It also ties the data to its
 *       version: a save reads both, and a pull replaces both, as one step under it.
 *   <li>{@link #lock}, for this object's fields. Never held across a network call, nor while
 *       calling into the content.
 * </ol>
 */
public final class CollectionController {
  private static final long SYNC_DEBOUNCE_MS = 810; // Consts.SYNC_DEBOUNCE_MS
  /** How often one save uploads before it gives up on a collection another device keeps changing. */
  private static final int SAVE_ATTEMPTS = 3;
  /** The debounce doubles with every save that failed in a row, this many times at most (about 50 s). */
  private static final int MAX_BACKOFF_DOUBLINGS = 6;
  private static final ScheduledExecutorService SCHED =
      Executors.newScheduledThreadPool(
          1,
          r -> {
            Thread t = new Thread(r, "unimo-collection-sync");
            t.setDaemon(true);
            return t;
          });

  /** This collection's transfers. A seam for tests: the real ones need a server and a logged-in vault. */
  interface Remote {
    CompletableFuture<Tasker.DownloadResult> download();

    CompletableFuture<Tasker.UploadResult> upload(byte[] blob, int expectedVersion);

    CompletableFuture<Integer> probeVersion();
  }

  private final String colId;
  private final String colType;
  /** Every key this collection has had, newest first: the first is the one it is saved with, and what was
   *  not saved since a key rotation is still under an earlier one. Replaced whole, never changed. */
  private volatile List<byte[]> keys;
  private final VaultController vault;

  private final Object lock = new Object();
  private String colName;
  private Map<String, Object> meta;
  /** {@link CryptoUtils#hashName} of the save held as {@code meta}'s version, null until one is: only this tells it
   *  from another save the gateway hands out under the same number. */
  private String heldHash;
  /** Under the content's lock: whether an upload is on its way, and the content of a later version a pull merged
   *  meanwhile, under that upload's edits (see {@link #save(int)}). */
  private boolean uploading;
  private byte[] pulledWhileUploading;
  /** Set once, by {@link #createNew}, the first load or {@link #serialize}; never replaced, so everyone holds the same one. */
  private KVContent content;
  private Tasker tasker;
  /** The first download, shared by everyone who asks while it runs. */
  private CompletableFuture<KVContent> loading;
  private ReactiveValue.Subscription contentSub;
  ScheduledFuture<?> syncTask;
  /** The tasker that routes change frames here, to take the watch back from that one. */
  private Tasker watchedBy;
  private boolean disposed;
  /** Saves that failed in a row: a conflict that will not resolve, or a server that is down, is not hammered. */
  private int failedSaves;
  /** Ends as the last save asked for does: the next one starts then (see {@link #save()}). */
  private CompletableFuture<Void> lastSave = CompletableFuture.completedFuture(null);
  /** Whether that save has yet to begin. */
  private boolean saveWaits;
  /** Package-private seam for fast retry tests. */
  long syncDebounceMs = SYNC_DEBOUNCE_MS;

  Remote remote =
      new Remote() {
        @Override
        public CompletableFuture<Tasker.DownloadResult> download() {
          return tasker().download(vault, colId, keys);
        }

        @Override
        public CompletableFuture<Tasker.UploadResult> upload(byte[] blob, int expectedVersion) {
          return tasker().upload(vault, colId, blob, getEncKey(), expectedVersion);
        }

        @Override
        public CompletableFuture<Integer> probeVersion() {
          return tasker().probeVersion(vault, colId);
        }
      };

  CollectionController(String colId, String colType, String colName, byte[] colEncKey, VaultController vault, Map<String, Object> meta) {
    this.colId = colId;
    this.colType = colType;
    this.colName = colName;
    this.keys = Collections.singletonList(colEncKey);
    this.vault = vault;
    this.meta = meta;
  }

  /** Every key this collection has had, newest first. */
  List<byte[]> keys() {
    return keys;
  }

  /** The keys the manifest lists this collection with: a key rotation gives it a new one. */
  void adoptKeys(List<byte[]> listed) {
    this.keys = Collections.unmodifiableList(new ArrayList<>(listed));
  }

  static CollectionController createNew(String name, String type, VaultController vault, String memberId) {
    String id = Helpers.hex(CryptoUtils.generateRandomBytes(32));
    CollectionController c =
        new CollectionController(id, type, name, CryptoUtils.generateRandomBytes(32), vault, defaultMeta(memberId));
    c.content = create(type);
    return c;
  }

  private static Map<String, Object> defaultMeta(String memberId) {
    long now = System.currentTimeMillis();
    return Json.obj(
        "epoch", 0, "version", 0, "createdAt", now, "createdById", memberId, "modifiedAt", now,
        "modifiedById", memberId, "archived", false, "archivedAt", null, "toDelete", false);
  }

  private static KVContent create(String type) {
    requireKeyedMap(type);
    return new KVContent();
  }

  /**
   * The working collection types. Both are a keyed map in the same wire format, which is why
   * loading, merging and saving treat every content as a {@link KVContent}.
   */
  private static void requireKeyedMap(String type) {
    if (!Consts.COLLECTION_TYPE_KV.equals(type) && !Consts.COLLECTION_TYPE_VFS.equals(type)) {
      throw new CodedException("Unsupported collection type: " + type, "UNSUPPORTED_COLLECTION_TYPE");
    }
  }

  // ── blob (de)serialization: [LE-uint32 metaLen][meta JSON][content] ──

  /** Serialize meta + content into the storage blob (the plaintext that gets AEAD-encrypted). */
  public byte[] serialize() {
    KVContent kv;
    byte[] metaBytes;
    synchronized (lock) {
      if (content == null) content = create(colType);
      kv = content;
      metaBytes = Helpers.utf8(Json.write(meta)); // parsed, never signed: a fraction another SDK wrote stays
    }
    byte[] contentBytes = kv.serialize();
    int len = metaBytes.length;
    byte[] header = {(byte) len, (byte) (len >> 8), (byte) (len >> 16), (byte) (len >> 24)};
    return Helpers.concat(header, metaBytes, contentBytes);
  }

  private static byte[][] parsePayload(byte[] buffer) {
    int metaLen =
        (buffer[0] & 0xff) | (buffer[1] & 0xff) << 8 | (buffer[2] & 0xff) << 16 | (buffer[3] & 0xff) << 24;
    byte[] meta = Arrays.copyOfRange(buffer, 4, 4 + metaLen);
    byte[] content = Arrays.copyOfRange(buffer, 4 + metaLen, buffer.length);
    return new byte[][] {meta, content};
  }

  /**
   * The blob's meta, carrying the version the server stored it under, refused when it is older than
   * {@code seen}, the version this device holds. A save carries in its meta the version it was built on, and
   * the server's compare-and-swap makes that the head it replaced: served under a later version, a save
   * built on one before {@code seen} is an old save the gateway hands out as new. {@code seen} 0: nothing to
   * compare, what is handed out is taken. Under {@code seen} itself the hash tells the save held from another
   * ({@link #pullAndMerge}, {@link #saved}).
   * shortcut: under a later version, a save built on {@code seen} that lost the compare-and-swap passes too;
   * only saves signed and chained to the one before could refuse it.
   */
  private Map<String, Object> metaOf(byte[] metaBytes, int version, int seen) {
    Map<String, Object> m = Json.parseObject(Helpers.fromUtf8(metaBytes));
    Object builtOn = m.get("version");
    if (seen > 0 && version > seen && !(builtOn instanceof Number && ((Number) builtOn).longValue() >= seen)) {
      throw rollback("the gateway serves version " + version + ", built on " + builtOn + ", to a device that holds version " + seen);
    }
    m.put("version", (long) version);
    return m;
  }

  // ── load / save ──

  /**
   * First call downloads; later calls only refresh, and only when a body-less HEAD shows the
   * server holding a newer version — so reloading an unchanged collection costs one header
   * round-trip, not a download.
   */
  CompletableFuture<KVContent> load(Tasker tasker, boolean autoSync) {
    CompletableFuture<KVContent> first;
    synchronized (lock) {
      if (disposed) return failed(disposed("Collection disposed"));
      this.tasker = tasker;
      if (content != null) {
        first = null;
      } else {
        // One download for every caller: two would hand out two contents, and edits made to the
        // one this controller did not keep would never be saved. A failed one is tried again.
        if (loading == null || loading.isDone()) loading = download();
        first = loading;
      }
    }
    CompletableFuture<?> ready = first != null ? first : pullIfNewer(null);
    return ready.thenApply(
        x -> {
          if (autoSync) enableAutoSync();
          return content();
        });
  }

  /** The first download. Called with {@link #lock} held. */
  private CompletableFuture<KVContent> download() {
    return remote
        .download()
        .thenApply(
            dl -> {
              requireKeyedMap(colType);
              byte[][] parts = parsePayload(dl.data);
              Map<String, Object> loaded = metaOf(parts[0], dl.version, 0);
              KVContent kv = KVContent.deserialize(parts[1]);
              String hash = CryptoUtils.hashName(dl.data);
              KVContent existing;
              synchronized (lock) {
                meta = loaded;
                heldHash = hash;
                if (content == null) content = kv;
                existing = content;
              }
              // serialize() may have made an empty one meanwhile: what was loaded goes into that one.
              if (existing != kv) existing.merge(kv);
              return existing;
            });
  }

  /**
   * Persist pending changes via a CAS-pinned upload. Completes once they are stored: when another
   * device stored a version first, it pulls, merges and uploads again, a few times at most, and
   * fails if the edits are still unsaved then (they stay pending for the next save). A disposed
   * collection with unsaved edits fails as {@code DISPOSED}.
   *
   * <p>One save at a time, so one upload at a time: the content forgets what an upload carried
   * only while no later save has begun ({@link KVContent#clearPending}), so a later save waits for
   * the one in flight. One waits at most: it carries every edit made until it begins, so whoever asks
   * for a save meanwhile shares it. Cancelling the future does not end the save.
   */
  public CompletableFuture<Void> save() {
    CompletableFuture<Void> over = new CompletableFuture<>();
    CompletableFuture<Void> earlier;
    synchronized (lock) {
      if (saveWaits) return lastSave.thenApply(x -> x);
      saveWaits = true;
      earlier = lastSave;
      lastSave = over;
    }
    earlier
        .exceptionally(err -> null) // told to whoever asked for that one
        .thenCompose(
            x -> {
              synchronized (lock) {
                saveWaits = false; // before the edits are read: one made from here on needs a save of its own
              }
              return save(SAVE_ATTEMPTS);
            })
        .whenComplete(
            (saved, err) -> {
              KVContent kv;
              boolean retry;
              synchronized (lock) {
                failedSaves = err == null ? 0 : failedSaves + 1;
                kv = content;
                retry = err != null && !disposed && contentSub != null && Tasker.isTransient(err);
              }
              if (retry && kv != null && kv.hasPending()) scheduleSave();
              if (err == null) over.complete(null);
              else over.completeExceptionally(err);
            });
    return over.thenApply(x -> x); // the caller's own: `over`, cancelled, would start the next save too early
  }

  private CompletableFuture<Void> save(int attemptsLeft) {
    KVContent kv;
    synchronized (lock) {
      if (tasker == null || content == null) return CompletableFuture.completedFuture(null);
      kv = content;
    }
    Object sent;
    byte[] blob;
    int expected;
    CompletableFuture<Tasker.UploadResult> upload;
    // One step against a pull: a blob serialized before a merge but pinned to the version after
    // it would overwrite what the merge brought.
    synchronized (kv) {
      if (!kv.hasPending()) return CompletableFuture.completedFuture(null);
      synchronized (lock) {
        if (syncTask != null) syncTask.cancel(false); // every edit so far goes in this save: one scheduled for them would only repeat it
      }
      sent = kv.beginSave();
      blob = serialize();
      expected = getVersion();
      synchronized (lock) { // started under the lock dispose() takes: once dispose() has returned, no upload begins
        if (disposed) return failed(disposed("Collection disposed with unsaved edits"));
        upload = remote.upload(blob, expected);
        uploading = true;
      }
    }
    return upload
        .handle((result, err) -> new Object[] {result, err})
        .thenCompose(
            ra -> {
              Throwable err = (Throwable) ra[1];
              if (err == null) {
                int stored = ((Tasker.UploadResult) ra[0]).version;
                String hash = CryptoUtils.hashName(blob); // before the lock: every read of the content waits on it
                synchronized (kv) {
                  byte[] pulled = pulledWhileUploading;
                  uploading = false;
                  pulledWhileUploading = null;
                  boolean overtaken = saved(expected, stored, hash); // refused, the edits stay pending
                  kv.clearPending(sent);
                  // A pull that ran meanwhile merged a later version with these edits still pending, laying them
                  // over what that version holds. Merged again without them, the later version wins where it
                  // changed the same keys. From what that pull merged: a download now could fail or find a replica
                  // behind, and the next save would upload these edits over that version.
                  // None pulled: the first load brought that version while a gateway took this save's pin of 0.
                  if (overtaken && pulled != null) kv.merge(KVContent.deserialize(pulled));
                }
                return CompletableFuture.<Void>completedFuture(null);
              }
              synchronized (kv) {
                uploading = false;
                pulledWhileUploading = null;
              }
              Throwable cause = unwrap(err);
              if (!isCasError(cause)) return failed(cause);
              // Another device stored a version first. The pull also queues a later save for what is
              // still pending, so edits this call gives up on are not left waiting for the next edit.
              return pullAndMerge().thenCompose(merged -> attemptsLeft > 1 ? save(attemptsLeft - 1) : failed(cause));
            });
  }

  /**
   * Watch refresh (see {@link Tasker.Watch}): pull + merge when the server holds a version newer
   * than this copy. {@code knownVersion} comes from a change frame; null probes with a HEAD first.
   * Completes true when newer remote content was merged.
   */
  public CompletableFuture<Boolean> pullIfNewer(Integer knownVersion) {
    synchronized (lock) {
      if (disposed || tasker == null || content == null) return CompletableFuture.completedFuture(false);
    }
    CompletableFuture<Integer> remoteVersion =
        knownVersion != null ? CompletableFuture.completedFuture(knownVersion) : remote.probeVersion();
    return remoteVersion.thenCompose(v -> v > getVersion() ? pullAndMerge() : CompletableFuture.completedFuture(false));
  }

  /** Download + merge; a download no newer than this copy (a concurrent pull won) is dropped. */
  private CompletableFuture<Boolean> pullAndMerge() {
    KVContent kv;
    synchronized (lock) {
      if (disposed || tasker == null || content == null) return CompletableFuture.completedFuture(false);
      kv = content;
    }
    return remote
        .download()
        .thenApply(
            dl -> {
              String hash = CryptoUtils.hashName(dl.data);
              boolean newer;
              synchronized (kv) { // the version and the data move together: see save()
                String heldNow;
                synchronized (lock) {
                  if (disposed) return false; // disposed while this was on its way: nothing is merged any more
                  heldNow = heldHash;
                }
                int held = getVersion();
                newer = dl.version > held;
                // An older head is a stale replica's; one under the held version must be the save held, though a
                // refused save (another device was first) sent us here.
                if (dl.version == held && held > 0 && heldNow != null && !heldNow.equals(hash)) {
                  throw rollback("the gateway serves another save under version " + held + ", the one this device holds");
                }
                if (newer) {
                  byte[][] parts = parsePayload(dl.data);
                  Map<String, Object> pulled = metaOf(parts[0], dl.version, held);
                  synchronized (lock) {
                    meta = pulled;
                    heldHash = hash;
                  }
                  if (uploading) pulledWhileUploading = parts[1];
                  kv.merge(KVContent.deserialize(parts[1]));
                }
              }
              if (kv.hasPending()) scheduleSave();
              return newer;
            });
  }

  /** Cancel any pending debounce and persist now. */
  public CompletableFuture<Void> flush() {
    synchronized (lock) {
      if (syncTask != null) syncTask.cancel(false);
    }
    return save();
  }

  /** Push local edits (debounced save) and pull remote ones (WS watch, when the tasker has a live
   *  connection). */
  public void enableAutoSync() {
    Tasker t;
    synchronized (lock) {
      if (disposed || contentSub != null || content == null) return;
      KVContent kv = content;
      // Runs under the content's lock, on the thread that changed it.
      contentSub =
          kv.data.onChange(
              m -> {
                if (kv.hasPending()) scheduleSave();
              });
      t = tasker;
    }
    if (t == null || !t.isLive()) return;
    t.watchCollection(vault, colId, this::pullIfNewer);
    boolean disposedMeanwhile;
    synchronized (lock) {
      disposedMeanwhile = disposed;
      if (!disposed) watchedBy = t;
    }
    if (disposedMeanwhile) t.unwatchCollection(vault.getId(), colId);
  }

  private void scheduleSave() {
    synchronized (lock) {
      if (disposed) return;
      if (syncTask != null) syncTask.cancel(false);
      syncTask =
          SCHED.schedule(
              () -> save().exceptionally(e -> { System.err.println("collection auto-save error: " + e); return null; }),
              syncDebounceMs << Math.min(failedSaves, MAX_BACKOFF_DOUBLINGS),
              TimeUnit.MILLISECONDS);
    }
  }

  /**
   * The end of this object: from here on nothing is scheduled, no upload or load begins, and nothing
   * pulled is merged. Edits still pending are not saved, and a save asked for them fails as
   * {@code DISPOSED}: flush first what must be kept.
   */
  public void dispose() {
    ReactiveValue.Subscription sub;
    Tasker watcher;
    synchronized (lock) {
      disposed = true;
      sub = contentSub;
      contentSub = null;
      if (syncTask != null) syncTask.cancel(false);
      syncTask = null;
      watcher = watchedBy;
      watchedBy = null;
    }
    if (sub != null) sub.close();
    if (watcher != null) watcher.unwatchCollection(vault.getId(), colId);
  }

  private static CodedException disposed(String message) {
    return new CodedException(message, "DISPOSED");
  }

  private static <T> CompletableFuture<T> failed(Throwable cause) {
    CompletableFuture<T> future = new CompletableFuture<>();
    future.completeExceptionally(cause);
    return future;
  }

  // ── accessors / wiring ──

  public String getId() {
    return colId;
  }

  public String getName() {
    synchronized (lock) {
      return colName;
    }
  }

  public String getType() {
    return colType;
  }

  byte[] getEncKey() {
    return keys.get(0);
  }

  public int getVersion() {
    synchronized (lock) {
      Object v = meta == null ? null : meta.get("version");
      return v instanceof Number ? ((Number) v).intValue() : 0;
    }
  }

  /** Hold the version the gateway gave a save pinned to {@code pinned}, whose bytes hash to {@code hash}; true when a
   *  pull already brought a later one, which stays held. One not above the pin would let an older save through as
   *  the one held, and a step back below what a pull merged would let the next pull pass an older one off as newer.
   *  A pull that brought this very version before the gateway answered must have brought this save. */
  private boolean saved(int pinned, int version, String hash) {
    if (version <= pinned) throw rollback("the gateway took a save on version " + pinned + " as version " + version);
    synchronized (lock) {
      int held = getVersion();
      if (held > version) return true;
      if (held == version && heldHash != null && !heldHash.equals(hash)) {
        throw rollback("the gateway took a save as version " + version + " and serves another under it");
      }
      if (meta != null) meta.put("version", (long) version);
      heldHash = hash;
      return false;
    }
  }

  /** What the gateway is caught at when it hands out a save no member wrote: the app hears of it too. */
  private CodedException rollback(String message) {
    CodedException e = new CodedException("Collection " + colId + ": " + message, "COLLECTION_ROLLBACK");
    return vault == null ? e : vault.untrusted(e);
  }

  /** True when the most recent save failed and no later save has succeeded yet. */
  public boolean hasFailedSave() {
    synchronized (lock) {
      return failedSaves > 0;
    }
  }

  public KVContent content() {
    synchronized (lock) {
      if (content == null) throw new CodedException("Not loaded", "NOT_LOADED");
      return content;
    }
  }

  private Tasker tasker() {
    synchronized (lock) {
      return tasker;
    }
  }

  /** Bind the version the gateway gave {@link VaultController#createCollection}'s first upload, of {@code sent}:
   *  without it the next save would pin version 0, meet a 412 and pull for nothing. */
  void setInitialVersion(int version, byte[] sent) {
    saved(0, version, CryptoUtils.hashName(sent));
  }

  void attachTasker(Tasker tasker, boolean autoSync) {
    synchronized (lock) {
      this.tasker = tasker;
    }
    if (autoSync) enableAutoSync();
  }

  void setName(String newName, String memberId) {
    synchronized (lock) {
      this.colName = newName;
      if (meta != null) {
        meta.put("modifiedAt", System.currentTimeMillis());
        meta.put("modifiedById", memberId);
      }
    }
  }

  /** The name the manifest lists this collection under: another device renamed it, or a rename here was not taken. */
  void adoptName(String listedName) {
    synchronized (lock) {
      this.colName = listedName;
    }
  }

  /** Minimal descriptor stored (encrypted) in the manifest's collections list. */
  Map<String, Object> minimalMap() {
    return minimalMap(keys);
  }

  /** The descriptor with {@code keys} (newest first) in place of this collection's own. */
  Map<String, Object> minimalMap(List<byte[]> keys) {
    Map<String, Object> minimal =
        Json.obj("colId", colId, "colType", colType, "colName", getName(), "colEncKey", Helpers.base64(keys.get(0)));
    if (keys.size() > 1) {
      List<Object> old = new ArrayList<>();
      for (byte[] k : keys.subList(1, keys.size())) old.add(Helpers.base64(k));
      minimal.put("colOldKeys", old);
    }
    return minimal;
  }

  private static Throwable unwrap(Throwable err) {
    Throwable t = err;
    while (t instanceof CompletionException && t.getCause() != null) t = t.getCause();
    return t;
  }

  /** Another device stored a version first: {@link Tasker#upload} says so by its code, which no other failure's
   *  wording can pass for. */
  private static boolean isCasError(Throwable err) {
    Throwable t = unwrap(err);
    if (!(t instanceof CodedException)) return false;
    String code = ((CodedException) t).getCode();
    return "VERSION_MISMATCH".equals(code) || "CAS_FAILED".equals(code);
  }
}

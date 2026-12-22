package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.client.collections.KVContent;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** One collection reached by several threads, with its transfers faked (the real ones need a server and a logged-in vault). */
@Timeout(60) // a lock taken in the wrong order hangs: fail instead
class CollectionControllerTest {
  private static final Tasker NO_SOCKET = new Tasker("http://localhost");

  /** Storage as a collection sees it: scripted downloads, recorded uploads. */
  private static final class FakeRemote implements CollectionController.Remote {
    final AtomicInteger downloads = new AtomicInteger();
    final List<Object[]> uploads = Collections.synchronizedList(new ArrayList<>());
    volatile Supplier<CompletableFuture<Tasker.DownloadResult>> onDownload;
    volatile Supplier<CompletableFuture<Tasker.UploadResult>> onUpload = () -> stored(2);

    @Override
    public CompletableFuture<Tasker.DownloadResult> download() {
      downloads.incrementAndGet();
      return onDownload.get();
    }

    @Override
    public CompletableFuture<Tasker.UploadResult> upload(byte[] blob, int expectedVersion) {
      uploads.add(new Object[] {blob, expectedVersion});
      return onUpload.get();
    }

    @Override
    public CompletableFuture<Integer> probeVersion() {
      return CompletableFuture.completedFuture(0);
    }

    List<Object[]> uploaded() {
      synchronized (uploads) {
        return new ArrayList<>(uploads);
      }
    }
  }

  private static CompletableFuture<Tasker.UploadResult> stored(int version) {
    return CompletableFuture.completedFuture(new Tasker.UploadResult(version, "e", 0, 0));
  }

  private static <T> CompletableFuture<T> refused(String message, String code) {
    CompletableFuture<T> refused = new CompletableFuture<>();
    refused.completeExceptionally(new CodedException(message, code));
    return refused;
  }

  private static CollectionController collection(FakeRemote remote) {
    return collection(remote, "KV");
  }

  private static CollectionController collection(FakeRemote remote, String type) {
    CollectionController c = new CollectionController("id", type, "c", new byte[32], null, null);
    c.remote = remote;
    return c;
  }

  /** A stored blob holding {@code key → value}, as the server would hand it out at {@code version}: a save built on the version before. */
  private static Tasker.DownloadResult blob(String key, Object value, int version) {
    return blob("KV", key, value, version, version - 1);
  }

  private static Tasker.DownloadResult blob(String type, String key, Object value, int version) {
    return blob(type, key, value, version, version - 1);
  }

  private static Tasker.DownloadResult blob(String type, String key, Object value, int version, int builtOn) {
    CollectionController scratch = CollectionController.createNew("c", type, null, "member");
    if (builtOn > 0) scratch.setInitialVersion(builtOn, scratch.serialize()); // a new collection is at 0 already
    if (key != null) scratch.content().set(key, value);
    return new Tasker.DownloadResult("e", scratch.serialize(), version);
  }

  /** A drive node's id: 32 bytes as hex, the longest key a collection takes. */
  private static final String NODE = String.join("", Collections.nCopies(32, "ab"));

  /** A file node of a drive's index, with {@code changed} fields laid over it. */
  private static Map<String, Object> file(Object... changed) {
    Map<String, Object> node = Json.obj("p", "", "n", "a.txt", "t", 1L, "k", "key", "s", 1L, "v", 1L);
    node.putAll(Json.obj(changed));
    return node;
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> contentOf(Object blob) {
    byte[] b = (byte[]) blob;
    int metaLen = (b[0] & 0xff) | (b[1] & 0xff) << 8 | (b[2] & 0xff) << 16 | (b[3] & 0xff) << 24;
    return (Map<String, Object>) Json.parse(Helpers.fromUtf8(Arrays.copyOfRange(b, 4 + metaLen, b.length)));
  }

  private static String codeOf(Throwable thrown) {
    Throwable cause = thrown instanceof CompletionException ? thrown.getCause() : thrown;
    return cause instanceof CodedException ? ((CodedException) cause).getCode() : String.valueOf(cause);
  }

  @Test
  void aPullRefusesAnOldSaveHandedOutAsALaterVersionAndTakesOneBuiltOnWhatItHolds() {
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob("k", "mine", 5));
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();

    remote.onDownload = () -> CompletableFuture.completedFuture(blob("KV", "k", "old", 7, 2));
    assertEquals("COLLECTION_ROLLBACK", codeOf(assertThrows(CompletionException.class, () -> c.pullIfNewer(7).join())));
    assertEquals("mine", kv.get("k"));
    assertEquals(5, c.getVersion());

    remote.onDownload = () -> CompletableFuture.completedFuture(blob("KV", "k", "theirs", 8, 5));
    assertTrue(c.pullIfNewer(8).join());
    assertEquals("theirs", kv.get("k"));
    assertEquals(8, c.getVersion());
  }

  @Test
  void aSaveTheGatewayTookAtOrBelowItsPinIsRefusedAndItsEditsStayPending() {
    // 5 would let an older save pass as this one. 4 looks like a save a pull overtook, whose edits are dropped.
    for (int version : new int[] {4, 5}) {
      FakeRemote remote = new FakeRemote();
      remote.onDownload = () -> CompletableFuture.completedFuture(blob("k", "a", 5));
      CollectionController c = collection(remote);
      KVContent kv = c.load(NO_SOCKET, false).join();

      remote.onUpload = () -> stored(version);
      kv.set("k", "b");
      assertEquals("COLLECTION_ROLLBACK", codeOf(assertThrows(CompletionException.class, () -> c.flush().join())));
      assertTrue(kv.hasPending());
      assertEquals(5, c.getVersion());
    }

    CollectionController created = CollectionController.createNew("c", "KV", null, "member"); // holds no hash to compare
    assertEquals("COLLECTION_ROLLBACK", codeOf(assertThrows(CodedException.class, () -> created.setInitialVersion(0, created.serialize()))));
  }

  @Test
  void aPullTakesNoOtherSaveUnderTheVersionItHolds() {
    FakeRemote remote = new FakeRemote();
    Tasker.DownloadResult loaded = blob("k", "mine", 5);
    remote.onDownload = () -> CompletableFuture.completedFuture(loaded);
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();

    assertFalse(c.pullIfNewer(6).join()); // a replica behind the frame: the save held, nothing to take
    remote.onDownload = () -> CompletableFuture.completedFuture(blob("k", "other", 5));
    assertEquals("COLLECTION_ROLLBACK", codeOf(assertThrows(CompletionException.class, () -> c.pullIfNewer(6).join())));
    assertEquals("mine", kv.get("k"));

    // A save of its own is the one held from then on.
    remote.onUpload = () -> stored(6);
    kv.set("k", "mine too");
    c.flush().join();
    byte[] sent = (byte[]) remote.uploaded().get(0)[0];
    remote.onDownload = () -> CompletableFuture.completedFuture(new Tasker.DownloadResult("e", sent, 6));
    assertFalse(c.pullIfNewer(7).join());
    remote.onDownload = () -> CompletableFuture.completedFuture(blob("k", "other", 6));
    assertEquals("COLLECTION_ROLLBACK", codeOf(assertThrows(CompletionException.class, () -> c.pullIfNewer(7).join())));
    assertEquals("mine too", kv.get("k"));
  }

  @Test
  void aPullHoldsTheSaveItMerged() {
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob("k", "mine", 5));
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();

    Tasker.DownloadResult theirs = blob("KV", "k", "theirs", 6, 5);
    remote.onDownload = () -> CompletableFuture.completedFuture(theirs);
    assertTrue(c.pullIfNewer(6).join());
    assertFalse(c.pullIfNewer(7).join()); // a replica behind the frame: the save held
    remote.onDownload = () -> CompletableFuture.completedFuture(blob("KV", "k", "other", 6, 5));
    assertEquals("COLLECTION_ROLLBACK", codeOf(assertThrows(CompletionException.class, () -> c.pullIfNewer(7).join())));
    assertEquals("theirs", kv.get("k"));
  }

  @Test
  void anUploadOvertakenByAPullLowersNothingTheNextPullMustFollow() {
    // The gateway answers ours as 6 after a pull brought 9: an old save built on 6 must not then pass as newer.
    FakeRemote remote = new FakeRemote();
    AtomicReference<Tasker.DownloadResult> server = new AtomicReference<>(blob("k", "a", 5));
    remote.onDownload = () -> CompletableFuture.completedFuture(server.get());
    CompletableFuture<Tasker.UploadResult> upload = new CompletableFuture<>();
    remote.onUpload = () -> upload;
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("k", "b");
    CompletableFuture<Void> saving = c.save();
    server.set(blob("KV", "k", "latest", 9, 8));
    c.pullIfNewer(9).join();
    upload.complete(new Tasker.UploadResult(6, "e", 0, 0));
    saving.join();

    server.set(blob("KV", "k", "old", 10, 6));
    assertEquals("COLLECTION_ROLLBACK", codeOf(assertThrows(CompletionException.class, () -> c.pullIfNewer(10).join())));
    assertEquals(9, c.getVersion());
    assertEquals("latest", kv.get("k"), "the old save was merged");
    c.dispose();
  }

  @Test
  void aPullOfTheVersionAnUploadIsThenGivenMustHaveBroughtThatUpload() {
    for (boolean honest : new boolean[] {true, false}) {
      FakeRemote remote = new FakeRemote();
      AtomicReference<Tasker.DownloadResult> server = new AtomicReference<>(blob("k", "a", 5));
      remote.onDownload = () -> CompletableFuture.completedFuture(server.get());
      CompletableFuture<Tasker.UploadResult> upload = new CompletableFuture<>();
      remote.onUpload = () -> upload;
      CollectionController c = collection(remote);
      KVContent kv = c.load(NO_SOCKET, false).join();
      kv.set("k", "b");
      CompletableFuture<Void> saving = c.save();
      // The frame for 6 beats the gateway's answer. 6 is ours, or a save on 5 that lost the compare-and-swap to ours.
      byte[] ours = (byte[]) remote.uploaded().get(0)[0];
      server.set(honest ? new Tasker.DownloadResult("e", ours, 6) : blob("KV", "k", "theirs", 6, 5));
      c.pullIfNewer(6).join();
      upload.complete(new Tasker.UploadResult(6, "e", 0, 0));

      if (honest) {
        saving.join();
        assertNull(kv.getPendingChanges());
      } else {
        assertEquals("COLLECTION_ROLLBACK", codeOf(assertThrows(CompletionException.class, saving::join)));
        assertEquals(Collections.singleton("k"), kv.getPendingChanges().keySet(), "refused, the edit stays pending");
      }
      assertEquals(6, c.getVersion());
      c.dispose();
    }
  }

  @Test
  void twoLoadsAtOnceShareOneDownloadAndOneContent() throws Exception {
    // Two contents would leave every edit made to the one the controller did not keep unsaved.
    for (int round = 0; round < 200; round++) {
      FakeRemote remote = new FakeRemote();
      CompletableFuture<Tasker.DownloadResult> download = new CompletableFuture<>();
      remote.onDownload = () -> download;
      CollectionController c = collection(remote);
      CyclicBarrier together = new CyclicBarrier(2);
      List<CompletableFuture<KVContent>> loads = Collections.synchronizedList(new ArrayList<>());
      Runnable load = () -> {
        try {
          together.await();
          loads.add(c.load(NO_SOCKET, false));
        } catch (Exception e) {
          throw new IllegalStateException(e);
        }
      };
      Thread one = new Thread(load), other = new Thread(load);
      one.start();
      other.start();
      one.join();
      other.join();
      download.complete(blob("k", "v", 3));

      assertEquals(1, remote.downloads.get());
      assertSame(loads.get(0).join(), loads.get(1).join());
      assertEquals("v", loads.get(0).join().get("k"));
      assertEquals(3, c.getVersion());
    }
  }

  @Test
  void aFailedFirstLoadIsTriedAgain() {
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> refused("offline", "NETWORK");
    CollectionController c = collection(remote);
    assertThrows(CompletionException.class, () -> c.load(NO_SOCKET, false).join());

    remote.onDownload = () -> CompletableFuture.completedFuture(blob("k", "v", 1));
    assertEquals("v", c.load(NO_SOCKET, false).join().get("k"));
    assertEquals(2, remote.downloads.get());
  }

  @Test
  void aLoadFillsTheContentThatIsAlreadyThere() {
    // serialize() on a collection whose load is still on its way makes an empty content; the load
    // must fill that one, not swap it for another that the first holder never sees.
    FakeRemote remote = new FakeRemote();
    CompletableFuture<Tasker.DownloadResult> download = new CompletableFuture<>();
    remote.onDownload = () -> download;
    CollectionController c = collection(remote);
    CompletableFuture<KVContent> loading = c.load(NO_SOCKET, false);
    c.serialize();
    KVContent early = c.content();

    download.complete(blob("k", "v", 4));

    assertSame(early, loading.join());
    assertEquals("v", early.get("k"));
    assertEquals(4, c.getVersion());
  }

  @Test
  void aSaveUploadsOnceAndForgetsWhatItUploaded() {
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob(null, null, 1));
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("a", 1L);

    c.flush().join();
    c.flush().join();

    assertEquals(1, remote.uploaded().size());
    assertEquals(1, remote.uploaded().get(0)[1], "pinned to the version it was loaded at");
    assertNull(kv.getPendingChanges());
    assertEquals(2, c.getVersion());
  }

  @Test
  void aSaveWaitsForTheOneInFlight() {
    // The content forgets what an upload carried only while no later save has begun.
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob(null, null, 1));
    CompletableFuture<Tasker.UploadResult> first = new CompletableFuture<>();
    remote.onUpload = () -> first;
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("a", 1L);
    c.save();
    kv.set("b", 2L);
    CompletableFuture<Void> second = c.save();
    assertEquals(1, remote.uploaded().size());

    remote.onUpload = () -> stored(3);
    first.complete(new Tasker.UploadResult(2, "e", 0, 0));
    second.join();

    List<Object[]> uploads = remote.uploaded();
    assertEquals(2, uploads.size());
    assertEquals(2, uploads.get(1)[1], "pinned to what the first one stored");
    assertNull(kv.getPendingChanges());
    assertEquals(3, c.getVersion());
  }

  @Test
  void savesAskedForByTheThousandDuringAnUploadGoAsOne() throws Exception {
    // Run one inside the other as the upload ended, they overflowed the stack, and no save ran again.
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob(null, null, 1));
    CompletableFuture<Tasker.UploadResult> first = new CompletableFuture<>();
    remote.onUpload = () -> first;
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("a", 1L);
    c.save();
    List<CompletableFuture<Void>> asked = new ArrayList<>();
    for (long i = 0; i < 10_000; i++) {
      kv.set("b", i);
      asked.add(c.save());
    }
    remote.onUpload = () -> stored(3);

    first.complete(new Tasker.UploadResult(2, "e", 0, 0));

    for (CompletableFuture<Void> save : asked) save.get(3, TimeUnit.SECONDS);
    List<Object[]> uploads = remote.uploaded();
    assertEquals(2, uploads.size());
    assertEquals(9_999L, contentOf(uploads.get(1)[0]).get("b"));
    assertNull(kv.getPendingChanges());
  }

  @Test
  void aSaveItsCallerCancelsHoldsUpNoLaterOne() throws Exception {
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob(null, null, 1));
    CompletableFuture<Tasker.UploadResult> first = new CompletableFuture<>();
    remote.onUpload = () -> first;
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("a", 1L);
    c.save().cancel(false);
    kv.set("b", 2L);
    c.save().cancel(false);
    c.save().cancel(false); // shares the one before
    CompletableFuture<Void> shared = c.save();
    assertEquals(1, remote.uploaded().size(), "the second save waits for the first one's upload");
    remote.onUpload = () -> stored(3);

    first.complete(new Tasker.UploadResult(2, "e", 0, 0));

    shared.get(3, TimeUnit.SECONDS);
    assertNull(kv.getPendingChanges());
    assertEquals(3, c.getVersion());
  }

  @Test
  void aFlushThatMeetsANewerVersionMergesAndUploadsAgainBeforeItCompletes() {
    // Whoever flushes and then logs out must be able to rely on it: completed means stored.
    FakeRemote remote = new FakeRemote();
    AtomicReference<Tasker.DownloadResult> server = new AtomicReference<>(blob(null, null, 1));
    remote.onDownload = () -> CompletableFuture.completedFuture(server.get());
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("a", 1L);
    server.set(blob("other", "device", 2)); // another device stored version 2 first
    AtomicInteger asked = new AtomicInteger();
    remote.onUpload = () -> asked.incrementAndGet() == 1 ? refused("CAS VERSION_MISMATCH: expected 1", "VERSION_MISMATCH") : stored(3);

    c.flush().join();

    List<Object[]> uploads = remote.uploaded();
    assertEquals(2, uploads.size());
    assertEquals(2, uploads.get(1)[1], "the second one is pinned to what the pull brought");
    assertEquals("device", contentOf(uploads.get(1)[0]).get("other"));
    assertEquals(1L, contentOf(uploads.get(1)[0]).get("a"));
    assertNull(kv.getPendingChanges());
    assertEquals(3, c.getVersion());
    c.dispose();
  }

  @Test
  void aSaveThatNeverWinsFailsAndKeepsItsEdits() {
    FakeRemote remote = new FakeRemote();
    AtomicInteger version = new AtomicInteger(1);
    remote.onDownload = () -> CompletableFuture.completedFuture(blob("v", (long) version.incrementAndGet(), version.get()));
    remote.onUpload = () -> refused("CAS VERSION_MISMATCH", "VERSION_MISMATCH");
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("a", 1L);

    assertEquals("VERSION_MISMATCH", codeOf(assertThrows(CompletionException.class, () -> c.flush().join())));
    assertEquals(3, remote.uploaded().size(), "a few tries, not for ever");
    assertEquals(4, remote.downloads.get(), "the load, and a pull after every lost try: the last one too, which queues the later save");
    assertEquals(Collections.singleton("a"), kv.getPendingChanges().keySet());
    c.dispose();
  }

  @Test
  void anUploadOvertakenByAPullGivesWayToWhatThePullBrought() {
    // Ours is stored as 6; another device then stores 7 over it; the pull of 7 lands before our upload reports back.
    FakeRemote remote = new FakeRemote();
    AtomicReference<Tasker.DownloadResult> server = new AtomicReference<>(blob("k", "a", 5));
    remote.onDownload = () -> CompletableFuture.completedFuture(server.get());
    CompletableFuture<Tasker.UploadResult> upload = new CompletableFuture<>();
    remote.onUpload = () -> upload;
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("k", "b");
    CompletableFuture<Void> saving = c.save();
    server.set(blob("k", "c", 7));
    c.pullIfNewer(7).join(); // merged with our edit still pending: b laid over c
    assertEquals("b", kv.get("k"));
    // Gone by the time the gateway answers: from here b would go out with the next save, over c.
    remote.onDownload = () -> refused("offline", "NETWORK");

    upload.complete(new Tasker.UploadResult(6, "e", 0, 0));
    saving.join();

    assertEquals("c", kv.get("k"), "the later version wins the key both changed");
    assertEquals(7, c.getVersion());
    assertNull(kv.getPendingChanges());
    assertFalse(c.hasFailedSave());
    c.dispose();
  }

  // The "VFS collection" cases of sdk-ts tests/cache.test.ts; the cache one has no port (no cache here).

  @Test
  void aDriveIndexKeepsARenameFromAnotherDeviceAndAnEditFromThisOne() {
    FakeRemote remote = new FakeRemote();
    AtomicReference<Tasker.DownloadResult> server = new AtomicReference<>(blob("VFS", NODE, file(), 3));
    remote.onDownload = () -> CompletableFuture.completedFuture(server.get());
    CollectionController c = collection(remote, "VFS");
    KVContent drive = c.load(NO_SOCKET, false).join();

    drive.patch(NODE, Json.obj("s", 2L, "v", 2L));
    server.set(blob("VFS", NODE, file("n", "b.txt"), 4));
    c.pullIfNewer(4).join();

    assertEquals(file("n", "b.txt", "s", 2L, "v", 2L), drive.get(NODE));
    c.dispose();
  }

  @Test
  void aDriveIndexKeepsARenameFromAnotherDeviceOfANodeChangedHereWhileItsFirstSaveRan() {
    FakeRemote remote = new FakeRemote();
    AtomicReference<Tasker.DownloadResult> server = new AtomicReference<>(blob("VFS", null, null, 3));
    remote.onDownload = () -> CompletableFuture.completedFuture(server.get());
    CompletableFuture<Tasker.UploadResult> upload = new CompletableFuture<>();
    remote.onUpload = () -> upload;
    CollectionController c = collection(remote, "VFS");
    KVContent drive = c.load(NO_SOCKET, false).join();

    drive.set(NODE, file());
    CompletableFuture<Void> saving = c.flush();
    drive.patch(NODE, Json.obj("s", 2L, "v", 2L));
    upload.complete(new Tasker.UploadResult(4, "e", 0, 0));
    saving.join();
    server.set(blob("VFS", NODE, file("n", "b.txt"), 5));
    c.pullIfNewer(5).join();

    assertEquals(file("n", "b.txt", "s", 2L, "v", 2L), drive.get(NODE));
    c.dispose();
  }

  @Test
  void aCollectionTypeThatHasNoContentYetIsRefused() {
    CodedException refused =
        assertThrows(CodedException.class, () -> CollectionController.createNew("c", "LIST", null, "member"));
    assertEquals("UNSUPPORTED_COLLECTION_TYPE", refused.getCode());
  }

  @Test
  void nothingIsSavedLoadedOrScheduledAfterDispose() {
    // Logout disposes every collection: an edit still waiting for its save must not leave the device,
    // and nobody may be told it was saved.
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob(null, null, 1));
    CollectionController c = collection(remote);
    c.syncDebounceMs = 60_000; // looked at, never waited for
    KVContent kv = c.load(NO_SOCKET, true).join(); // auto-sync on: an edit queues a save
    kv.set("a", 1L);
    ScheduledFuture<?> queued = c.syncTask;
    CompletableFuture<Tasker.DownloadResult> late = new CompletableFuture<>();
    remote.onDownload = () -> late;
    CompletableFuture<Boolean> pulling = c.pullIfNewer(9);

    c.dispose();
    late.complete(blob("theirs", 1L, 9));
    assertFalse(pulling.join());
    assertNull(kv.get("theirs"), "merged after dispose");
    kv.set("b", 2L);

    assertTrue(queued.isCancelled());
    assertNull(c.syncTask, "scheduled after dispose");
    assertEquals("DISPOSED", codeOf(assertThrows(CompletionException.class, () -> c.flush().join())));
    assertEquals("DISPOSED", codeOf(assertThrows(CompletionException.class, () -> c.load(NO_SOCKET, true).join())));
    assertEquals(false, c.pullIfNewer(9).join());
    assertTrue(remote.uploaded().isEmpty());
    assertEquals(2, remote.downloads.get(), "the load, and the pull from before");
  }

  @Test
  void aPullWhoseListenerDisposesSchedulesNoSave() {
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob(null, null, 1));
    CollectionController c = collection(remote);
    c.syncDebounceMs = 60_000; // looked at, never waited for
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("a", 1L);
    kv.data.onChange(m -> c.dispose());
    remote.onDownload = () -> CompletableFuture.completedFuture(blob("theirs", 1L, 2));

    assertTrue(c.pullIfNewer(2).join());

    assertNull(c.syncTask, "an edit must not leave the device after logout");
  }

  @Test
  void aBlobIsNeverPinnedToAVersionItDoesNotHold() throws InterruptedException {
    // A save reading the data before a pull and the version after it would upload the old data over the new.
    // Every stored version n holds v = n, so an upload pinned to n must carry v = n too.
    FakeRemote remote = new FakeRemote();
    AtomicInteger serverVersion = new AtomicInteger(1);
    remote.onDownload = () -> {
      int v = serverVersion.get();
      return CompletableFuture.completedFuture(blob("v", (long) v, v));
    };
    remote.onUpload = () -> refused("down", "NETWORK"); // nothing is ever stored: only pulls move the version
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();

    int pulls = 4_000;
    Thread puller =
        new Thread(
            () -> {
              for (int v = 2; v <= pulls; v++) {
                serverVersion.set(v);
                c.pullIfNewer(v).join();
              }
            });
    Thread saver =
        new Thread(
            () -> {
              for (long i = 0; c.getVersion() < pulls; i++) {
                kv.set("local", i);
                c.save().exceptionally(e -> null).join();
              }
            });
    puller.start();
    saver.start();
    puller.join();
    saver.join();
    c.dispose(); // a pull queued a later save: it must not fire into the checks below or the next test

    List<Object[]> uploads = remote.uploaded();
    assertTrue(uploads.size() > 0);
    for (Object[] upload : uploads) {
      assertEquals(((Integer) upload[1]).longValue(), contentOf(upload[0]).get("v"), "pinned to " + upload[1]);
    }
  }

  @Test
  void autoSyncRetriesTransientSaveErrorsWithBackoffAndStopsOnPermanentErrors() throws Exception {
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob("a", 1L, 1));
    AtomicInteger attempts = new AtomicInteger();
    remote.onUpload =
        () -> {
          int n = attempts.incrementAndGet();
          if (n == 1) return refused("reauth busy", "REAUTH_TRANSIENT");
          if (n == 2) return refused("head PUT failed: 503", "HTTP_503");
          if (n == 3) {
            CompletableFuture<Tasker.UploadResult> io = new CompletableFuture<>();
            io.completeExceptionally(new IOException("offline"));
            return io;
          }
          return stored(2);
        };
    CollectionController c = collection(remote);
    c.syncDebounceMs = 15;
    KVContent kv = c.load(NO_SOCKET, true).join();

    kv.set("a", 2L);
    long deadline = System.currentTimeMillis() + 5_000;
    while (kv.hasPending() && System.currentTimeMillis() < deadline) Thread.sleep(10);

    assertEquals(4, attempts.get());
    assertFalse(kv.hasPending());
    assertFalse(c.hasFailedSave());
    assertEquals(2, c.getVersion());

    // Permanent errors (UNAUTHORIZED / STORAGE_FULL) never schedule a retry timer.
    remote.onUpload = () -> refused("Unauthorized", "UNAUTHORIZED");
    kv.set("a", 3L);
    assertEquals("UNAUTHORIZED", codeOf(assertThrows(CompletionException.class, () -> c.flush().join())));
    assertTrue(c.hasFailedSave());
    assertTrue(c.syncTask == null || c.syncTask.isCancelled(), "permanent error must not schedule a retry");
    c.dispose();
  }

  @Test
  void theRetryAfterAConflictTakesOverTheSaveItsPullScheduled() {
    // The pull schedules a save for the edits still pending; the retry carries them. Refused for good, that
    // save must not try them again.
    FakeRemote remote = new FakeRemote();
    AtomicReference<Tasker.DownloadResult> server = new AtomicReference<>(blob(null, null, 1));
    remote.onDownload = () -> CompletableFuture.completedFuture(server.get());
    CollectionController c = collection(remote);
    c.syncDebounceMs = 60_000; // looked at, never waited for
    c.load(NO_SOCKET, false).join().set("a", 1L);
    server.set(blob("other", "device", 2));
    AtomicInteger asked = new AtomicInteger();
    remote.onUpload = () -> asked.incrementAndGet() == 1 ? refused("CAS VERSION_MISMATCH", "VERSION_MISMATCH") : refused("Unauthorized", "UNAUTHORIZED");

    assertEquals("UNAUTHORIZED", codeOf(assertThrows(CompletionException.class, () -> c.flush().join())));

    assertEquals(2, remote.uploaded().size());
    assertTrue(c.syncTask.isCancelled());
    c.dispose();
  }

  @Test
  void aQueuedSaveTakesOverTheRetryTheFailedOneBeforeItScheduled() {
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob(null, null, 1));
    CompletableFuture<Tasker.UploadResult> first = new CompletableFuture<>();
    remote.onUpload = () -> first;
    CollectionController c = collection(remote);
    c.syncDebounceMs = 60_000; // looked at, never waited for
    KVContent kv = c.load(NO_SOCKET, true).join(); // auto-sync: a failure that passes by itself is tried again
    kv.set("a", 1L);
    c.flush();
    CompletableFuture<Void> queued = c.flush();
    remote.onUpload = () -> refused("Unauthorized", "UNAUTHORIZED");

    first.completeExceptionally(new IOException("offline")); // a retry is scheduled, then the queued save runs

    assertEquals("UNAUTHORIZED", codeOf(assertThrows(CompletionException.class, queued::join)));
    assertEquals(2, remote.uploaded().size());
    assertTrue(c.syncTask.isCancelled(), "the queued save carried what the retry was for");
    c.dispose();
  }

  @Test
  void aQueuedSaveThatCannotSerializeLeavesNoRetryScheduledBeforeIt() {
    // A value no save can carry fails for good, like a refusal: no timer is left to fail it again.
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob(null, null, 1));
    CompletableFuture<Tasker.UploadResult> first = new CompletableFuture<>();
    remote.onUpload = () -> first;
    CollectionController c = collection(remote);
    c.syncDebounceMs = 60_000; // looked at, never waited for
    KVContent kv = c.load(NO_SOCKET, true).join();
    Map<String, Object> nested = new HashMap<>();
    kv.set("a", nested);
    c.flush();
    CompletableFuture<Void> queued = c.flush();
    nested.put("n", Double.NaN); // changed after set() checked it: only the queued save finds out

    first.completeExceptionally(new IOException("offline")); // a retry is scheduled, then the queued save runs

    assertEquals("UNSAVEABLE_VALUE", codeOf(assertThrows(CompletionException.class, queued::join)));
    assertEquals(1, remote.uploaded().size());
    assertTrue(c.syncTask.isCancelled());
    c.dispose();
  }

  /** How many uploads a flush makes when the gateway refuses each with {@code code}, worded {@code message}. */
  private static int uploadsOfAFlushRefusedWith(String message, String code) {
    FakeRemote remote = new FakeRemote();
    Tasker.DownloadResult held = blob(null, null, 1); // one save: each pull of it must hash as the load did
    remote.onDownload = () -> CompletableFuture.completedFuture(held);
    remote.onUpload = () -> refused(message, code);
    CollectionController c = collection(remote);
    c.load(NO_SOCKET, false).join().set("a", 1L);
    assertEquals(code, codeOf(assertThrows(CompletionException.class, () -> c.flush().join())));
    c.dispose();
    return remote.uploaded().size();
  }

  @Test
  void onlyAnUploadRefusedWithAConflictCodePullsAndUploadsAgain() {
    assertEquals(3, uploadsOfAFlushRefusedWith("Multi-chunk upload CAS failed after retries", "CAS_FAILED"));
    // The words alone make no conflict: no pull merges anything that could resolve these.
    assertEquals(1, uploadsOfAFlushRefusedWith("head PUT failed: 400 (CAS header)", "HTTP_400"));
    assertEquals(1, uploadsOfAFlushRefusedWith("Unauthorized: VERSION_MISMATCH", "UNAUTHORIZED"));
  }

  @Test
  void aSaveTheFirstLoadOvertookIsStoredWithoutAFailure() {
    // A gateway took a save pinned to 0 while the load it served brought a later version: no pull holds that one.
    FakeRemote remote = new FakeRemote();
    CompletableFuture<Tasker.DownloadResult> download = new CompletableFuture<>();
    remote.onDownload = () -> download;
    CompletableFuture<Tasker.UploadResult> upload = new CompletableFuture<>();
    remote.onUpload = () -> upload;
    CollectionController c = collection(remote);
    c.load(NO_SOCKET, false);
    c.serialize(); // an empty content, ahead of the load
    KVContent kv = c.content();
    kv.set("a", 1L);
    CompletableFuture<Void> saving = c.save();
    download.complete(blob("b", 2L, 5));

    upload.complete(new Tasker.UploadResult(1, "e", 0, 0));

    saving.join();
    assertFalse(c.hasFailedSave());
    assertEquals(5, c.getVersion());
    assertEquals(2L, kv.get("b"));
    assertNull(kv.getPendingChanges());
  }

  @Test
  void aSaveQueuedBehindAnOvertakenUploadIsPinnedToWhatThePullBroughtAndCarriesOnlyItsOwnEdit() {
    FakeRemote remote = new FakeRemote();
    AtomicReference<Tasker.DownloadResult> server = new AtomicReference<>(blob("k", "a", 5));
    remote.onDownload = () -> CompletableFuture.completedFuture(server.get());
    CompletableFuture<Tasker.UploadResult> upload = new CompletableFuture<>();
    remote.onUpload = () -> upload;
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("k", "b");
    c.save();
    server.set(blob("k", "c", 7));
    c.pullIfNewer(7).join(); // b laid over c while the upload of b is on its way
    kv.set("x", 1L);
    CompletableFuture<Void> queued = c.save();
    remote.onUpload = () -> stored(8);

    upload.complete(new Tasker.UploadResult(6, "e", 0, 0));
    queued.join();

    List<Object[]> uploads = remote.uploaded();
    assertEquals(2, uploads.size());
    assertEquals(7, uploads.get(1)[1], "pinned to what the pull brought");
    assertEquals("c", contentOf(uploads.get(1)[0]).get("k"), "the later version wins the key both changed");
    assertEquals(1L, contentOf(uploads.get(1)[0]).get("x"));
    assertNull(kv.getPendingChanges());
    assertEquals(8, c.getVersion());
    c.dispose();
  }

  @Test
  void aSaveThatCannotSerializeFailsAndLetsTheSaveQueuedBehindItRun() throws Exception {
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob(null, null, 1));
    CompletableFuture<Tasker.UploadResult> first = new CompletableFuture<>();
    remote.onUpload = () -> first;
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    kv.set("a", 1L);
    c.save();
    Map<String, Object> nested = new HashMap<>();
    kv.set("b", nested);
    nested.put("n", Double.NaN); // changed after set() checked it: only a save finds out
    CompletableFuture<Void> unsaveable = c.save();
    CompletableFuture<Void> behind = c.save();
    remote.onUpload = () -> stored(3);

    first.complete(new Tasker.UploadResult(2, "e", 0, 0));

    assertEquals("UNSAVEABLE_VALUE", codeOf(assertThrows(ExecutionException.class, () -> unsaveable.get(5, TimeUnit.SECONDS)).getCause()));
    assertEquals("UNSAVEABLE_VALUE", codeOf(assertThrows(ExecutionException.class, () -> behind.get(5, TimeUnit.SECONDS)).getCause()));
    nested.put("n", 1L);
    c.save().get(5, TimeUnit.SECONDS);
    assertEquals(2, remote.uploaded().size());
    assertNull(kv.getPendingChanges(), "nothing the failed saves held back is lost");
    c.dispose();
  }

  @Test
  void aSaveAskedForOnceTheOneBeforeHasReadTheEditsIsASaveOfItsOwn() throws Exception {
    // Shared with the save whose blob is made already, the edit would be told saved and never uploaded.
    FakeRemote remote = new FakeRemote();
    remote.onDownload = () -> CompletableFuture.completedFuture(blob(null, null, 1));
    CollectionController c = collection(remote);
    KVContent kv = c.load(NO_SOCKET, false).join();
    AtomicReference<CompletableFuture<Void>> later = new AtomicReference<>();
    remote.onUpload =
        () -> {
          remote.onUpload = () -> stored(3);
          kv.set("b", 2L); // the first save has read the edits: this one is not among them
          later.set(c.save());
          return stored(2);
        };
    kv.set("a", 1L);

    c.save().get(3, TimeUnit.SECONDS);
    later.get().get(3, TimeUnit.SECONDS);

    List<Object[]> uploads = remote.uploaded();
    assertEquals(2, uploads.size());
    assertEquals(2L, contentOf(uploads.get(1)[0]).get("b"));
    assertNull(kv.getPendingChanges());
  }
}

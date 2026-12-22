package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.shared.Json;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ScheduledFuture;
import org.junit.jupiter.api.Test;

/**
 * The WS watch plane ({@link Tasker#route}, {@link Tasker#catchUp}). {@code vault:event} frames are
 * live-only: a phone that dozed through another device's edit never receives that frame, so
 * without the open-time catch-up its collections stay stale until something reloads them — which
 * is exactly what the launcher used to paper over by re-downloading every collection on resume.
 */
class TaskerWatchTest {

  /** Records the version each refresh was asked for (null = "unknown, probe"). */
  private static final class Rec implements Tasker.Watch {
    final List<Integer> calls = new ArrayList<>();
    final boolean changed;

    Rec(boolean changed) {
      this.changed = changed;
    }

    @Override
    public CompletableFuture<Boolean> refresh(Integer knownVersion) {
      calls.add(knownVersion);
      return CompletableFuture.completedFuture(changed);
    }
  }

  private static Tasker live() {
    return new Tasker("http://localhost", new Connection("http://localhost", null, null, () -> null, null));
  }

  @Test
  void framesReachOnlyTheirWatchWithTheAnnouncedVersion() {
    Tasker t = live();
    Rec manifest = new Rec(false);
    Rec notes = new Rec(false);
    t.hook("v1", manifest).files.put("notes", notes);

    t.route(Json.obj("vaultId", "v1", "kind", "blob_put", "fileId", "notes", "version", 7L));
    t.route(Json.obj("vaultId", "v1", "kind", "head_changed", "fileId", "notes", "head", 8L));
    t.route(Json.obj("vaultId", "v1", "kind", "manifest_updated", "version", 3L));
    // Other vault, unwatched file, fileless presence: no request may follow.
    t.route(Json.obj("vaultId", "v2", "kind", "blob_put", "fileId", "notes", "version", 9L));
    t.route(Json.obj("vaultId", "v1", "kind", "blob_put", "fileId", "other", "version", 1L));
    t.route(Json.obj("vaultId", "v1", "kind", "presence", "members", new ArrayList<>()));

    // The version rides along so a watch can skip a change it already holds (its own upload).
    assertEquals(Arrays.asList(7, 8), notes.calls);
    assertEquals(Arrays.asList(3), manifest.calls);
  }

  @Test
  void reopenProbesEverythingWatched() {
    Tasker t = live();
    Rec manifest = new Rec(false);
    Rec notes = new Rec(false);
    Rec history = new Rec(false);
    Tasker.VaultWatch w = t.hook("v1", manifest);
    w.files.put("notes", notes);
    w.files.put("history", history);

    t.catchUp();

    // null = no frame to trust: each watch must probe the server itself.
    List<Integer> probe = new ArrayList<>();
    probe.add(null);
    assertEquals(probe, manifest.calls);
    assertEquals(probe, notes.calls);
    assertEquals(probe, history.calls);
  }

  @Test
  void onlyMergedRemoteStateNotifiesTheApp() {
    Tasker t = live();
    List<String> notified = new ArrayList<>();
    t.onRemoteChange(notified::add);
    Tasker.VaultWatch w = t.hook("v1", new Rec(true));
    w.files.put("unchanged", new Rec(false));
    w.files.put("changed", new Rec(true));

    t.catchUp();

    // An up-to-date probe must stay silent, or every reconnect would trigger an app-side sync;
    // the id tells each consumer whether the change is theirs (null = the manifest).
    assertEquals(Arrays.asList(null, "changed"), notified);
  }

  private static CompletableFuture<Boolean> failed(Throwable e) {
    CompletableFuture<Boolean> f = new CompletableFuture<>();
    f.completeExceptionally(e);
    return f;
  }

  @Test
  void aRefreshTheGatewayDidNotAnswerIsAskedAgainAndOneItRefusedIsNot() {
    List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
    Connection c = ConnectionRecoveryTest.fakeConnection(sockets);
    sockets.get(0).open(); // a retry waits for an open socket: a closed one catches up when it reopens
    Tasker t = new Tasker("http://localhost", c);
    List<Integer> unanswered = new CopyOnWriteArrayList<>();
    List<Integer> refused = new CopyOnWriteArrayList<>();
    Tasker.VaultWatch w = t.hook("v1", new Rec(false));
    w.files.put("notes", known -> {
      unanswered.add(known);
      return unanswered.size() == 1 ? failed(new IOException("offline")) : CompletableFuture.completedFuture(false);
    });
    w.files.put("history", known -> {
      refused.add(known);
      return failed(new CodedException("no", "HTTP_403"));
    });

    t.route(Json.obj("vaultId", "v1", "kind", "blob_put", "fileId", "notes", "version", 7L));
    t.route(Json.obj("vaultId", "v1", "kind", "blob_put", "fileId", "history", "version", 7L));

    assertEquals(Collections.singleton(w.files.get("notes")), t.retries.keySet());
    ((Runnable) t.retries.get(w.files.get("notes"))).run(); // now, not when its time comes
    assertEquals(Arrays.asList(7, 7), unanswered); // asked again for the version the frame announced
    assertEquals(Arrays.asList(7), refused);
    c.stop();
  }

  @Test
  void destroyLeavesNoRetryAndARefreshStillOnItsWayTellsNoListener() {
    Tasker t = live();
    List<String> told = new CopyOnWriteArrayList<>();
    t.onRemoteChange(told::add);
    CompletableFuture<Boolean> merging = new CompletableFuture<>();
    CompletableFuture<Boolean> cut = new CompletableFuture<>();
    Tasker.VaultWatch w = t.hook("v1", known -> merging);
    w.files.put("notes", known -> failed(new IOException("offline"))); // a retry waits for this one
    w.files.put("history", known -> cut);
    t.catchUp();
    assertEquals(1, t.retries.size());
    ScheduledFuture<?> waiting = t.retries.values().iterator().next();

    t.destroy();
    merging.complete(true); // merged after all
    cut.completeExceptionally(new IOException("Canceled")); // as Account.destroy() fails what is on its way
    t.route(Json.obj("vaultId", "v1", "kind", "blob_put", "fileId", "notes", "version", 7L));

    assertTrue(waiting.isCancelled());
    assertTrue(t.retries.isEmpty(), "nothing is asked again");
    assertEquals(Collections.emptyList(), told);
  }
}

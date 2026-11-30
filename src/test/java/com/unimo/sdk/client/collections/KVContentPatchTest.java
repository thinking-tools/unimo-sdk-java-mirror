package com.unimo.sdk.client.collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.unimo.sdk.client.collections.KVContent.Op;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.shared.Json;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/** Same cases as sdk-ts {@code tests/kv.test.ts}, "KVContent.patch" and "KVContent changes". */
class KVContentPatchTest {

  /** A content holding the one key {@code f}, or nothing for a null value. */
  private static KVContent files(Map<String, Object> f) {
    return f == null ? new KVContent() : new KVContent(Json.obj("f", f));
  }

  @Test
  void keepsAFieldAnotherDeviceChangedARenameHereAndAnEditThereBothLand() {
    KVContent local = files(Json.obj("n", "a.txt", "s", 1L));
    local.patch("f", Json.obj("n", "b.txt"));
    local.merge(files(Json.obj("n", "a.txt", "s", 2L)));
    assertEquals(Json.obj("f", Json.obj("n", "b.txt", "s", 2L)), local.data.get());
  }

  @Test
  void givesWayToADeleteOnAnotherDeviceAndIsNoLongerPending() {
    KVContent local = files(Json.obj("n", "a.txt"));
    local.patch("f", Json.obj("n", "b.txt"));
    local.merge(files(null));
    assertEquals(Collections.emptyMap(), local.data.get());
    assertFalse(local.hasPending());
  }

  @Test
  void staysASetWhileTheKeyWasNeverSavedSoTheWholeValueSurvivesAMerge() {
    KVContent local = files(null);
    local.set("f", Json.obj("n", "a.txt"));
    local.patch("f", Json.obj("s", 3L));
    local.merge(files(null));
    assertEquals(Json.obj("f", Json.obj("n", "a.txt", "s", 3L)), local.data.get());
  }

  @Test
  void keepsPendingOnlyWhatWasDoneDuringAnUploadSoALaterRenameElsewhereLands() {
    KVContent local = files(Json.obj("n", "a.txt"));
    local.patch("f", Json.obj("n", "b.txt"));
    Object save = local.beginSave();
    local.patch("f", Json.obj("s", 4L));
    local.clearPending(save);
    assertEquals(Json.obj("f", Json.obj("s", 4L)), local.getPendingChanges());
    local.merge(files(Json.obj("n", "c.txt")));
    assertEquals(Json.obj("f", Json.obj("n", "c.txt", "s", 4L)), local.data.get());
  }

  @Test
  void patchesAKeyWhoseFirstSaveIsRunningTheWholeValueUntilThatLandsThenOnlyThePatch() {
    KVContent local = files(null);
    local.set("f", Json.obj("n", "a.txt"));
    Object save = local.beginSave();
    local.patch("f", Json.obj("s", 4L));
    assertEquals(Json.obj("f", Json.obj("n", "a.txt", "s", 4L)), local.getPendingChanges());
    local.merge(files(null));
    assertEquals(Json.obj("f", Json.obj("n", "a.txt", "s", 4L)), local.data.get());
    local.clearPending(save);
    assertEquals(Json.obj("f", Json.obj("s", 4L)), local.getPendingChanges());
  }

  @Test
  void forgetsNothingForASaveThatALaterOneReplaced() {
    KVContent local = files(Json.obj("n", "a.txt"));
    local.patch("f", Json.obj("n", "b.txt"));
    Object first = local.beginSave();
    local.patch("f", Json.obj("s", 4L));
    Object second = local.beginSave();
    local.clearPending(first);
    assertEquals(Json.obj("f", Json.obj("n", "b.txt", "s", 4L)), local.getPendingChanges());
    local.clearPending(second);
    assertFalse(local.hasPending());
  }

  @Test
  void doesNothingForAKeyThatIsNotThereOrHoldsNoObject() {
    KVContent local = new KVContent(Json.obj("text", "plain"));
    assertFalse(local.patch("f", Json.obj("n", "x")));
    assertFalse(local.patch("text", Json.obj("n", "x"))); // Java only: TS types keep a patch off such a value
    assertFalse(local.hasPending());
  }

  @Test
  void notifiesOnceForABatchAndNamesTheKeysThatChanged() {
    KVContent local = new KVContent(Json.obj("a", 1L));
    List<String> told = new ArrayList<>();
    local.data.onChange(map -> told.add("data"));
    local.changes.onChange(keys -> told.add("changes " + new TreeSet<>(keys)));

    Set<String> changed = local.apply(Arrays.asList(Op.set("b", 2L), Op.delete("a"), Op.delete("gone")));

    assertEquals(Arrays.asList("data", "changes [a, b]"), told);
    assertEquals(Set.of("a", "b"), changed);
    assertEquals(Json.obj("b", 2L), local.data.get());
  }

  @Test
  void refusesABatchWithAKeyThatIsTooLongBeforeWritingAnyOfIt() {
    KVContent local = new KVContent();
    String tooLong = String.join("", Collections.nCopies(65, "k"));
    assertThrows(CodedException.class, () -> local.apply(Arrays.asList(Op.set("ok", 1L), Op.set(tooLong, 2L))));
    assertEquals(Collections.emptyMap(), local.data.get());
    assertFalse(local.hasPending());
  }

  @Test
  void namesOnlyTheKeysAMergeChangedWhateverOrderAValueArrivesIn() {
    KVContent local = new KVContent(Json.obj("same", Json.obj("x", 1L, "y", 2L), "changed", 1L, "removed", 1L));
    List<Set<String>> seen = new ArrayList<>();
    local.changes.onChange(seen::add);
    local.merge(new KVContent(Json.obj("same", Json.obj("y", 2L, "x", 1L), "changed", 2L, "added", 3L)));
    assertEquals(Collections.singletonList(Set.of("added", "changed", "removed")), seen);
  }
}

package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.unimo.sdk.crypto.CodedException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * Retry policy of the storage and manifest HTTP paths ({@link Tasker#withReauth}). Gateway tokens
 * expire after 2h while the WebSocket (validated only at upgrade) stays open, so an
 * unlocked-overnight phone keeps its socket but every storage GET/PUT starts 401ing.
 */
class TaskerReauthTest {

  private static ApiClient.ApiResponse resp(int status) {
    return new ApiClient.ApiResponse(status, new byte[0], new HashMap<>());
  }

  private static final class Rig {
    final int[] statuses;
    final VaultController.ReauthOutcome outcome;
    final AtomicReference<String> token = new AtomicReference<>("old");
    final AtomicInteger sends = new AtomicInteger();
    final AtomicInteger realReauths = new AtomicInteger();
    final List<String> sentTokens = new ArrayList<>();
    final List<String> reauthArgs = new ArrayList<>();
    Runnable onFirstSend;

    Rig(VaultController.ReauthOutcome outcome, int... statuses) {
      this.outcome = outcome;
      this.statuses = statuses;
    }

    CompletableFuture<ApiClient.ApiResponse> runAsync() {
      return Tasker.withReauth(
          token::get,
          tok -> {
            sentTokens.add(tok);
            int idx = sends.getAndIncrement();
            if (idx == 0 && onFirstSend != null) onFirstSend.run();
            return CompletableFuture.completedFuture(resp(statuses[idx]));
          },
          failedToken -> {
            reauthArgs.add(failedToken);
            if (failedToken != null && !failedToken.equals(token.get())) {
              return CompletableFuture.completedFuture(VaultController.ReauthOutcome.REFRESHED);
            }
            int n = realReauths.incrementAndGet();
            if (outcome == VaultController.ReauthOutcome.REFRESHED) {
              token.set(n == 1 ? "new" : "new" + n);
            }
            return CompletableFuture.completedFuture(outcome);
          });
    }

    ApiClient.ApiResponse run() {
      return runAsync().join();
    }
  }

  @Test
  void expiredTokenReauthsAndRetriesOnce() {
    Rig rig = new Rig(VaultController.ReauthOutcome.REFRESHED, 401, 201);
    assertEquals(201, rig.run().status);
    assertEquals(Arrays.asList("old", "new"), rig.sentTokens);
    assertEquals(Collections.singletonList("old"), rig.reauthArgs);
    assertEquals(1, rig.realReauths.get());
  }

  @Test
  void rejectedReauthSurfacesTheOriginal401() {
    Rig rig = new Rig(VaultController.ReauthOutcome.REJECTED, 401, 201);
    assertEquals(401, rig.run().status);
    assertEquals(1, rig.sends.get(), "no retry without a fresh token");
    assertEquals(1, rig.realReauths.get());
  }

  @Test
  void transientReauthFailsWithReauthTransientInsteadOfMasqueradingAs401() {
    Rig rig = new Rig(VaultController.ReauthOutcome.TRANSIENT, 401, 201);
    CompletionException thrown = assertThrows(CompletionException.class, rig::run);
    assertEquals("REAUTH_TRANSIENT", ((CodedException) thrown.getCause()).getCode());
    assertEquals(1, rig.sends.get());
    assertEquals(1, rig.realReauths.get());
  }

  @Test
  void retriesWithAlreadyRotatedTokenAndStillGetsOneRealReauthIfThatTokenAlso401s() {
    Rig rig = new Rig(VaultController.ReauthOutcome.REFRESHED, 401, 401, 201);
    rig.onFirstSend = () -> rig.token.set("rotated"); // another caller rotated old -> rotated in flight

    assertEquals(201, rig.run().status);
    assertEquals(Arrays.asList("old", "rotated", "new"), rig.sentTokens);
    assertEquals(Arrays.asList("old", "rotated"), rig.reauthArgs);
    assertEquals(1, rig.realReauths.get(), "at most one real reauth");
  }

  @Test
  void neverRunsTwoRealReauthsInARow() {
    Rig rig = new Rig(VaultController.ReauthOutcome.REFRESHED, 401, 401, 201);

    assertEquals(401, rig.run().status);
    assertEquals(Arrays.asList("old", "new"), rig.sentTokens);
    assertEquals(1, rig.realReauths.get());
  }

  @Test
  void non401FailuresNeverReauth() {
    Rig rig = new Rig(VaultController.ReauthOutcome.REFRESHED, 500);
    assertEquals(500, rig.run().status);
    assertEquals(1, rig.sends.get());
    assertEquals(0, rig.realReauths.get());
  }

  @Test
  void probeCarriesHttpStatusCodeOnNonOkResponse() {
    CodedException err =
        assertThrows(CodedException.class, () -> Tasker.Probe.of(resp(503)));
    assertEquals("HTTP_503", err.getCode());
  }
}

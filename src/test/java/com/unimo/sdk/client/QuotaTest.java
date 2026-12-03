package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.Client;
import com.unimo.sdk.client.collections.CollectionController;
import com.unimo.sdk.client.collections.KVContent;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Json;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The account's meter ({@link Account#quota}) and a plan without room: the gateway sends the meter
 * with a login and with each new token, refuses an upload the plan has no room for with 402, and
 * announces a plan change, after which a refused save goes up.
 */
class QuotaTest {
  private static final String ACCOUNT = "metered";

  private StandInGateway gateway;
  private Client client;
  private byte[] seed;

  @BeforeEach
  void register() throws Exception {
    gateway = new StandInGateway();
    client = new Client(gateway.url());
    seed = CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
    await(client.register(ACCOUNT, "a@example.com", "laptop", seed));
  }

  @AfterEach
  void stopGateway() {
    gateway.stop();
  }

  @Test
  void theMeterComesWithTheLoginAndWithEachNewToken() throws Exception {
    assertNull(login().quota().get(), "this gateway sent no meter");

    gateway.quota = Json.obj("asOf", 1L, "waiting", 3L);
    Account account = login();
    assertEquals(gateway.quota, account.quota().get());

    Map<String, Object> newer = Json.obj("asOf", 2L);
    gateway.quota = newer;
    assertTrue(await(account.vault().handleAuthError()));
    assertEquals(newer, account.quota().get());

    gateway.quota = null; // the gateway could not read it: the last one stays
    assertTrue(await(account.vault().handleAuthError()));
    assertEquals(newer, account.quota().get());

    await(account.refreshQuota()); // no open connection: nothing is asked
    assertEquals(newer, account.quota().get());
  }

  @Test
  void anUploadThePlanHasNoRoomForFailsAsStorageFullAndTellsItsOwner() throws Exception {
    Account account = login();
    AtomicInteger told = new AtomicInteger();
    account.tasker().onStorageFull = told::incrementAndGet;
    gateway.storageFull = true;

    assertEquals("STORAGE_FULL", codeOf(account.upload("file", new byte[3], new byte[32], null)));
    assertEquals(1, told.get());
  }

  @Test
  void aSaveThePlanHadNoRoomForGoesUpOnceThePlanChanges() throws Exception {
    Account account = login();
    KVContent notes = await(account.createNewCollection("notes", Consts.COLLECTION_TYPE_KV));
    CollectionController collection = account.listCollections().get(0);

    gateway.storageFull = true;
    notes.set("a", 1L);
    assertEquals("STORAGE_FULL", codeOf(collection.flush()));
    assertTrue(notes.hasPending());

    gateway.storageFull = false;
    account.planChanged(Json.obj("type", "vault:event", "kind", "subscription_changed"));
    // Nothing else saves it: the flush above took the edit's own timer with it.
    long deadline = System.currentTimeMillis() + 5_000;
    while (notes.hasPending() && System.currentTimeMillis() < deadline) Thread.sleep(10);
    assertFalse(notes.hasPending(), "the refused edit was not saved again");
  }

  private Account login() throws Exception {
    return await(client.loginAccount(ACCOUNT, seed, false));
  }

  /** The code a request failed with. */
  private static String codeOf(CompletableFuture<?> request) {
    ExecutionException failed = assertThrows(ExecutionException.class, () -> await(request));
    return ((CodedException) failed.getCause()).getCode();
  }

  private static <T> T await(CompletableFuture<T> pending) throws Exception {
    return pending.get(20, TimeUnit.SECONDS);
  }
}

package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.unimo.sdk.Client;
import com.unimo.sdk.crypto.AEAD;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A server can't read a file, but it chooses which bytes it answers with. A download takes only what
 * the file's sealed head names: chunks in another order, a chunk passed off as the whole file, or a
 * head passed off as one, are refused (as in ts-sdk's tasker-file-pieces test).
 */
class TaskerDownloadTest {
  private static final String FILE = Helpers.hex(CryptoUtils.generateRandomBytes(32));
  private final byte[] key = CryptoUtils.generateRandomBytes(32);
  private StandInGateway gateway;
  private VaultController vault;
  private byte[][] chunks;
  private String[] ids;
  private byte[] head;

  @BeforeEach
  void twoChunkFile() throws Exception {
    gateway = new StandInGateway();
    Client client = new Client(gateway.url());
    byte[] deviceSeed = CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
    await(client.register("downloads", "a@example.com", "laptop", deviceSeed));
    vault = await(client.login("downloads", deviceSeed));

    chunks = new byte[][] {seal("first ", Consts.AAD_CHUNK), seal("second", Consts.AAD_CHUNK)};
    ids = new String[] {CryptoUtils.hashName(chunks[0]), CryptoUtils.hashName(chunks[1])};
    head = seal(Json.canonical(Json.obj("v", Consts.HEAD_BLOB_SCHEMA_VERSION, "size", 12, "chunks", Arrays.asList(ids))), Consts.AAD_HEAD);
  }

  @AfterEach
  void stopGateway() {
    gateway.stop();
  }

  @Test
  void joinsTheChunksInTheOrderTheHeadListsThem() throws Exception {
    serve(head, 2, chunks[0], chunks[1]);
    assertEquals("first second", Helpers.fromUtf8(download()));
  }

  @Test
  void refusesChunksServedInAnotherOrder() {
    serve(head, 2, chunks[1], chunks[0]);
    assertEquals("CHUNK_MISMATCH", refusal());
  }

  @Test
  void refusesAChunkServedAsTheWholeFile() {
    serve(chunks[0], 0);
    assertEquals("DECRYPTION_FAILED", refusal());
  }

  @Test
  void refusesAHeadServedAsTheWholeFile() {
    serve(head, 0);
    assertEquals("DECRYPTION_FAILED", refusal());
  }

  @Test
  void refusesAWholeFileServedAsAHead() {
    serve(seal("a small file", Consts.AAD_BLOB), 2);
    assertEquals("DECRYPTION_FAILED", refusal());
  }

  @Test
  void requestsNoChunkWhoseIdHashNameCannotMake() {
    // Any member can seal a head: an id like "../.." would aim this device's token at another path.
    for (Object id : new Object[] {"../../other", ids[0] + "/../x", ids[0] + "?v=1", ids[0].toUpperCase(Locale.ROOT), "", 7L, null}) {
      serve(seal(Json.canonical(Json.obj("v", Consts.HEAD_BLOB_SCHEMA_VERSION, "size", 6, "chunks", Arrays.asList(id))), Consts.AAD_HEAD), 1);
      int before = gateway.requests.size();
      assertEquals("HEAD_FORMAT", refusal(), String.valueOf(id));
      assertEquals(1, gateway.requests.size() - before, String.valueOf(id)); // the head only
    }
  }

  @Test
  void sendsNothingForAFileIdThatIsNotOne() {
    // Any member can write a drive node's id (a file's): "../.." in one would aim this device's token elsewhere.
    Tasker tasker = new Tasker(gateway.url());
    for (String id : new String[] {"../../auth/logout", FILE + "/../x", FILE.toUpperCase(Locale.ROOT), "", null}) {
      int before = gateway.requests.size();
      Throwable failure = assertThrows(ExecutionException.class, () -> await(tasker.download(vault, id, key))).getCause();
      assertEquals("INVALID_FILE_ID", ((CodedException) failure).getCode(), id);
      failure = assertThrows(ExecutionException.class, () -> await(tasker.delete(vault, id))).getCause();
      assertEquals("INVALID_FILE_ID", ((CodedException) failure).getCode(), id);
      assertEquals(before, gateway.requests.size(), id);
    }
  }

  /** Answers the file with {@code body} as a file of {@code count} chunks, and chunk i of the head with {@code answers[i]}. */
  private void serve(byte[] body, int count, byte[]... answers) {
    String file = "/api/storage/" + vault.getId() + "/" + FILE;
    gateway.files.put(file, body);
    gateway.chunkCounts.put(file, count);
    for (int i = 0; i < answers.length; i++) gateway.files.put(file + "/v1/chunks/" + ids[i], answers[i]);
  }

  private byte[] seal(String text, String aad) {
    return AEAD.encrypt(key, Helpers.utf8(text), Helpers.utf8(aad));
  }

  private byte[] download() throws Exception {
    return await(new Tasker(gateway.url()).download(vault, FILE, key)).data;
  }

  /** The code the download is refused with. */
  private String refusal() {
    Throwable failure = assertThrows(ExecutionException.class, this::download);
    while (!(failure instanceof CodedException) && failure.getCause() != null) failure = failure.getCause();
    return ((CodedException) failure).getCode();
  }

  private static <T> T await(CompletableFuture<T> pending) throws Exception {
    return pending.get(20, TimeUnit.SECONDS);
  }
}

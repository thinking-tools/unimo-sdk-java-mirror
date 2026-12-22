package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.unimo.sdk.Client;
import com.unimo.sdk.crypto.AEAD;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Storage v2 end-to-end tests for {@link Tasker}: multi-chunk upload & download round-trip,
 * {@code x-chunk-version} / {@code x-expected-version} CAS retries, stale-chunk 409 re-probing,
 * single-chunk / download / delete error mappings, and {@link Tasker#probeVersion}. Mirrors
 * ts-sdk's {@code tests/tasker-chunk-version.test.ts} and {@code tests/tasker-file-pieces.test.ts}.
 */
class TaskerStorageTest {
  private static final String FILE_ID = String.join("", Collections.nCopies(32, "ab"));
  private static final byte[] KEY = CryptoUtils.generateRandomBytes(32);
  private static final byte[] TWO_CHUNKS = makeTwoChunks();
  private static final Pattern CHUNK_DIR = Pattern.compile("/(v\\d+)/chunks/");

  private static StandInGateway authGateway;
  private static VaultController vault;

  private ScriptedStorage storage;

  private static byte[] makeTwoChunks() {
    byte[] data = new byte[Consts.CHUNK_SIZE + 17];
    for (int i = 0; i < 64; i++) data[i] = (byte) (i + 1);
    for (int i = Consts.CHUNK_SIZE - 32; i < data.length; i++) data[i] = (byte) (i * 7);
    return data;
  }

  @BeforeAll
  static void loginOnce() throws Exception {
    authGateway = new StandInGateway();
    Client client = new Client(authGateway.url());
    byte[] seed = CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
    await(client.register("storagev2", "a@example.com", "laptop", seed));
    vault = await(client.login("storagev2", seed));
  }

  @AfterAll
  static void stopAuthGateway() {
    authGateway.stop();
  }

  @BeforeEach
  void startStorage() throws IOException {
    storage = new ScriptedStorage();
  }

  @AfterEach
  void stopStorage() {
    storage.stop();
  }

  private Tasker tasker() {
    return new Tasker(storage.url());
  }

  // ── Multi-chunk upload + download round-trip & version-directory CAS ──

  @Test
  void multiChunkUploadCommitsUnderProbedNextVersionAndDownloadsByteIdentical() throws Exception {
    storage.probes.add(new ProbeReply(1, 3));
    storage.commits.add(new CommitReply(201, 3));

    Tasker.UploadResult res = await(tasker().upload(vault, FILE_ID, TWO_CHUNKS, KEY, 1));
    assertEquals(3, res.version);
    assertEquals(TWO_CHUNKS.length, res.totalBytes);
    assertEquals(2, res.chunkCount);
    assertEquals(Arrays.asList("v3", "v3"), storage.chunkDirs);
    assertEquals("1", storage.commitHeaders.get(0).get(Consts.HEADER_EXPECTED_VERSION));
    assertEquals("2", storage.commitHeaders.get(0).get(Consts.HEADER_CHUNK_COUNT));
    assertEquals("3", storage.commitHeaders.get(0).get(Consts.HEADER_CHUNK_VERSION));

    // Download back through the same server: decrypt head -> fetch chunks -> verify hashes & size.
    Tasker.DownloadResult dl = await(tasker().download(vault, FILE_ID, KEY));
    assertEquals(3, dl.version);
    assertArrayEquals(TWO_CHUNKS, dl.data);
  }

  @Test
  void multiChunkUploadRespectsCallerPinBeforeUploadingAndAfter412() {
    // 1. Head already moved past expectedVersion -> VERSION_MISMATCH before any chunk is uploaded.
    storage.probes.add(new ProbeReply(2, 3));
    assertEquals("VERSION_MISMATCH", codeOf(tasker().upload(vault, FILE_ID, TWO_CHUNKS, KEY, 1)));
    assertTrue(storage.chunkDirs.isEmpty());
    assertTrue(storage.commitHeaders.isEmpty());

    // 2. Head moved while chunks uploaded -> 412 -> re-probe sees head=2 != pin 1 -> VERSION_MISMATCH.
    storage.probes.add(new ProbeReply(1, 2));
    storage.probes.add(new ProbeReply(2, 3));
    storage.commits.add(new CommitReply(412, 0));
    assertEquals("VERSION_MISMATCH", codeOf(tasker().upload(vault, FILE_ID, TWO_CHUNKS, KEY, 1)));
    assertEquals(1, storage.commitHeaders.size());
  }

  @Test
  void multiChunkUploadRetriesOnStaleChunk409AndCommit412ThenGivesUpAsCasFailed() throws Exception {
    // 409 on chunk PUT in v2 -> re-probe -> uploads under v3 and commits.
    storage.probes.add(new ProbeReply(1, 2));
    storage.probes.add(new ProbeReply(1, 3));
    storage.takenChunkDirs.add("v2");
    storage.commits.add(new CommitReply(201, 3));

    Tasker.UploadResult recovered = await(tasker().upload(vault, FILE_ID, TWO_CHUNKS, KEY));
    assertEquals(3, recovered.version);
    assertEquals(Arrays.asList("v3", "v3"), storage.chunkDirs);
    assertEquals("3", storage.commitHeaders.get(0).get(Consts.HEADER_CHUNK_VERSION));

    // 5 consecutive 412 commits -> CAS_FAILED.
    storage.takenChunkDirs.clear();
    storage.commitHeaders.clear();
    for (int i = 0; i < 5; i++) {
      storage.probes.add(new ProbeReply(1, 2 + i));
      storage.commits.add(new CommitReply(412, 0));
    }
    assertEquals("CAS_FAILED", codeOf(tasker().upload(vault, FILE_ID, TWO_CHUNKS, KEY)));
    assertEquals(5, storage.commitHeaders.size());
  }

  @Test
  void multiChunkUploadPropagatesChunkAndCommitErrorCodes() {
    // Chunk PUT errors: 401 -> UNAUTHORIZED (reauth rejected here), 402 -> STORAGE_FULL, 410 -> TRASHED, 500 -> HTTP_500.
    int[][] chunkCases = {{402, 1}, {410, 0}, {500, 0}};
    String[] chunkCodes = {"STORAGE_FULL", "TRASHED", "HTTP_500"};
    for (int i = 0; i < chunkCases.length; i++) {
      Tasker t = tasker();
      AtomicInteger full = new AtomicInteger();
      t.onStorageFull = full::incrementAndGet;
      storage.probes.add(new ProbeReply(0, 1));
      storage.chunkStatusOverride = chunkCases[i][0];
      assertEquals(chunkCodes[i], codeOf(t.upload(vault, FILE_ID, TWO_CHUNKS, KEY)));
      if (chunkCases[i][1] > 0) assertTrue(full.get() >= 1);
      else assertEquals(0, full.get());
    }

    // Head commit errors: 402 -> STORAGE_FULL, 409 -> TRASHED, 500 -> HTTP_500.
    storage.chunkStatusOverride = 0;
    int[][] commitCases = {{402, 1}, {409, 0}, {500, 0}};
    String[] commitCodes = {"STORAGE_FULL", "TRASHED", "HTTP_500"};
    for (int i = 0; i < commitCases.length; i++) {
      Tasker t = tasker();
      AtomicInteger full = new AtomicInteger();
      t.onStorageFull = full::incrementAndGet;
      storage.probes.add(new ProbeReply(0, 1));
      storage.commits.add(new CommitReply(commitCases[i][0], 0));
      assertEquals(commitCodes[i], codeOf(t.upload(vault, FILE_ID, TWO_CHUNKS, KEY)));
      assertEquals(commitCases[i][1], full.get());
    }
  }

  // ── Single-chunk upload, download, delete & probeVersion error contracts ──

  @Test
  void singleChunkUploadErrorMappingsIncludeCas412TrashedAndHttpErrors() {
    storage.commits.add(new CommitReply(412, 0, "{\"currentHead\":7}"));
    ExecutionException cas = assertThrows(ExecutionException.class, () -> await(tasker().upload(vault, FILE_ID, new byte[4], KEY, 3)));
    assertEquals("VERSION_MISMATCH", ((CodedException) cas.getCause()).getCode());
    assertTrue(cas.getCause().getMessage().contains("7"));

    // 412 with non-JSON body still surfaces VERSION_MISMATCH ("unknown" head).
    storage.commits.add(new CommitReply(412, 0, "not-json"));
    ExecutionException casUnknown = assertThrows(ExecutionException.class, () -> await(tasker().upload(vault, FILE_ID, new byte[4], KEY, 3)));
    assertEquals("VERSION_MISMATCH", ((CodedException) casUnknown.getCause()).getCode());
    assertTrue(casUnknown.getCause().getMessage().contains("unknown"));

    storage.commits.add(new CommitReply(409, 0));
    assertEquals("TRASHED", codeOf(tasker().upload(vault, FILE_ID, new byte[4], KEY)));

    storage.commits.add(new CommitReply(500, 0));
    assertEquals("HTTP_500", codeOf(tasker().upload(vault, FILE_ID, new byte[4], KEY)));
  }

  @Test
  void downloadErrorMappingsHeadFormatAndSizeMismatch() {
    // Head GET 404 / 410 / 500
    storage.getHeadStatusOverride = 404;
    assertEquals("NOT_FOUND", codeOf(tasker().download(vault, FILE_ID, KEY)));
    storage.getHeadStatusOverride = 410;
    assertEquals("TRASHED", codeOf(tasker().download(vault, FILE_ID, KEY)));
    storage.getHeadStatusOverride = 500;
    assertEquals("HTTP_500", codeOf(tasker().download(vault, FILE_ID, KEY)));
    storage.getHeadStatusOverride = 0;

    // Bad head schema version -> HEAD_FORMAT
    byte[] badHead = AEAD.encrypt(KEY, Helpers.utf8(Json.canonical(Json.obj("v", 99, "size", 1, "chunks", Json.arr()))), Helpers.utf8(Consts.AAD_HEAD));
    storage.storedHead = badHead;
    storage.storedHeadVersion = 1;
    storage.storedChunkCount = 1;
    assertEquals("HEAD_FORMAT", codeOf(tasker().download(vault, FILE_ID, KEY)));

    // Chunk GET non-2xx -> HTTP_500
    byte[] chunk = AEAD.encrypt(KEY, Helpers.utf8("abc"), Helpers.utf8(Consts.AAD_CHUNK));
    String chunkId = CryptoUtils.hashName(chunk);
    storage.storedHead =
        AEAD.encrypt(KEY, Helpers.utf8(Json.canonical(Json.obj("v", 3, "size", 3, "chunks", Json.arr(chunkId)))), Helpers.utf8(Consts.AAD_HEAD));
    storage.getChunkStatusOverride = 500;
    assertEquals("HTTP_500", codeOf(tasker().download(vault, FILE_ID, KEY)));
    storage.getChunkStatusOverride = 0;

    // Declared size in head differs from actual joined chunk bytes -> CHUNK_MISMATCH
    storage.storedHead =
        AEAD.encrypt(KEY, Helpers.utf8(Json.canonical(Json.obj("v", 3, "size", 999, "chunks", Json.arr(chunkId)))), Helpers.utf8(Consts.AAD_HEAD));
    storage.storedChunks.put("/api/storage/" + vault.getId() + "/" + FILE_ID + "/v1/chunks/" + chunkId, chunk);
    assertEquals("CHUNK_MISMATCH", codeOf(tasker().download(vault, FILE_ID, KEY)));
  }

  @Test
  void deleteAndProbeVersionCoverSuccessAndErrorStatuses() throws Exception {
    storage.probes.add(new ProbeReply(4, 5));
    assertEquals(4, await(tasker().probeVersion(vault, FILE_ID)));
    storage.probes.add(new ProbeReply(0, 1, true));
    assertEquals(0, await(tasker().probeVersion(vault, FILE_ID)));

    storage.deleteStatus = 200;
    Tasker.DeleteResult del = await(tasker().delete(vault, FILE_ID));
    assertEquals(10L, del.trashedAt);
    assertEquals(20L, del.expiresAt);
    assertEquals(30, del.retentionDays);
    assertFalse(del.inflight);
    assertEquals(2, del.blobsAffected);
    assertEquals(128L, del.bytesAffected);

    storage.deleteStatus = 404;
    assertEquals("NOT_FOUND", codeOf(tasker().delete(vault, FILE_ID)));
    storage.deleteStatus = 409;
    assertEquals("TRASHED", codeOf(tasker().delete(vault, FILE_ID)));
    storage.deleteStatus = 500;
    assertEquals("DELETE_FAILED", codeOf(tasker().delete(vault, FILE_ID)));
  }

  private static String codeOf(CompletableFuture<?> f) {
    Throwable err = assertThrows(ExecutionException.class, () -> await(f)).getCause();
    while (!(err instanceof CodedException) && err.getCause() != null) err = err.getCause();
    return ((CodedException) err).getCode();
  }

  private static <T> T await(CompletableFuture<T> pending) throws Exception {
    return pending.get(20, TimeUnit.SECONDS);
  }

  // ── Scripted local HTTP storage server ──

  private static final class ProbeReply {
    final int head;
    final int nextVersion;
    final boolean notFound;

    ProbeReply(int head, int nextVersion) {
      this(head, nextVersion, false);
    }

    ProbeReply(int head, int nextVersion, boolean notFound) {
      this.head = head;
      this.nextVersion = nextVersion;
      this.notFound = notFound;
    }
  }

  private static final class CommitReply {
    final int status;
    final int version;
    final String rawBody;

    CommitReply(int status, int version) {
      this(status, version, null);
    }

    CommitReply(int status, int version, String rawBody) {
      this.status = status;
      this.version = version;
      this.rawBody = rawBody;
    }
  }

  private static final class ScriptedStorage {
    final Deque<ProbeReply> probes = new ArrayDeque<>();
    final Deque<CommitReply> commits = new ArrayDeque<>();
    final List<String> takenChunkDirs = new CopyOnWriteArrayList<>();
    final List<String> chunkDirs = new CopyOnWriteArrayList<>();
    final List<Map<String, String>> commitHeaders = new CopyOnWriteArrayList<>();
    final Map<String, byte[]> storedChunks = new ConcurrentHashMap<>();
    volatile byte[] storedHead;
    volatile int storedHeadVersion;
    volatile int storedChunkCount;
    volatile int chunkStatusOverride;
    volatile int getHeadStatusOverride;
    volatile int getChunkStatusOverride;
    volatile int deleteStatus = 200;

    private final HttpServer server;

    ScriptedStorage() throws IOException {
      server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
      server.createContext("/", ex -> {
        String method = ex.getRequestMethod();
        String path = ex.getRequestURI().getPath();
        byte[] reqBytes = readAll(ex.getRequestBody());

        if ("HEAD".equals(method)) {
          ProbeReply p = probes.poll();
          if (p == null || p.notFound) {
            if (p != null) ex.getResponseHeaders().set(Consts.HEADER_STORAGE_NEXT_VERSION, String.valueOf(p.nextVersion));
            ex.sendResponseHeaders(404, -1);
          } else {
            ex.getResponseHeaders().set(Consts.HEADER_STORAGE_VERSION, String.valueOf(p.head));
            ex.getResponseHeaders().set(Consts.HEADER_STORAGE_NEXT_VERSION, String.valueOf(p.nextVersion));
            ex.sendResponseHeaders(200, -1);
          }
          ex.close();
          return;
        }

        Matcher m = CHUNK_DIR.matcher(path);
        if (m.find()) {
          if ("PUT".equals(method)) {
            String dir = m.group(1);
            if (chunkStatusOverride != 0) {
              sendJson(ex, chunkStatusOverride, "{\"ok\":false}");
              return;
            }
            if (takenChunkDirs.contains(dir)) {
              sendJson(ex, 409, "{\"code\":\"VERSION_STALE\"}");
              return;
            }
            chunkDirs.add(dir);
            storedChunks.put(path, reqBytes);
            sendJson(ex, 201, "{\"etag\":\"chunk\"}");
            return;
          }
          if ("GET".equals(method)) {
            if (getChunkStatusOverride != 0) {
              ex.sendResponseHeaders(getChunkStatusOverride, -1);
              ex.close();
              return;
            }
            byte[] c = storedChunks.get(path);
            if (c == null) {
              ex.sendResponseHeaders(404, -1);
            } else {
              ex.sendResponseHeaders(200, c.length);
              ex.getResponseBody().write(c);
            }
            ex.close();
            return;
          }
        }

        if ("PUT".equals(method)) {
          Map<String, String> hdrs = new HashMap<>();
          for (String k : Arrays.asList(Consts.HEADER_EXPECTED_VERSION, Consts.HEADER_CHUNK_COUNT, Consts.HEADER_CHUNK_VERSION)) {
            String val = ex.getRequestHeaders().getFirst(k);
            if (val != null) hdrs.put(k, val);
          }
          commitHeaders.add(hdrs);
          CommitReply c = commits.poll();
          if (c == null) c = new CommitReply(201, 1);
          if (c.status == 201) {
            storedHead = reqBytes;
            storedHeadVersion = c.version;
            storedChunkCount = Integer.parseInt(hdrs.getOrDefault(Consts.HEADER_CHUNK_COUNT, "0"));
            sendJson(ex, 201, Json.canonical(Json.obj("version", c.version, "etag", "head")));
          } else {
            sendJson(ex, c.status, c.rawBody != null ? c.rawBody : "{\"code\":\"ERROR\"}");
          }
          return;
        }

        if ("GET".equals(method)) {
          if (getHeadStatusOverride != 0) {
            ex.sendResponseHeaders(getHeadStatusOverride, -1);
            ex.close();
            return;
          }
          ex.getResponseHeaders().set(Consts.HEADER_STORAGE_VERSION, String.valueOf(storedHeadVersion));
          ex.getResponseHeaders().set(Consts.HEADER_CHUNK_COUNT, String.valueOf(storedChunkCount));
          ex.getResponseHeaders().set("etag", "head");
          ex.sendResponseHeaders(200, storedHead.length);
          ex.getResponseBody().write(storedHead);
          ex.close();
          return;
        }

        if ("DELETE".equals(method)) {
          if (deleteStatus == 200) {
            sendJson(
                ex,
                200,
                Json.canonical(
                    Json.obj("trashedAt", 10L, "expiresAt", 20L, "retentionDays", 30L, "inflight", false, "blobsAffected", 2L, "bytesAffected", 128L)));
          } else {
            sendJson(ex, deleteStatus, "{\"ok\":false}");
          }
          return;
        }

        ex.sendResponseHeaders(405, -1);
        ex.close();
      });
      server.start();
    }

    String url() {
      return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    void stop() {
      server.stop(0);
    }

    private static void sendJson(com.sun.net.httpserver.HttpExchange ex, int status, String json) throws IOException {
      byte[] b = Helpers.utf8(json);
      ex.sendResponseHeaders(status, b.length);
      ex.getResponseBody().write(b);
      ex.close();
    }

    private static byte[] readAll(InputStream in) throws IOException {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buf = new byte[8192];
      for (int n; (n = in.read(buf)) != -1; ) out.write(buf, 0, n);
      return out.toByteArray();
    }
  }
}

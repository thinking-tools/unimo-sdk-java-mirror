package com.unimo.sdk.client;

import com.sun.net.httpserver.HttpServer;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * One account, no signature checks. Keeps every manifest it is sent, and answers an update that is
 * behind as a gateway from before it compared versions first: a lower key epoch is refused before
 * the version is looked at.
 */
final class StandInGateway {
  final List<Map<String, Object>> manifests = new CopyOnWriteArrayList<>();
  final AtomicInteger reauths = new AtomicInteger();
  /** The meter the login and reauth answers carry; null as from a gateway that could not read it. */
  volatile Map<String, Object> quota;
  /** Whether an upload is refused as one the plan has no room for. */
  volatile boolean storageFull;
  /** When non-0: the next storage PUT is answered with this HTTP status (once). */
  volatile int nextStoragePutStatus;
  /** When non-0: /api/auth/reauth answers with this non-2xx HTTP status. */
  volatile int reauthStatus;
  /** When true: /api/auth/reauth answers 200 ok:true without an authToken. */
  volatile boolean reauthEmptyToken;
  /** Optional latches to pause /api/auth/reauth in flight for concurrency tests. */
  volatile CountDownLatch reauthArrived;
  volatile CountDownLatch releaseReauth;
  /** The page a billing checkout or portal request is answered with. */
  volatile Object billingUrl;
  /** Whether a one-piece upload is kept, to be downloaded again. */
  volatile boolean keepUploads;
  /** Downloads of kept files answered. */
  final AtomicInteger downloads = new AtomicInteger();
  /** Requests for the manifests in between ({@code ?after=}). */
  final AtomicInteger chainFetches = new AtomicInteger();
  /** Run when the next manifest PUT arrives, before it is answered. */
  volatile Runnable onNextPut;
  /** When not 0: the next manifest PUT is answered as taken under this version, and not kept. */
  volatile int answerNextPutWith;
  /** When set: the next manifest PUT is kept, then answered 503, as a proxy that timed out after the gateway committed. */
  volatile boolean loseNextPutAnswer;
  /** When non-0: the next manifest GET is answered with this HTTP status (once). */
  volatile int nextManifestGetStatus;
  /** The headers the gateway's user auth checks, as the last logout carried them. */
  final Map<String, String> logoutAuth = new ConcurrentHashMap<>();
  /** Every request, as "METHOD /path". */
  final List<String> requests = new CopyOnWriteArrayList<>();
  /** Last request body parsed as JSON, per "METHOD /path". */
  final Map<String, Map<String, Object>> requestBodies = new ConcurrentHashMap<>();
  /** Invite records keyed by inviteId (role, status, sealed). */
  final Map<String, Map<String, Object>> invites = new ConcurrentHashMap<>();
  /** Optional one-shot overrides for invite, email, register, login, reauth, billing, manifest, and storage tests. */
  volatile Map<String, Object> nextInviteAnswer;
  volatile String nextInviteRawBody;
  volatile int nextInviteRawStatus;
  volatile int nextEmailStatus;
  volatile Map<String, Object> nextRegisterAnswer;
  volatile Map<String, Object> nextLoginAnswer;
  volatile String nextReauthRawBody;
  volatile int nextStorageDeleteStatus;
  volatile Map<String, Object> billingPlansAnswer;
  volatile boolean badManifestFetchBody;
  private final HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
  /** Bytes a download is answered with, by path under /api/storage/; a file's head path also has its chunk count. */
  final Map<String, byte[]> files = new ConcurrentHashMap<>();
  final Map<String, Integer> chunkCounts = new ConcurrentHashMap<>();
  final Map<String, Integer> fileVersions = new ConcurrentHashMap<>();
  /** The status the next manifest PUT is refused with; 0 when it is taken. */
  private int nextPutRefusal;

  StandInGateway() throws IOException {
    server.createContext(
        "/",
        exchange -> {
          if (exchange.getRequestURI().getPath().equals("/api/auth/logout")) { // before it is listed: a test waits for that
            for (String name : Arrays.asList("Authorization", "x-vault-id", "x-member-id")) {
              String value = exchange.getRequestHeaders().getFirst(name);
              if (value != null) logoutAuth.put(name, value);
            }
          }
          requests.add(exchange.getRequestMethod() + " " + exchange.getRequestURI().getPath());
          byte[] file = "GET".equals(exchange.getRequestMethod()) ? files.get(exchange.getRequestURI().getPath()) : null;
          if (file != null) {
            downloads.incrementAndGet();
            exchange.getResponseHeaders().set(Consts.HEADER_STORAGE_VERSION, String.valueOf(fileVersions.getOrDefault(exchange.getRequestURI().getPath(), 1)));
            exchange.getResponseHeaders().set(Consts.HEADER_CHUNK_COUNT, String.valueOf(chunkCounts.getOrDefault(exchange.getRequestURI().getPath(), 0)));
            exchange.getResponseHeaders().set("etag", "e");
            exchange.sendResponseHeaders(200, file.length);
            exchange.getResponseBody().write(file);
            exchange.close();
            return;
          }
          if ("HEAD".equals(exchange.getRequestMethod()) && exchange.getRequestURI().getPath().startsWith("/api/storage/")) {
            String path = exchange.getRequestURI().getPath();
            if (files.containsKey(path)) {
              int v = fileVersions.getOrDefault(path, 1);
              exchange.getResponseHeaders().set(Consts.HEADER_STORAGE_VERSION, String.valueOf(v));
              exchange.getResponseHeaders().set(Consts.HEADER_STORAGE_NEXT_VERSION, String.valueOf(v + 1));
              exchange.sendResponseHeaders(200, -1);
            } else {
              exchange.sendResponseHeaders(404, -1);
            }
            exchange.close();
            return;
          }
          byte[] raw = readAll(exchange.getRequestBody());
          String body = new String(raw, "UTF-8");
          if (keepUploads && "PUT".equals(exchange.getRequestMethod()) && exchange.getRequestURI().getPath().startsWith("/api/storage/")) {
            String path = exchange.getRequestURI().getPath();
            files.put(path, raw); // served back by the GET above
            String pinnedHdr = exchange.getRequestHeaders().getFirst(Consts.HEADER_EXPECTED_VERSION);
            fileVersions.put(path, pinnedHdr == null ? 1 : Integer.parseInt(pinnedHdr) + 1);
          }
          if ("/api/auth/reauth".equals(exchange.getRequestURI().getPath()) && nextReauthRawBody != null) {
            String rawReply = nextReauthRawBody;
            nextReauthRawBody = null;
            int status = reauthStatus != 0 ? reauthStatus : 200;
            byte[] reply = Helpers.utf8(rawReply);
            exchange.sendResponseHeaders(status, reply.length);
            exchange.getResponseBody().write(reply);
            exchange.close();
            return;
          }
          if (exchange.getRequestURI().getPath().startsWith("/api/auth/invite") && nextInviteRawBody != null) {
            String rawReply = nextInviteRawBody;
            int status = nextInviteRawStatus != 0 ? nextInviteRawStatus : 200;
            nextInviteRawBody = null;
            nextInviteRawStatus = 0;
            byte[] reply = Helpers.utf8(rawReply);
            exchange.sendResponseHeaders(status, reply.length);
            exchange.getResponseBody().write(reply);
            exchange.close();
            return;
          }
          String pinned = exchange.getRequestHeaders().getFirst(Consts.HEADER_EXPECTED_VERSION);
          Map<String, Object> answer =
              answer(exchange.getRequestMethod(), exchange.getRequestURI().getPath(), exchange.getRequestURI().getQuery(), body, pinned);
          byte[] reply = Helpers.utf8(Json.canonical(answer));
          exchange.sendResponseHeaders(((Number) answer.get("statusCode")).intValue(), reply.length);
          exchange.getResponseBody().write(reply);
          exchange.close();
        });
    server.start();
  }

  String url() {
    return "http://127.0.0.1:" + server.getAddress().getPort();
  }

  void stop() {
    server.stop(0);
  }

  synchronized void refuseNextPut(int status) {
    nextPutRefusal = status;
  }

  /** From now on a request under {@code path} is taken in and never answered, as on a network
   *  that has gone dead. The latch opens when {@code awaited} of them have arrived. */
  CountDownLatch leaveUnanswered(String path, int awaited) {
    CountDownLatch arrived = new CountDownLatch(awaited);
    server.createContext(path, exchange -> arrived.countDown());
    return arrived;
  }

  Map<String, Object> committed() {
    return manifests.get(manifests.size() - 1);
  }

  private synchronized Map<String, Object> answer(String method, String path, String query, String body, String pinned) {
    int version = manifests.size();
    if (path.startsWith("/api/auth/email/")) {
      requestBodies.put(method + " " + path, Json.parseObject(body));
      if (nextEmailStatus != 0) {
        int s = nextEmailStatus;
        nextEmailStatus = 0;
        Map<String, Object> err = answer(s, false);
        err.put("code", "INVALID_CODE");
        return err;
      }
      return answer(200, true);
    }
    if (path.equals("/api/auth/register")) {
      if (nextRegisterAnswer != null) {
        Map<String, Object> custom = nextRegisterAnswer;
        nextRegisterAnswer = null;
        return custom;
      }
      manifests.add(Json.parseObject(body));
      return answer(200, true);
    }
    if (path.equals("/api/auth/login") || path.equals("/api/auth/reauth")) {
      if (path.equals("/api/auth/login") && nextLoginAnswer != null) {
        Map<String, Object> custom = nextLoginAnswer;
        nextLoginAnswer = null;
        return custom;
      }
      Map<String, Object> refused = removal(Json.parseObject(body));
      if (refused != null) return refused;
    }
    if (path.startsWith("/api/auth/invite")) {
      if (nextInviteAnswer != null) {
        Map<String, Object> custom = nextInviteAnswer;
        nextInviteAnswer = null;
        return custom;
      }
      if (path.equals("/api/auth/invite") && method.equals("POST")) {
        Map<String, Object> req = Json.parseObject(body);
        requestBodies.put(method + " " + path, req);
        String id = (String) req.get("inviteId");
        invites.put(id, Json.obj("role", req.get("role"), "status", "pending"));
        Map<String, Object> created = answer(200, true);
        created.put("expiresAt", 123L);
        return created;
      }
      String rest = path.substring("/api/auth/invite/".length());
      if (rest.endsWith("/claim") && method.equals("POST")) {
        String id = rest.substring(0, rest.length() - "/claim".length());
        Map<String, Object> rec = invites.get(id);
        if (rec == null) return answer(404, false);
        Map<String, Object> req = Json.parseObject(body);
        rec.put("status", "claimed");
        rec.put("sealed", req.get("sealed"));
        Map<String, Object> claimed = answer(200, true);
        claimed.put("accountName", payload(committed()).get("name"));
        claimed.put("role", rec.get("role"));
        return claimed;
      }
      if (method.equals("GET")) {
        Map<String, Object> rec = invites.get(rest);
        Map<String, Object> got = answer(200, true);
        got.put("status", rec == null ? "pending" : rec.get("status"));
        if (rec != null && rec.get("sealed") != null) got.put("sealed", rec.get("sealed"));
        return got;
      }
      if (method.equals("DELETE")) {
        invites.remove(rest);
        return answer(200, true);
      }
    }
    if (path.equals("/api/auth/login")) {
      Map<String, Object> login = answer(200, true);
      login.put("accountVault", committed());
      login.put("vaultEtag", "e");
      login.put("manifestVersion", version);
      login.put("authToken", "t");
      login.put("quota", quota);
      return login;
    }
    if (path.equals("/api/auth/reauth")) {
      CountDownLatch arrived = reauthArrived;
      CountDownLatch release = releaseReauth;
      if (arrived != null) arrived.countDown();
      if (release != null) {
        try {
          release.await(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        }
      }
      int n = reauths.incrementAndGet();
      if (reauthStatus != 0) return answer(reauthStatus, false);
      Map<String, Object> refreshed = answer(200, true);
      if (!reauthEmptyToken) refreshed.put("authToken", "t" + (n + 1));
      refreshed.put("quota", quota);
      return refreshed;
    }
    if (path.equals("/api/auth/logout")) return answer(200, true);
    if (path.equals("/api/billing/plans") && method.equals("GET")) {
      if (billingPlansAnswer != null) {
        Map<String, Object> custom = billingPlansAnswer;
        billingPlansAnswer = null;
        return custom;
      }
      Map<String, Object> resp = answer(200, true);
      resp.put("plans", Json.arr(Json.obj("id", "core", "name", "Core", "amount", 599L, "currency", "eur")));
      return resp;
    }
    if (path.startsWith("/api/billing/")) {
      if (billingUrl instanceof Map) {
        @SuppressWarnings("unchecked")
        Map<String, Object> custom = (Map<String, Object>) billingUrl;
        return custom;
      }
      Map<String, Object> page = answer(200, true);
      page.put("url", billingUrl);
      return page;
    }
    if (path.startsWith("/api/storage/") && method.equals("DELETE")) {
      if (nextStorageDeleteStatus != 0) {
        int s = nextStorageDeleteStatus;
        nextStorageDeleteStatus = 0;
        return answer(s, false);
      }
      files.remove(path);
      fileVersions.remove(path);
      Map<String, Object> trashed = answer(200, true);
      trashed.putAll(Json.obj("trashedAt", 1L, "expiresAt", 2L, "retentionDays", 30L, "blobsAffected", 1L, "bytesAffected", 1L));
      return trashed;
    }
    if (path.startsWith("/api/storage/")) {
      if (method.equals("PUT") && nextStoragePutStatus != 0) {
        int status = nextStoragePutStatus;
        nextStoragePutStatus = 0;
        return answer(status, false);
      }
      // A save is stored on the version it was pinned to, as the gateway's compare-and-swap does.
      return storageFull ? answer(402, false) : stored(201, pinned == null ? 1 : Integer.parseInt(pinned) + 1);
    }
    if (method.equals("GET")) {
      if (nextManifestGetStatus != 0) {
        int status = nextManifestGetStatus;
        nextManifestGetStatus = 0;
        return answer(status, false);
      }
      if (badManifestFetchBody) {
        badManifestFetchBody = false;
        return answer(200, false);
      }
      // Version n is manifests[n - 1]. Without `after`: the latest only.
      Map<String, Object> held = answer(200, true);
      held.put("version", version);
      boolean asked = query != null && query.startsWith("after=");
      if (asked) chainFetches.incrementAndGet();
      int after = asked ? Integer.parseInt(query.substring(6)) : version - 1;
      List<Object> chain = new ArrayList<>();
      for (int v = after + 1; v <= version; v++) chain.add(Json.obj("accountVault", manifests.get(v - 1), "version", v));
      held.put("manifests", chain);
      return held;
    }
    Runnable arriving = onNextPut;
    onNextPut = null;
    if (arriving != null) arriving.run();
    if (answerNextPutWith != 0) {
      int lied = answerNextPutWith;
      answerNextPutWith = 0;
      return stored(200, lied);
    }
    if (nextPutRefusal != 0) {
      Map<String, Object> refused = answer(nextPutRefusal, false);
      nextPutRefusal = 0;
      return refused;
    }
    Map<String, Object> update = Json.parseObject(body);
    if (keyEpoch(update) < keyEpoch(committed())) return answer(400, false);
    @SuppressWarnings("unchecked")
    Map<String, Object> payload = (Map<String, Object>) update.get("payload");
    if (((Number) payload.get("prevVersion")).intValue() != version) {
      Map<String, Object> behind = answer(412, false);
      behind.put("code", "VERSION_MISMATCH");
      behind.put("currentVersion", version);
      return behind;
    }
    manifests.add(update);
    if (loseNextPutAnswer) {
      loseNextPutAnswer = false;
      return answer(503, false);
    }
    return stored(200, version + 1);
  }

  /** A bare NOT_A_MEMBER for a member the head does not list, as the gateway answers it; null for a member it lists. */
  @SuppressWarnings("unchecked")
  private Map<String, Object> removal(Map<String, Object> request) {
    String memberId = (String) ((Map<String, Object>) request.get("payload")).get("memberId");
    if (listed(committed(), memberId)) return null;
    Map<String, Object> refused = answer(401, false);
    refused.put("code", "NOT_A_MEMBER");
    return refused;
  }

  @SuppressWarnings("unchecked")
  private static boolean listed(Map<String, Object> manifest, String memberId) {
    for (Object slot : (List<Object>) payload(manifest).get("memberSlots")) {
      if (memberId.equals(((Map<String, Object>) slot).get("memberId"))) return true;
    }
    return false;
  }

  private static Map<String, Object> stored(int status, int version) {
    Map<String, Object> stored = answer(status, true);
    stored.put("version", version);
    stored.put("etag", "e");
    return stored;
  }

  private static Map<String, Object> answer(int status, boolean ok) {
    return Json.obj("ok", ok, "statusCode", status, "message", "stand-in " + status);
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> payload(Map<String, Object> manifest) {
    return (Map<String, Object>) manifest.get("payload");
  }

  static long keyEpoch(Map<String, Object> manifest) {
    return ((Number) payload(manifest).get("keyEpoch")).longValue();
  }

  private static byte[] readAll(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] chunk = new byte[8192];
    for (int read; (read = in.read(chunk)) != -1; ) out.write(chunk, 0, read);
    return out.toByteArray();
  }
}

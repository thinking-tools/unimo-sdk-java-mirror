package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.shared.Json;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/** The request frame matches what the TS SDK sends (llm.test.ts) and llm:end parses; an empty turn never hits the wire. */
class LLMTest {
  @Test
  void frameOmitsUnsetOptionsAndKeepsMessageOrder() {
    LLM.Options o = new LLM.Options();
    assertEquals(
        Json.obj("type", "llm:request", "messages", Json.arr(Json.obj("role", "user", "content", "hi"))),
        LLM.frame(Collections.singletonList(new LLM.Message("user", "hi")), o));
    o.expert = true;
    o.maxTokens = 50;
    Map<String, Object> f = LLM.frame(
        Arrays.asList(new LLM.Message("system", "s"), new LLM.Message("user", "u")), o);
    assertEquals(true, f.get("expert"));
    assertEquals(Json.obj("max_tokens", 50), f.get("params"));
    assertEquals(Json.arr(Json.obj("role", "system", "content", "s"), Json.obj("role", "user", "content", "u")), f.get("messages"));
  }

  @Test
  void endFrameParsesWithAndWithoutUsage() {
    LLM.Turn t = LLM.parseTurn(Json.parseObject(
        "{\"type\":\"llm:end\",\"id\":\"1\",\"finishReason\":\"stop\",\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2,\"total_tokens\":3}}"),
        "Hello");
    assertEquals("Hello", t.text);
    assertEquals("stop", t.finishReason);
    assertEquals(3, t.usage.totalTokens);
    assertNull(LLM.parseTurn(Json.obj("type", "llm:end", "finishReason", "length"), "").usage);
  }

  @Test
  void emptyTurnRejectedLocally() {
    LLM llm = new LLM(new Connection("http://localhost", null, null, () -> null, null));
    CodedException e = assertThrows(CodedException.class, () -> llm.complete(Collections.emptyList()));
    assertEquals("EMPTY_MESSAGES", e.getCode());
  }

  @Test
  void aTurnAskedForWhileTheSocketOpensIsSentOnceItIs() throws Exception {
    List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
    Connection c = ConnectionRecoveryTest.fakeConnection(sockets); // connecting
    CompletableFuture<LLM.Turn> turn = new LLM(c).complete(Collections.singletonList(new LLM.Message("user", "hi")));
    sockets.get(0).open();
    Object id = Json.parseObject(sockets.get(0).sent.get(0)).get("id");
    sockets.get(0).message(Json.canonical(Json.obj("type", "llm:delta", "id", id, "delta", "hello")));
    sockets.get(0).message(Json.canonical(Json.obj("type", "llm:end", "id", id, "finishReason", "stop")));
    assertEquals("hello", turn.get(1, TimeUnit.SECONDS).text);
    c.stop();
  }

  @Test
  void streamsDeltasToCallbackCancelsWithLlmCancelAndSurfacesGatewayErrors() throws Exception {
    List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
    Connection c = ConnectionRecoveryTest.fakeConnection(sockets);
    ConnectionRecoveryTest.FakeSocket ws = sockets.get(0);
    ws.open();
    LLM llm = new LLM(c);

    assertEquals("EMPTY_MESSAGES", assertThrows(CodedException.class, () -> llm.complete(null)).getCode());

    // 1. Multiple deltas delivered in order; non-String delta ignored; null finishReason handled.
    List<String> deltas = new CopyOnWriteArrayList<>();
    LLM.Options opts = new LLM.Options();
    opts.onDelta = deltas::add;
    CompletableFuture<LLM.Turn> turn = llm.complete(Collections.singletonList(new LLM.Message("user", "hi")), opts);
    Object id0 = Json.parseObject(ws.sent.get(0)).get("id");
    ws.message(Json.canonical(Json.obj("type", "llm:delta", "id", id0, "delta", 42L))); // non-String ignored
    ws.message(Json.canonical(Json.obj("type", "llm:delta", "id", id0, "delta", "He")));
    ws.message(Json.canonical(Json.obj("type", "llm:delta", "id", id0, "delta", "llo")));
    ws.message(Json.canonical(Json.obj("type", "llm:end", "id", id0, "usage", Json.obj("prompt_tokens", "bad", "completion_tokens", 2, "total_tokens", 2))));
    LLM.Turn res = turn.get(1, TimeUnit.SECONDS);
    assertEquals("Hello", res.text);
    assertEquals(Arrays.asList("He", "llo"), deltas);
    assertNull(res.finishReason);
    assertEquals(0, res.usage.promptTokens);
    assertEquals(2, res.usage.totalTokens);

    // 2. Cancelling the returned Turn future sends llm:cancel with matching id.
    CompletableFuture<LLM.Turn> cancelled = llm.complete(Collections.singletonList(new LLM.Message("user", "cancel me")));
    Object id1 = Json.parseObject(ws.sent.get(1)).get("id");
    cancelled.cancel(false);
    Map<String, Object> cancelFrame = Json.parseObject(ws.sent.get(2));
    assertEquals("llm:cancel", cancelFrame.get("type"));
    assertEquals(id1, cancelFrame.get("id"));

    // 3. Gateway error frame rejects with gateway error code.
    CompletableFuture<LLM.Turn> errored = llm.complete(Collections.singletonList(new LLM.Message("user", "fail")));
    Object id2 = Json.parseObject(ws.sent.get(3)).get("id");
    ws.message(Json.canonical(Json.obj("type", "error", "id", id2, "code", "UPSTREAM", "error", "model down")));
    Throwable cause = assertThrows(java.util.concurrent.ExecutionException.class, () -> errored.get(1, TimeUnit.SECONDS)).getCause();
    assertEquals("UPSTREAM", ((CodedException) cause).getCode());
    c.stop();
  }
}

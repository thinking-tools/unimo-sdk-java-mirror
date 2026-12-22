package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.shared.Json;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/** Options serialise sparsely (the gateway treats null and "" as unset, but we omit them) and image rows parse. */
class SearchTest {
  @Test
  void optionsOmitUnsetFields() {
    Search.Options o = new Search.Options();
    assertNull(o.toJson());
    o.country = "DE";
    o.city = "";
    o.safesearch = "off";
    assertEquals(Json.obj("country", "DE", "safesearch", "off"), o.toJson());
  }

  @Test
  void imageRowsParseWithOptionalSize() {
    Map<String, Object> frame = Json.parseObject(
        "{\"type\":\"search:results\",\"cached\":false,\"data\":{\"query\":\"q\",\"results\":["
            + "{\"title\":\"t\",\"url\":\"https://a/\",\"src\":\"https://cdn/x.jpg\",\"width\":640,\"height\":480},"
            + "{\"title\":\"u\",\"url\":\"https://b/\",\"src\":\"https://cdn/y.jpg\"}]}}");
    Search.ImageResponse r = Search.parseImageResponse(frame);
    assertEquals(2, r.results.size());
    assertEquals(640, r.results.get(0).width);
    assertNull(r.results.get(1).width);
    assertEquals("https://cdn/y.jpg", r.results.get(1).src);
  }

  @Test
  void aSearchWakesTheSocketAndWaitsForItWhileASuggestionDoesNot() throws Exception {
    List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
    Connection c = ConnectionRecoveryTest.fakeConnection(sockets);
    sockets.get(0).open();
    sockets.get(0).closeFromServer(1006, "gone"); // asleep on backoff now
    ScheduledFuture<?> backoff = c.reconnectTask;
    Search search = new Search(c);

    Throwable refused = assertThrows(ExecutionException.class, () -> search.suggest("q").get(1, TimeUnit.SECONDS)).getCause();
    assertEquals("CONNECTION_CLOSED", ((CodedException) refused).getCode()); // typing-time: not worth a wait
    assertEquals(1, sockets.size());

    CompletableFuture<Search.Response> results = search.search("q");
    assertTrue(backoff.isCancelled(), "the search waited out the backoff");
    assertEquals(2, sockets.size());
    sockets.get(1).open();
    Map<String, Object> query = Json.parseObject(sockets.get(1).sent.get(0));
    assertEquals("search:query", query.get("type"));
    sockets.get(1).message(Json.canonical(Json.obj(
        "type", "search:results", "id", query.get("id"), "cached", false, "data", Json.obj("query", "q", "results", Json.arr()))));
    assertEquals("q", results.get(1, TimeUnit.SECONDS).query);
    c.stop();
  }

  @Test
  void suggestSearchWithEarlySuggestionsAndImageSearchForwardOptionsAndParseAllFields() throws Exception {
    List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
    Connection c = ConnectionRecoveryTest.fakeConnection(sockets);
    ConnectionRecoveryTest.FakeSocket ws = sockets.get(0);
    ws.open();
    Search search = new Search(c);

    Search.Options opts = new Search.Options();
    opts.country = "DE";
    opts.lang = "de";
    opts.city = "Berlin";
    opts.safesearch = "strict";
    opts.freshness = "week";

    // 1. suggest with options
    CompletableFuture<List<String>> sug = search.suggest("  pqc ", opts);
    Map<String, Object> f0 = Json.parseObject(ws.sent.get(0));
    assertEquals("search:typing", f0.get("type"));
    assertEquals("pqc", f0.get("query"));
    assertEquals(opts.toJson(), f0.get("options"));
    ws.message(Json.canonical(Json.obj("type", "search:suggestions", "id", f0.get("id"), "suggestions", Json.arr("pqc kem", "pqc dsa"))));
    assertEquals(java.util.Arrays.asList("pqc kem", "pqc dsa"), sug.get(1, TimeUnit.SECONDS));

    // 2. web search with early suggestions callback + full Result fields (and non-Map entry skipped)
    List<List<String>> early = new CopyOnWriteArrayList<>();
    CompletableFuture<Search.Response> web = search.search("pqc", early::add);
    Map<String, Object> f1 = Json.parseObject(ws.sent.get(1));
    assertEquals("search:query", f1.get("type"));
    ws.message(Json.canonical(Json.obj("type", "search:suggestions", "id", f1.get("id"), "suggestions", Json.arr("pqc early"))));
    ws.message(Json.canonical(Json.obj(
        "type", "search:results", "id", f1.get("id"), "cached", true,
        "data", Json.obj("query", "pqc", "results", Json.arr(
            "not-a-map",
            Json.obj("title", "NIST", "url", "https://nist.gov", "description", "FIPS", "age", "2d", "favicon", "https://nist.gov/f.ico"))))));
    Search.Response r = web.get(1, TimeUnit.SECONDS);
    assertEquals(java.util.Collections.singletonList(java.util.Collections.singletonList("pqc early")), early);
    assertTrue(r.cached);
    assertEquals(1, r.results.size());
    assertEquals("NIST", r.results.get(0).title);
    assertEquals("https://nist.gov", r.results.get(0).url);
    assertEquals("FIPS", r.results.get(0).description);
    assertEquals("2d", r.results.get(0).age);
    assertEquals("https://nist.gov/f.ico", r.results.get(0).favicon);

    // 3. image search sends vertical="images" + options
    CompletableFuture<Search.ImageResponse> imgs = search.searchImages("pqc", opts);
    Map<String, Object> f2 = Json.parseObject(ws.sent.get(2));
    assertEquals("images", f2.get("vertical"));
    assertEquals(opts.toJson(), f2.get("options"));
    ws.message(Json.canonical(Json.obj(
        "type", "search:results", "id", f2.get("id"), "cached", false,
        "data", Json.obj("query", "pqc", "results", Json.arr(
            "skip-me",
            Json.obj("title", "img", "url", "https://a", "src", "https://cdn/i.png", "width", 100, "height", 80))))));
    Search.ImageResponse ir = imgs.get(1, TimeUnit.SECONDS);
    assertEquals("pqc", ir.query);
    assertEquals(1, ir.results.size());
    assertEquals(80, ir.results.get(0).height);
    c.stop();
  }

  @Test
  void rejectsBlankQueriesMissingDataThrowingCallbackAndGatewayErrorFrame() {
    List<ConnectionRecoveryTest.FakeSocket> sockets = new CopyOnWriteArrayList<>();
    Connection c = ConnectionRecoveryTest.fakeConnection(sockets);
    ConnectionRecoveryTest.FakeSocket ws = sockets.get(0);
    ws.open();
    Search search = new Search(c);

    for (String blank : new String[] {null, "", "   \t\n"}) {
      assertEquals("EMPTY_QUERY", assertThrows(CodedException.class, () -> search.suggest(blank)).getCode());
      assertEquals("EMPTY_QUERY", assertThrows(CodedException.class, () -> search.search(blank)).getCode());
      assertEquals("EMPTY_QUERY", assertThrows(CodedException.class, () -> search.searchImages(blank, null)).getCode());
    }
    assertTrue(ws.sent.isEmpty());

    // Missing data in search:results -> BAD_FRAME (both web and images)
    CompletableFuture<Search.Response> badWeb = search.search("q");
    Object id0 = Json.parseObject(ws.sent.get(0)).get("id");
    ws.message(Json.canonical(Json.obj("type", "search:results", "id", id0)));
    assertEquals("BAD_FRAME", ((CodedException) assertThrows(ExecutionException.class, () -> badWeb.get(1, TimeUnit.SECONDS)).getCause()).getCode());

    CompletableFuture<Search.ImageResponse> badImg = search.searchImages("q", null);
    Object id1 = Json.parseObject(ws.sent.get(1)).get("id");
    ws.message(Json.canonical(Json.obj("type", "search:results", "id", id1)));
    assertEquals("BAD_FRAME", ((CodedException) assertThrows(ExecutionException.class, () -> badImg.get(1, TimeUnit.SECONDS)).getCause()).getCode());

    // Throwing onSuggestions rejects with HANDLER_ERROR
    CompletableFuture<Search.Response> handlerFails = search.search("q", s -> { throw new IllegalStateException("boom"); });
    Object id2 = Json.parseObject(ws.sent.get(2)).get("id");
    ws.message(Json.canonical(Json.obj("type", "search:suggestions", "id", id2, "suggestions", Json.arr("a"))));
    assertEquals("HANDLER_ERROR", ((CodedException) assertThrows(ExecutionException.class, () -> handlerFails.get(1, TimeUnit.SECONDS)).getCause()).getCode());

    // Gateway error frame carries its code
    CompletableFuture<Search.Response> gwErr = search.search("q");
    Object id3 = Json.parseObject(ws.sent.get(3)).get("id");
    ws.message(Json.canonical(Json.obj("type", "error", "id", id3, "code", "INVALID_OPTIONS", "error", "bad country")));
    assertEquals("INVALID_OPTIONS", ((CodedException) assertThrows(ExecutionException.class, () -> gwErr.get(1, TimeUnit.SECONDS)).getCause()).getCode());
    c.stop();
  }
}

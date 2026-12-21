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
}

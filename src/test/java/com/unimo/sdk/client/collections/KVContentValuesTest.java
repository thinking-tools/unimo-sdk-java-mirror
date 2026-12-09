package com.unimo.sdk.client.collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * A collection holds what the TS, Java and Swift SDKs all read alike (I-JSON, RFC 7493): a value a save
 * would not carry as it is is refused where it is set, and every number another SDK wrote is saved again
 * as the same number. A fraction from another device used to make every later save here fail.
 */
class KVContentValuesTest {
  private static final String HALF = String.valueOf((char) 0xD83D); // half of an emoji

  @Test
  void savesAgainTheFractionsAnotherDeviceWrote() {
    KVContent kv = KVContent.deserialize(Helpers.utf8("{\"price\":1.5,\"at\":1765195200000,\"tiny\":1e-7}"));
    kv.set("count", 3L);
    Map<String, Object> back = Json.parseObject(Helpers.fromUtf8(kv.serialize()));
    assertEquals(1.5, back.get("price"));
    assertEquals(1765195200000L, back.get("at"));
    assertEquals(1e-7, back.get("tiny"));
  }

  @Test
  void writesEveryNumberSoItReadsBackTheSame() {
    for (double d : new double[] {0.1, 1.5, -0.25, 1e-7, Double.MIN_VALUE, 2e23, 1e300, Double.MAX_VALUE, 123456.789}) {
      assertEquals(d, Double.parseDouble(Json.write(d)), Json.write(d));
    }
    assertEquals("3", Json.write(3.0)); // as JS writes it, not "3.0"
    assertEquals("0", Json.write(-0.0));
    assertEquals("9007199254740991", Json.write((double) Json.MAX_SAFE_INTEGER));
  }

  @Test
  void refusesWhatASaveWouldNotCarryAsItIs() {
    List<Object> cycle = new ArrayList<>();
    cycle.add(cycle);
    Object[] unsaveable = {
      Double.NaN, Double.POSITIVE_INFINITY, 9007199254740992L, -9007199254740992L, 1e21, "a" + HALF,
      Arrays.asList(1L, Double.NaN), Collections.singletonMap("deep", HALF), Collections.singletonMap(1, "x"),
      Collections.singletonMap(HALF, "x"), cycle, new Date(0), new int[] {1}, new StringBuilder("x"),
    };
    for (Object value : unsaveable) {
      CodedException refused = assertThrows(CodedException.class, () -> new KVContent().set("k", value), String.valueOf(value));
      assertEquals("UNSAVEABLE_VALUE", refused.getCode());
    }
    KVContent kv = new KVContent();
    kv.set("k", Json.obj("a", 1L));
    assertEquals("UNSAVEABLE_VALUE", assertThrows(CodedException.class, () -> kv.patch("k", Json.obj("b", Double.NaN))).getCode());
    assertEquals("UNSAVEABLE_VALUE", assertThrows(CodedException.class, () -> kv.set(HALF, 1L)).getCode());
    assertEquals(Collections.singletonMap("k", Json.obj("a", 1L)), kv.data.get()); // nothing refused was applied
  }

  @Test
  void takesEveryValueAllSdksReadAlike() {
    List<Object> shared = Arrays.asList(1L, 2L);
    Object[] saveable = {
      null, true, "", "Gr\u00fce " + new String(Character.toChars(0x1F600)), 0, -7L, Json.MAX_SAFE_INTEGER, -Json.MAX_SAFE_INTEGER, 1.5, 0.1f, 1e-7,
      Arrays.asList(shared, shared), Json.obj("nested", Json.obj("list", Arrays.asList(1L, "x", null))),
    };
    KVContent kv = new KVContent();
    for (int i = 0; i < saveable.length; i++) kv.set("k" + i, saveable[i]);
    assertEquals(saveable.length, Json.parseObject(Helpers.fromUtf8(kv.serialize())).size());
  }

  @Test
  void writesPairedSurrogateAsUtf8AndRefusesNonIJsonOnSerialize() {
    String emoji = new String(Character.toChars(0x1F600));
    assertEquals("\"" + emoji + "\"", Json.write(emoji)); // a pair stays as it is
    for (Object bad : new Object[] {Double.NaN, 9007199254740992L, "a" + HALF, "a\uFFFE"}) {
      KVContent kv = new KVContent(Collections.singletonMap("k", bad)); // bypassed past set
      assertEquals("UNSAVEABLE_VALUE", assertThrows(CodedException.class, kv::serialize).getCode());
    }
  }

  @Test
  void readsAWholeNumberPastLongAsTheDoubleJsHolds() {
    assertEquals(9.223372036854776E18, Json.parse("9223372036854775808"));
    assertThrows(IllegalArgumentException.class, () -> Json.parse("1e400"));
  }

  @Test
  void refusesUnicodeNoncharactersInKeysValuesNestedKeysAndPatches() {
    int[] nonchars = {0xFDD0, 0xFDEF, 0xFFFE, 0xFFFF, 0x1FFFE, 0x10FFFF};
    for (int cp : nonchars) {
      String bad = "x" + new String(Character.toChars(cp));
      KVContent kv = new KVContent();
      kv.set("k", Json.obj("a", 1L));
      assertEquals("UNSAVEABLE_VALUE", assertThrows(CodedException.class, () -> kv.set(bad, 1L)).getCode());
      assertEquals("UNSAVEABLE_VALUE", assertThrows(CodedException.class, () -> kv.set("v", bad)).getCode());
      assertEquals("UNSAVEABLE_VALUE", assertThrows(CodedException.class, () -> kv.set("v", Collections.singletonList(bad))).getCode());
      assertEquals("UNSAVEABLE_VALUE", assertThrows(CodedException.class, () -> kv.set("v", Collections.singletonMap(bad, 1L))).getCode());
      assertEquals("UNSAVEABLE_VALUE", assertThrows(CodedException.class, () -> kv.patch("k", Json.obj("b", bad))).getCode());
      assertEquals(Collections.singletonMap("k", Json.obj("a", 1L)), kv.data.get());
    }
  }

  @Test
  void deserializeRejectsBomInvalidUtf8NonObjectAndDuplicateKeys() {
    byte[] body = Helpers.utf8("{\"a\":1}");
    byte[] withBom = Helpers.concat(new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF}, body);
    byte[] badUtf8 = new byte[] {0x7B, 0x22, (byte) 0xFF, 0x22, 0x3A, 0x31, 0x7D};
    String emoji = new String(Character.toChars(0x1F600));
    byte[][] invalid = {
      withBom,
      badUtf8,
      Helpers.utf8("[1]"),
      Helpers.utf8("null"),
      Helpers.utf8("\"hi\""),
      Helpers.utf8("{"),
      Helpers.utf8("{\"a\":1,\"a\":2}"),
      Helpers.utf8("{\"a\":1,\"\\u0061\":2}"),
      Helpers.utf8("{\"" + emoji + "\":1,\"\\ud83d\\ude00\":2}"),
      Helpers.utf8("{\"outer\":[{\"x\":1,\"x\":2}]}"),
      Helpers.utf8("{\"k\":\"a\\ud83d\"}"),
      Helpers.utf8("{\"a\\ud83d\":1}"),
      Helpers.utf8("{\"k\":\"a\\ufffe\"}"),
      Helpers.utf8("{\"k\":\"a\\ufdd0\"}"),
      Helpers.utf8("{\"k\":\"a\\ud83f\\udffe\"}"),
      Helpers.utf8("{\"k\":\"a\uFFFF\"}"),
      Helpers.utf8("{\"a\\ufffe\":1}"),
      Helpers.utf8("{\"n\":9007199254740992}"),
      Helpers.utf8("{\"n\":-9007199254740992}"),
      Helpers.utf8("{\"n\":1e21}"),
      Helpers.utf8("{\"n\":1e400}"),
      Helpers.utf8("{\"n\":9223372036854775808}"),
    };
    for (byte[] raw : invalid) {
      CodedException err = assertThrows(CodedException.class, () -> KVContent.deserialize(raw));
      assertEquals("BAD_JSON", err.getCode());
    }
    KVContent ok = KVContent.deserialize(Helpers.utf8("{\"a\":\"a\",\"list\":[{\"x\":1},{\"x\":2}]}"));
    assertEquals("a", ok.get("a"));
  }
}

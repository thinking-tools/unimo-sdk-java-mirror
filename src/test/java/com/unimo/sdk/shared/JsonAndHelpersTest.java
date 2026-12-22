package com.unimo.sdk.shared;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Serialization, parsing, escaping and encoding invariants for {@link Json} and {@link Helpers}.
 * {@link Json#canonical} produces the exact bytes ML-DSA signatures cover across TS, Java and Swift.
 */
class JsonAndHelpersTest {

  @Test
  void canonicalRejectsFractionsAndUnsupportedTypesToPreventSignatureDivergence() {
    assertThrows(IllegalArgumentException.class, () -> Json.canonical(1.5));
    assertThrows(IllegalArgumentException.class, () -> Json.canonical(1.5f));
    assertThrows(IllegalArgumentException.class, () -> Json.canonical(new Date(0)));
    assertThrows(IllegalArgumentException.class, () -> Json.write(Double.NaN));
    assertThrows(IllegalArgumentException.class, () -> Json.write(Double.POSITIVE_INFINITY));
    assertThrows(IllegalArgumentException.class, () -> Json.write(new Date(0)));
    assertThrows(IllegalArgumentException.class, () -> Json.obj("onlyKey"));
  }

  @Test
  void canonicalHandlesAllIntegralTypesAndSortsKeysByUtf16CodeUnit() {
    Map<String, Object> m =
        Json.obj(
            "\uFFFF", (byte) 5,
            "\uD83D\uDE00", (short) 4,
            "\u00E9", 1,
            "z", 2L,
            "Z", BigInteger.valueOf(3));
    assertEquals("{\"Z\":3,\"z\":2,\"\u00E9\":1,\"\uD83D\uDE00\":4,\"\uFFFF\":5}", Json.canonical(m));
    assertEquals("{\"a\":1,\"b\":null,\"c\":false,\"d\":true,\"e\":[1,2]}",
        Json.canonical(Json.obj("e", Json.arr(1, 2), "d", true, "c", false, "b", null, "a", 1)));
  }

  @Test
  void escapesAndUnescapesAllJsonControlCharsSlashesAndLoneSurrogates() {
    String raw = "\" \\ / \b \f \n \r \t \u0001 \u001F";
    String encoded = Json.canonical(raw);
    assertEquals("\"\\\" \\\\ / \\b \\f \\n \\r \\t \\u0001 \\u001f\"", encoded);
    assertEquals(raw, Json.parse(encoded));
    // Forward slash escape \/ from external JSON parses back to /.
    assertEquals("a/b", Json.parse("\"a\\/b\""));

    // Lone high and lone low surrogates escape as hex unicode escapes; paired emoji stays intact.
    String loneHigh = "x" + (char) 0xD83D + "y";
    String loneLow = "x" + (char) 0xDE00 + "y";
    assertEquals("\"x\\ud83dy\"", Json.canonical(loneHigh));
    assertEquals("\"x\\ude00y\"", Json.canonical(loneLow));
    assertEquals(loneHigh, Json.parse(Json.canonical(loneHigh)));
    assertEquals(loneLow, Json.parse(Json.canonical(loneLow)));
    assertFalse(Json.isWellFormed(loneHigh));
    assertFalse(Json.isWellFormed(loneLow));
    assertFalse(Json.isWellFormed(String.valueOf((char) 0xD83D))); // high surrogate at end of string
    assertTrue(Json.isWellFormed("ok \uD83D\uDE00"));
  }

  @Test
  void parserRejectsMalformedJsonAndTrailingContent() {
    String[] malformed = {
      "",
      "   ",
      "{\"a\":1} extra",
      "{\"a\" 1}",
      "{\"a\":1 \"b\":2}",
      "{1:2}",
      "[1 2]",
      "\"\\x\"",
      "tru",
      "fals",
      "nul",
      "{\"a\":}",
      "1e400",
    };
    for (String bad : malformed) {
      assertThrows(IllegalArgumentException.class, () -> Json.parse(bad), bad);
    }
    assertThrows(IllegalArgumentException.class, () -> Json.parseObject("[1,2]"));
    assertThrows(IllegalArgumentException.class, () -> Json.parseObjectStrict("{\"a\":1} trailing"));
    assertEquals(Collections.emptyMap(), Json.parse(" \t\r\n { } \r\n "));
    assertEquals(Collections.emptyList(), Json.parse(" [ ] "));
    assertEquals(Arrays.asList(1L, -2L, 3.5, true, false, null), Json.parse("[1, -2, 3.5, true, false, null]"));
  }

  @Test
  void helpersHexBase64ConcatAndIsoNow() {
    byte[] bytes = {0x00, 0x0f, (byte) 0xab, (byte) 0xff};
    assertEquals("000fabff", Helpers.hex(bytes));
    assertArrayEquals(bytes, Helpers.fromHex("000fabff"));
    assertThrows(IllegalArgumentException.class, () -> Helpers.fromHex("abc"));
    assertArrayEquals(bytes, Helpers.fromBase64(Helpers.base64(bytes)));
    assertArrayEquals(new byte[] {1, 2, 3, 4}, Helpers.concat(new byte[] {1}, new byte[0], new byte[] {2, 3, 4}));
    assertTrue(Helpers.isoNow().matches("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{3}Z$"));
  }
}

package com.unimo.sdk.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.lang.reflect.Field;
import org.junit.jupiter.api.Test;

class SeedRandomTest {
  @Test
  void handsOutTheSeedInOrderAndKeepsNoCopyOfWhatItHandedOut() throws Exception {
    SeedRandom random = new SeedRandom(new byte[] {1, 2, 3, 4});
    byte[] first = new byte[1];
    byte[] rest = new byte[3];
    random.nextBytes(first);
    random.nextBytes(rest);

    assertArrayEquals(new byte[] {1}, first);
    assertArrayEquals(new byte[] {2, 3, 4}, rest);
    Field held = SeedRandom.class.getDeclaredField("seed");
    held.setAccessible(true);
    assertArrayEquals(new byte[4], (byte[]) held.get(random));
  }
}

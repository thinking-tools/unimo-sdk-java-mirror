package com.unimo.sdk.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.unimo.sdk.Client;
import com.unimo.sdk.shared.Consts;
import org.junit.jupiter.api.Test;

/** A seed anyone can make again makes keys anyone can make again (as in ts-sdk's assertSeed). */
class AssertSeedTest {
  private static final int LENGTH = Consts.DEFAULT_SEED_LENGTH_BYTES;

  @Test
  void keysAreMadeOnlyFromASeedNobodyCanGuess() {
    // One that failed to load arrives empty or short, one wiped after use all zero.
    for (byte[] seed : new byte[][] {null, new byte[0], CryptoUtils.generateRandomBytes(LENGTH - 1), new byte[LENGTH]}) {
      assertEquals("INVALID_SEED", assertThrows(CodedException.class, () -> CryptoUtils.deriveSeeds(seed)).getCode());
    }
    CryptoUtils.deriveSeeds(CryptoUtils.generateRandomBytes(LENGTH));
    // Every byte counts, the first as the last.
    byte[] first = new byte[LENGTH];
    byte[] last = new byte[LENGTH];
    first[0] = 1;
    last[LENGTH - 1] = 1;
    CryptoUtils.deriveSeeds(first);
    CryptoUtils.deriveSeeds(last);
  }

  @Test
  void aRegistrationWithSuchASeedIsRefusedBeforeAnythingIsSent() {
    Client client = new Client("http://127.0.0.1:9"); // nothing listens: a request would fail, not throw
    CodedException refused =
        assertThrows(CodedException.class, () -> client.register("seedless", "a@example.com", "laptop", new byte[LENGTH]));
    assertEquals("INVALID_SEED", refused.getCode());
  }
}

package com.unimo.sdk.crypto;

import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

/**
 * Port of {@code ts-sdk/src_ts/crypto/CryptoUtils.ts}. SHA-384 via the JDK; HKDF-SHA-384 and the
 * seed/key/memberId derivations via BouncyCastle. All outputs must match the noble originals
 * byte-for-byte.
 */
public final class CryptoUtils {
  private CryptoUtils() {}

  private static final SecureRandom RNG = new SecureRandom();

  public static byte[] generateRandomBytes(int length) {
    if (length <= 0) throw new CodedException("Length must be a positive integer", "INVALID_LENGTH");
    byte[] b = new byte[length];
    RNG.nextBytes(b);
    return b;
  }

  public static byte[] generateRandomBytes() {
    return generateRandomBytes(32);
  }

  public static byte[] sha384(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-384").digest(data);
    } catch (NoSuchAlgorithmException e) {
      throw new CodedException("SHA-384 unavailable", "NO_SHA384", e);
    }
  }

  /** HKDF-SHA-384 without a salt (RFC 5869 then uses zeros): every key put in is already uniformly random. */
  public static byte[] hkdf384(byte[] ikm, String info, int length) {
    HKDFBytesGenerator g = new HKDFBytesGenerator(new SHA384Digest());
    g.init(new HKDFParameters(ikm, null, Helpers.utf8(info)));
    byte[] out = new byte[length];
    g.generateBytes(out, 0, length);
    return out;
  }

  /** A name for {@code data}: the first 32 bytes of its SHA-384 as hex, the 64-hex form every id and key takes. */
  public static String hashName(byte[] data) {
    return Helpers.hex(Arrays.copyOf(sha384(data), 32));
  }

  public static String hashName(String data) {
    return hashName(Helpers.utf8(data));
  }

  public static final class Seeds {
    public final byte[] kemSeed;
    public final byte[] dsaSeed;

    Seeds(byte[] kemSeed, byte[] dsaSeed) {
      this.kemSeed = kemSeed;
      this.dsaSeed = dsaSeed;
    }
  }

  /** Refuses a seed anyone can make again: one that failed to load arrives empty, one wiped after use all zero. */
  public static void assertSeed(byte[] seed) {
    boolean allZero = true;
    if (seed != null) for (byte b : seed) allZero &= b == 0;
    if (seed == null || seed.length < Consts.DEFAULT_SEED_LENGTH_BYTES || allZero) {
      throw new CodedException(
          "A seed must be at least " + Consts.DEFAULT_SEED_LENGTH_BYTES + " bytes, and not all zero", "INVALID_SEED");
    }
  }

  /** The seeds a member's keys are made from: every login, registration, invite claim and added device comes here. */
  public static Seeds deriveSeeds(byte[] masterSeed) {
    assertSeed(masterSeed);
    return new Seeds(
        hkdf384(masterSeed, Consts.CUSTOM_KEM_STRING, Consts.KEM_KEY_LENGTH_BYTES),
        hkdf384(masterSeed, Consts.CUSTOM_DSA_STRING, Consts.DSA_KEY_LENGTH_BYTES));
  }

  public static byte[] deriveKeyForRole(String role, byte[] rootKey) {
    return Consts.isManagerRole(role)
        ? rootKey
        : hkdf384(rootKey, Consts.CUSTOM_COLLECTION_LIST_STRING, Consts.DEFAULT_AEAD_KEY_LENGTH_BYTES);
  }

  public static String getMemberIdFromPubkey(byte[] dsaPublicKey) {
    return hashName(dsaPublicKey);
  }
}

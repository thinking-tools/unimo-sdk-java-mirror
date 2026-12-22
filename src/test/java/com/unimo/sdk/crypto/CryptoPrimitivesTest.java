package com.unimo.sdk.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

/**
 * Cryptographic boundary and adversarial tamper tests for {@link AEAD}, {@link CryptoPQ},
 * {@link CryptoUtils} and {@link SeedRandom} — mirrors ts-sdk's CryptoAEAD / CryptoPQ /
 * CryptoUtils suites (conformance vectors live in {@code CryptoConformanceTest}).
 */
class CryptoPrimitivesTest {

  private static byte[] flip(byte[] in, int byteIndex, int bit) {
    byte[] copy = in.clone();
    copy[byteIndex] ^= (byte) (1 << bit);
    return copy;
  }

  // ── AEAD ──

  @Test
  void aeadRoundTripsEmptyAndNonEmptyWithAndWithoutAadUsingFreshIvs() {
    byte[] key = AEAD.generateRawAEADKeyData();
    assertEquals(32, key.length);
    assertFalse(Arrays.equals(key, AEAD.generateRawAEADKeyData()));

    byte[] aad = Helpers.utf8("blob");
    for (byte[] plain : new byte[][] {new byte[0], Helpers.utf8("hello"), CryptoUtils.generateRandomBytes(4096)}) {
      byte[] a = AEAD.encrypt(key, plain, aad);
      byte[] b = AEAD.encrypt(key, plain, aad);
      assertEquals(12 + plain.length + 16, a.length);
      assertFalse(Arrays.equals(Arrays.copyOf(a, 12), Arrays.copyOf(b, 12)), "fresh IV per encrypt");
      assertArrayEquals(plain, AEAD.decrypt(key, a, aad));

      byte[] noAad = AEAD.encrypt(key, plain);
      assertArrayEquals(plain, AEAD.decrypt(key, noAad));
    }
  }

  @Test
  void aeadRejectsWrongKeyLengthAndShortCiphertext() {
    byte[] key = AEAD.generateRawAEADKeyData();
    byte[] plain = Helpers.utf8("secret");
    byte[] sealed = AEAD.encrypt(key, plain);

    for (int len : new int[] {0, 16, 31, 33}) {
      byte[] badKey = new byte[len];
      assertEquals("INVALID_KEY_LENGTH", assertThrows(CodedException.class, () -> AEAD.encrypt(badKey, plain)).getCode());
      assertEquals("INVALID_KEY_LENGTH", assertThrows(CodedException.class, () -> AEAD.decrypt(badKey, sealed)).getCode());
    }
    for (int len : new int[] {0, 1, 11}) {
      byte[] shortCt = new byte[len];
      assertEquals("INVALID_CIPHERTEXT_LENGTH", assertThrows(CodedException.class, () -> AEAD.decrypt(key, shortCt)).getCode());
    }
    // Bad IV length fails encryption cleanly with ENCRYPTION_FAILED.
    assertEquals(
        "ENCRYPTION_FAILED",
        assertThrows(CodedException.class, () -> AEAD.encryptWithIv(key, plain, new byte[0], null)).getCode());
  }

  @Test
  void aeadRejectsTamperedIvCiphertextTagTruncationWrongKeyAndWrongAad() {
    byte[] key = AEAD.generateRawAEADKeyData();
    byte[] other = AEAD.generateRawAEADKeyData();
    byte[] aad = Helpers.utf8("head");
    byte[] sealed = AEAD.encrypt(key, Helpers.utf8("sensitive payload"), aad);

    // Flip a bit in the IV, body, and authentication tag.
    for (int pos : new int[] {0, 6, 12, 20, sealed.length - 1}) {
      assertEquals("DECRYPTION_FAILED", assertThrows(CodedException.class, () -> AEAD.decrypt(key, flip(sealed, pos, 0), aad)).getCode());
    }
    // Truncated inside tag (12..length-1) and trailing byte appended.
    assertEquals("DECRYPTION_FAILED", assertThrows(CodedException.class, () -> AEAD.decrypt(key, Arrays.copyOf(sealed, 12), aad)).getCode());
    assertEquals("DECRYPTION_FAILED", assertThrows(CodedException.class, () -> AEAD.decrypt(key, Arrays.copyOf(sealed, sealed.length - 1), aad)).getCode());
    assertEquals("DECRYPTION_FAILED", assertThrows(CodedException.class, () -> AEAD.decrypt(key, Helpers.concat(sealed, new byte[] {0}), aad)).getCode());
    // Wrong key or mismatched AAD.
    assertEquals("DECRYPTION_FAILED", assertThrows(CodedException.class, () -> AEAD.decrypt(other, sealed, aad)).getCode());
    assertEquals("DECRYPTION_FAILED", assertThrows(CodedException.class, () -> AEAD.decrypt(key, sealed, Helpers.utf8("chunk"))).getCode());
    assertEquals("DECRYPTION_FAILED", assertThrows(CodedException.class, () -> AEAD.decrypt(key, sealed, null)).getCode());
  }

  // ── ML-KEM-1024 & ML-DSA-87 ──

  @Test
  void mlKemKeygenRejectsWrongSeedLengthAndMatchesFips203DzSplit() {
    for (int len : new int[] {0, 32, 63, 65}) {
      byte[] bad = new byte[len];
      assertEquals("INVALID_SEED_LENGTH", assertThrows(CodedException.class, () -> CryptoPQ.generateKemKeys(bad)).getCode());
    }
    byte[] seed = CryptoUtils.generateRandomBytes(64);
    CryptoPQ.KemKeyPair base = CryptoPQ.generateKemKeys(seed);
    assertArrayEquals(base.publicKey, CryptoPQ.generateKemKeys(seed.clone()).publicKey);
    // seed = d || z: flipping d (bytes 0..31) changes the public key; flipping z (bytes 32..63) keeps it.
    assertFalse(Arrays.equals(base.publicKey, CryptoPQ.generateKemKeys(flip(seed, 0, 0)).publicKey));
    assertArrayEquals(base.publicKey, CryptoPQ.generateKemKeys(flip(seed, 32, 0)).publicKey);
  }

  @Test
  void mlKemImplicitlyRejectsTamperedCiphertextAndWrongSecretKey() {
    CryptoPQ.KemKeyPair recipient = CryptoPQ.generateKemKeys(CryptoUtils.generateRandomBytes(64));
    CryptoPQ.KemKeyPair stranger = CryptoPQ.generateKemKeys(CryptoUtils.generateRandomBytes(64));
    CryptoPQ.Encapsulated enc = CryptoPQ.encapsulate(recipient.publicKey);
    assertEquals(32, enc.sharedSecret.length);
    assertArrayEquals(enc.sharedSecret, CryptoPQ.decapsulate(recipient, enc.cipherText));

    // Bit-flip in ciphertext yields a different 32-byte secret without throwing (FIPS 203 implicit rejection).
    byte[] flippedSecret = CryptoPQ.decapsulate(recipient, flip(enc.cipherText, 10, 3));
    assertEquals(32, flippedSecret.length);
    assertFalse(Arrays.equals(enc.sharedSecret, flippedSecret));

    // Decapsulating under another key yields a different shared secret.
    assertFalse(Arrays.equals(enc.sharedSecret, CryptoPQ.decapsulate(stranger, enc.cipherText)));
  }

  @Test
  void mlDsaRejectsBadInputsAndReturnsFalseOnTamperedSignatureMessageOrKey() {
    CryptoPQ.DsaKeyPair dsa = CryptoPQ.generateDsaKeys(CryptoUtils.generateRandomBytes(32));
    CryptoPQ.DsaKeyPair other = CryptoPQ.generateDsaKeys(CryptoUtils.generateRandomBytes(32));
    byte[] msg = Helpers.utf8("manifest v7");
    byte[] sig = CryptoPQ.sign(dsa.secretKey, msg);
    assertEquals(Consts.ML_DSA_SIGNATURE_SIZE, sig.length);
    assertTrue(CryptoPQ.verifySignature(dsa.publicKey, msg, sig));

    // Empty / null messages refused.
    assertEquals("EMPTY_MESSAGE", assertThrows(CodedException.class, () -> CryptoPQ.sign(dsa.secretKey, null)).getCode());
    assertEquals("EMPTY_MESSAGE", assertThrows(CodedException.class, () -> CryptoPQ.sign(dsa.secretKey, new byte[0])).getCode());
    assertEquals("EMPTY_MESSAGE", assertThrows(CodedException.class, () -> CryptoPQ.verifySignature(dsa.publicKey, null, sig)).getCode());
    assertEquals("EMPTY_MESSAGE", assertThrows(CodedException.class, () -> CryptoPQ.verifySignature(dsa.publicKey, new byte[0], sig)).getCode());

    // Wrong lengths refused with distinct codes.
    assertEquals(
        "INVALID_SIGNATURE_LENGTH",
        assertThrows(CodedException.class, () -> CryptoPQ.verifySignature(dsa.publicKey, msg, new byte[Consts.ML_DSA_SIGNATURE_SIZE - 1])).getCode());
    assertEquals(
        "INVALID_PUBLIC_KEY_LENGTH",
        assertThrows(CodedException.class, () -> CryptoPQ.verifySignature(new byte[Consts.ML_DSA_PUBLIC_KEY_SIZE - 1], msg, sig)).getCode());

    // Tampered signature, message, public key, all-zero signature, or wrong signer all verify false.
    assertFalse(CryptoPQ.verifySignature(dsa.publicKey, msg, flip(sig, 0, 0)));
    assertFalse(CryptoPQ.verifySignature(dsa.publicKey, msg, flip(sig, sig.length - 1, 7)));
    assertFalse(CryptoPQ.verifySignature(dsa.publicKey, flip(msg, 0, 0), sig));
    assertFalse(CryptoPQ.verifySignature(flip(dsa.publicKey, 0, 0), msg, sig));
    assertFalse(CryptoPQ.verifySignature(dsa.publicKey, msg, new byte[Consts.ML_DSA_SIGNATURE_SIZE]));
    assertFalse(CryptoPQ.verifySignature(other.publicKey, msg, sig));
  }

  // ── CryptoUtils & SeedRandom ──

  @Test
  void cryptoUtilsRandomBytesHkdfDomainSeparationAndRoleKeyDerivation() {
    byte[] def = CryptoUtils.generateRandomBytes();
    assertEquals(32, def.length);
    assertFalse(Arrays.equals(def, CryptoUtils.generateRandomBytes()));
    assertEquals("INVALID_LENGTH", assertThrows(CodedException.class, () -> CryptoUtils.generateRandomBytes(0)).getCode());
    assertEquals("INVALID_LENGTH", assertThrows(CodedException.class, () -> CryptoUtils.generateRandomBytes(-5)).getCode());

    byte[] ikm = new byte[32];
    assertFalse(Arrays.equals(CryptoUtils.hkdf384(ikm, "label-a", 32), CryptoUtils.hkdf384(ikm, "label-b", 32)));
    assertNotEquals(CryptoUtils.hashName("a"), CryptoUtils.hashName("b"));

    byte[] root = CryptoUtils.generateRandomBytes(32);
    assertSame(root, CryptoUtils.deriveKeyForRole(Consts.ROLE_OWNER, root));
    assertSame(root, CryptoUtils.deriveKeyForRole(Consts.ROLE_ADMIN, root));
    byte[] memberKey = CryptoUtils.deriveKeyForRole(Consts.ROLE_MEMBER, root);
    assertEquals(32, memberKey.length);
    assertFalse(Arrays.equals(root, memberKey));
    assertArrayEquals(memberKey, CryptoUtils.deriveKeyForRole(Consts.ROLE_VIEWER, root));
    assertArrayEquals(memberKey, CryptoUtils.deriveKeyForRole(Consts.ROLE_TEMP, root));
  }

  @Test
  void seedRandomThrowsLoudlyWhenOverRead() {
    SeedRandom rng = new SeedRandom(new byte[] {1, 2, 3, 4});
    rng.nextBytes(new byte[4]);
    assertEquals("SEED_EXHAUSTED", assertThrows(CodedException.class, () -> rng.nextBytes(new byte[1])).getCode());
  }

  @Test
  void createNewCredentialsForNonManagerWrapsDerivedRoleKeyWithoutZeroingCallerRootKey() {
    byte[] root = AEAD.generateRawAEADKeyData();
    byte[] rootCopy = root.clone();
    byte[] seed = CryptoUtils.generateRandomBytes(32);

    com.unimo.sdk.client.Members.MemberCredentials creds =
        com.unimo.sdk.client.Members.createNewCredentials("phone-01", Consts.ROLE_MEMBER, root, seed);

    assertArrayEquals(rootCopy, root, "caller's rootKey must never be zeroed");
    byte[] shared = CryptoPQ.decapsulate(creds.secrets.kemKeys, Helpers.fromBase64((String) creds.memberSlot.get("memberKemCiphertext")));
    byte[] unwrapped = AEAD.decrypt(shared, Helpers.fromBase64((String) creds.memberSlot.get("memberVaultKeyWrapped")));
    assertArrayEquals(CryptoUtils.deriveKeyForRole(Consts.ROLE_MEMBER, rootCopy), unwrapped);
  }
}

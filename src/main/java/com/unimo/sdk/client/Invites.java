package com.unimo.sdk.client;

import com.unimo.sdk.crypto.AEAD;
import com.unimo.sdk.crypto.CryptoPQ;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.util.Map;

/**
 * Port of {@code sdk/ts/src_ts/client/Invites.ts}. Client-only invite crypto — the server is a
 * blind drop-box that only sees the derived {@code inviteId} and the AEAD-sealed claim:
 *
 * <pre>
 *   inviteId   = HKDF-SHA-384(secret, "unimo-invite-id",   16) hex — server lookup handle
 *   channelKey = HKDF-SHA-384(secret, "unimo-invite-chan", 32)     — AEAD key for the drop-box
 * </pre>
 *
 * The claim is sign-then-seal: the invitee signs the canonical claim with its DSA key (proof of
 * possession), then AEAD-seals {@code {payload, signature}} under {@code channelKey}. The manager
 * verifies the signature against the presented {@code dsaPub} before enrolling the member.
 */
public final class Invites {
  private Invites() {}

  public static final class OpenedClaim {
    public final Map<String, Object> payload;
    public final boolean verified;

    OpenedClaim(Map<String, Object> payload, boolean verified) {
      this.payload = payload;
      this.verified = verified;
    }
  }

  /** Server lookup handle — HKDF of the secret (16 bytes → 32 hex), never the secret. */
  public static String deriveInviteId(byte[] secret) {
    return Helpers.hex(CryptoUtils.hkdf384(secret, Consts.INVITE_ID_INFO, Consts.INVITE_ID_LENGTH_BYTES));
  }

  public static byte[] deriveChannelKey(byte[] secret) {
    return CryptoUtils.hkdf384(secret, Consts.INVITE_CHANNEL_INFO, Consts.DEFAULT_AEAD_KEY_LENGTH_BYTES);
  }

  public static String encodeInviteCode(byte[] secret) {
    return Helpers.base64(secret);
  }

  public static byte[] decodeInviteCode(String code) {
    return Helpers.fromBase64(code.trim());
  }

  /** Sign the canonical payload with the invitee's DSA key, then AEAD-seal under channelKey. */
  public static String sealClaim(byte[] channelKey, Map<String, Object> payload, CryptoPQ.DsaKeyPair dsaKeys) {
    byte[] signature = CryptoPQ.sign(dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)));
    byte[] blob = Helpers.utf8(Json.canonical(Json.obj("payload", payload, "signature", Helpers.base64(signature))));
    return Helpers.base64(AEAD.encrypt(channelKey, blob));
  }

  /** Decrypt + verify proof-of-possession. {@code verified=false} on any signature/parse failure. */
  @SuppressWarnings("unchecked")
  public static OpenedClaim openClaim(byte[] channelKey, String sealedB64) {
    byte[] plain = AEAD.decrypt(channelKey, Helpers.fromBase64(sealedB64));
    Map<String, Object> parsed = Json.parseObject(Helpers.fromUtf8(plain));
    Map<String, Object> payload = (Map<String, Object>) parsed.get("payload");
    boolean verified;
    try {
      verified =
          CryptoPQ.verifySignature(
              Helpers.fromBase64((String) payload.get("dsaPub")),
              Helpers.utf8(Json.canonical(payload)),
              Helpers.fromBase64((String) parsed.get("signature")));
    } catch (RuntimeException e) {
      verified = false;
    }
    return new OpenedClaim(payload, verified);
  }
}

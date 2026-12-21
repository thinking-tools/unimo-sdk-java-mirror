package com.unimo.sdk.shared;

import com.unimo.sdk.crypto.CryptoPQ;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Port of the client-relevant validators in {@code sdk/ts/src_ts/shared/Validators.ts}. The
 * security-critical path is {@link #isValidVaultManifest}: re-canonicalize the manifest payload and
 * ML-DSA-verify the signature over its bytes against a manager signer slot — exactly the gate the TS
 * SDK runs on the manifest the server returns at login.
 */
public final class Validators {
  private Validators() {}

  /** The characters of an account, device or collection name. */
  private static final Pattern NAME_CHARS = Pattern.compile("^[a-zA-Z0-9_-]+$");
  private static final Pattern ACCOUNT_ID = Pattern.compile("^[a-f0-9]{64}$");
  private static final Pattern EMAIL =
      Pattern.compile("^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\\.[a-zA-Z]{2,}$");
  private static final Pattern VAULT_NAME = Pattern.compile("^[\\x20-\\x7E]+$");
  private static final Pattern RESERVED_SUBSTR = Pattern.compile("(official|verified|staff|support|admin)", Pattern.CASE_INSENSITIVE);
  /** "mod" only as a word of its own, so "model" and "modern" stay free. */
  private static final Pattern RESERVED_PREFIX =
      Pattern.compile("^(admin|support|staff|system|official|moderator|mod(?![a-z]))");

  private static final Set<String> RESERVED_USERNAMES =
      Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
          Consts.RECOVERY_DEVICE_NAME.toLowerCase(Locale.ROOT), // compared with the name in lower case
          "admin", "administrator", "root", "system", "sysadmin", "moderator", "mod", "superuser",
          "operator", "webmaster", "host", "owner", "founder", "creator",
          "support", "help", "helpdesk", "service", "customer-service", "staff", "team", "official",
          "verified", "info", "contact",
          "security", "abuse", "noreply", "no-reply", "postmaster", "hostmaster", "privacy", "legal",
          "dmca", "copyright",
          "api", "www", "mail", "ftp", "smtp", "pop", "imap", "login", "logout", "register", "signup",
          "signin", "auth", "oauth", "settings", "account", "profile", "dashboard", "home", "search",
          "discover",
          "everyone", "all", "none", "null", "undefined", "anonymous", "guest", "user", "test", "demo",
          "example", "sample",
          "latticestore", "lattice-store", "lattice", "latticeapp", "unimo", "unimo-app",
          "notification", "notifications", "alert", "alerts", "message", "messages", "payment",
          "billing", "invoice", "receipt")));

  private static boolean isAccountNameReserved(String accountName) {
    // Locale.ROOT: in a Turkish locale "ADMIN" lower-cases to "admın" and would pass
    String n = accountName.toLowerCase(Locale.ROOT).trim();
    if (RESERVED_USERNAMES.contains(n)) return true;
    if (RESERVED_PREFIX.matcher(n).find()) return true;
    return RESERVED_SUBSTR.matcher(n).find();
  }

  public static boolean validateAccountName(String accountName) {
    if (accountName == null || isAccountNameReserved(accountName)) return false;
    return accountName.length() >= Consts.ACCOUNT_NAME_MIN_LENGTH
        && accountName.length() <= Consts.ACCOUNT_NAME_MAX_LENGTH
        && NAME_CHARS.matcher(accountName).matches();
  }

  /**
   * Device (member) names are private to the vault, so no reserved-word rules apply; only the
   * recovery member's name is off-limits.
   */
  public static boolean validateDeviceName(String deviceName) {
    if (deviceName == null || Consts.RECOVERY_DEVICE_NAME.equals(deviceName)) return false;
    return deviceName.length() >= Consts.DEVICE_NAME_MIN_LENGTH
        && deviceName.length() <= Consts.DEVICE_NAME_MAX_LENGTH
        && NAME_CHARS.matcher(deviceName).matches();
  }

  public static boolean validateEmail(String email) {
    return email != null && email.length() >= 6 && email.length() <= 256 && EMAIL.matcher(email).matches();
  }

  private static boolean validateVaultName(String vaultName) {
    if (vaultName == null) return false;
    String t = vaultName.trim();
    return t.length() >= 3 && t.length() <= 128 && VAULT_NAME.matcher(t).matches();
  }

  /** The name as given, not trimmed: it is stored as given, so " notes" must not pass as "notes". */
  public static boolean isValidCollectionName(String name) {
    if (name == null) return false;
    return name.length() >= 1 && name.length() <= 64 && NAME_CHARS.matcher(name).matches();
  }

  public static boolean isValidCollectionType(String type) {
    return Consts.COLLECTION_TYPE_VFS.equals(type)
        || Consts.COLLECTION_TYPE_KV.equals(type)
        || Consts.COLLECTION_TYPE_LIST.equals(type)
        || Consts.COLLECTION_TYPE_CRDTLIST.equals(type);
  }

  @SuppressWarnings("unchecked")
  public static Map<String, Object> getMemberFromMemberSlots(List<?> memberSlots, Object memberId) {
    if (memberSlots == null) return null;
    for (Object o : memberSlots) {
      Map<String, Object> m = (Map<String, Object>) o;
      if (memberId.equals(m.get("memberId"))) return m;
    }
    return null;
  }

  /**
   * Verify an ML-DSA signature over {@code message} (a payload's canonical bytes) against the slot's
   * DSA public key. Mirrors TS {@code isValidSignature}. Throws on malformed inputs.
   */
  public static boolean isValidSignature(byte[] message, String signatureB64, Map<String, Object> memberSlot) {
    if (message == null || isBlank(signatureB64) || memberSlot == null) {
      throw new IllegalArgumentException("Missing or malformed signature components");
    }
    byte[] sig = Helpers.fromBase64(signatureB64);
    if (sig.length != Consts.ML_DSA_SIGNATURE_SIZE) throw new IllegalArgumentException("Invalid signature length");
    byte[] pub = Helpers.fromBase64((String) memberSlot.get("memberDsaPubkey"));
    if (pub.length != Consts.ML_DSA_PUBLIC_KEY_SIZE) throw new IllegalArgumentException("Invalid member public key length");
    return CryptoPQ.verifySignature(pub, message, sig);
  }

  /**
   * Full manifest validation: structure → suite → manager signer → expected type → signature.
   * Returns false on any failure.
   */
  @SuppressWarnings("unchecked")
  public static boolean isValidVaultManifest(Map<String, Object> manifest, String expectedType) {
    if (!isWellFormed(manifest, expectedType)) return false;
    Map<String, Object> payload = (Map<String, Object>) manifest.get("payload");
    Map<String, Object> signer =
        getMemberFromMemberSlots((List<Object>) payload.get("memberSlots"), (String) manifest.get("signerId"));
    if (signer == null) return false;
    String signerRole = (String) signer.get("memberRole");
    if (!Consts.ROLE_OWNER.equals(signerRole) && !Consts.ROLE_ADMIN.equals(signerRole)) return false;

    return isValidSignature(Helpers.utf8(Json.canonical(payload)), (String) manifest.get("signature"), signer);
  }

  /**
   * Whether {@code next}, held under {@code nextVersion}, may follow {@code trusted}, held under
   * {@code trustedVersion}: a manager of the manifest the device already trusts signed it, as one built on
   * {@code trusted} or on a later version. The signer's key is taken from {@code trusted}. The versions in
   * between need no look: a trusted manager signed the whole state. Both versions must rise: the signed one
   * stops an older manifest coming back, the server's number keeps the chain going forward.
   * shortcut: no rank check, so an ADMIN's change to the OWNER passes here (the gateway's {@code _outranking}
   * refuses it); add one if a device must hold against a gateway that does not.
   */
  @SuppressWarnings("unchecked")
  public static boolean follows(Map<String, Object> trusted, int trustedVersion, Map<String, Object> next, int nextVersion) {
    Map<String, Object> was = (Map<String, Object>) trusted.get("payload");
    if (!isWellFormed(next, (String) was.get("type"))) return false;
    Map<String, Object> now = (Map<String, Object>) next.get("payload");
    Object epoch = now.get("keyEpoch");
    if (!was.get("id").equals(now.get("id"))
        || ((Number) now.get("prevVersion")).longValue() < trustedVersion
        || nextVersion <= trustedVersion
        || !isWhole(epoch)
        || ((Number) epoch).longValue() < ((Number) was.get("keyEpoch")).longValue()) {
      return false;
    }
    Map<String, Object> signer =
        getMemberFromMemberSlots((List<Object>) was.get("memberSlots"), (String) next.get("signerId"));
    if (signer == null
        || !Consts.STATUS_ACTIVE.equals(signer.get("memberStatus"))
        || !Consts.isManagerRole((String) signer.get("memberRole"))) {
      return false;
    }
    return isValidSignature(Helpers.utf8(Json.canonical(now)), (String) next.get("signature"), signer);
  }

  /** Every field present, the suite, a whole prevVersion, the id, the name, the slots and the type. */
  @SuppressWarnings("unchecked")
  private static boolean isWellFormed(Map<String, Object> manifest, String expectedType) {
    if (manifest == null) return false;
    if (!hasKeys(manifest, "payload", "signerId", "signature")) return false;
    Map<String, Object> payload = (Map<String, Object>) manifest.get("payload");
    if (payload == null
        || !hasKeys(payload, "suite", "prevVersion", "name", "type", "id", "dsaPubkey", "kemPubkey", "memberSlots",
            "managerOnlyMemberList", "managerOnlyArea", "keyEpoch", "createdAt", "updatedAt")) {
      return false;
    }
    Object suite = payload.get("suite");
    Object prevVersion = payload.get("prevVersion");
    if (!isWhole(suite) || ((Number) suite).longValue() != Consts.CRYPTO_SUITE) return false;
    if (!isWhole(prevVersion) || ((Number) prevVersion).longValue() < 0) return false;
    String type = (String) payload.get("type");
    String name = (String) payload.get("name");
    String id = (String) payload.get("id");
    if (!(id instanceof String) || !ACCOUNT_ID.matcher(id).matches()) return false;
    boolean nameOk = Consts.VAULT_TYPE_ACCOUNT.equals(type) ? validateAccountName(name) : validateVaultName(name);
    if (!nameOk) return false;

    return validMemberSlots((List<Object>) payload.get("memberSlots")) && expectedType.equals(type);
  }

  /** An integer as {@link Json} parses one (Long) or a payload built here holds it (Integer). */
  private static boolean isWhole(Object o) {
    return o instanceof Long || o instanceof Integer;
  }

  private static final String[] SLOT_REQUIRED = {
    "memberId", "memberRole", "memberStatus", "memberKemCiphertext", "memberVaultKeyWrapped",
    "memberDsaPubkey", "createdAt", "updatedAt"
  };

  @SuppressWarnings("unchecked")
  private static boolean validMemberSlots(List<Object> slots) {
    if (slots == null || slots.isEmpty()) return false;
    for (Object o : slots) {
      if (!(o instanceof Map)) return false;
      if (!hasKeys((Map<String, Object>) o, SLOT_REQUIRED)) return false;
    }
    return true;
  }

  private static boolean hasKeys(Map<String, Object> m, String... keys) {
    for (String k : keys) if (!m.containsKey(k)) return false;
    return true;
  }

  private static boolean isBlank(String s) {
    return s == null || s.trim().isEmpty();
  }
}

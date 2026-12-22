package com.unimo.sdk.shared;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.client.Members;
import com.unimo.sdk.client.Members.MemberCredentials;
import com.unimo.sdk.client.Members.MemberInfoBasics;
import com.unimo.sdk.crypto.AEAD;
import com.unimo.sdk.crypto.CryptoPQ;
import com.unimo.sdk.crypto.CryptoUtils;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Security-critical trust checks in {@link Validators} ({@link Validators#isValidVaultManifest},
 * {@link Validators#follows}, {@link Validators#isValidSignature}) plus {@link Consts#isManagerRole}
 * and {@link Validators#isValidCollectionType} — mirrors ts-sdk's {@code tests/validators.test.ts}.
 */
class ValidatorsManifestTest {
  private static MemberCredentials owner;
  private static MemberCredentials admin;
  private static Map<String, Object> registered;

  @BeforeAll
  static void buildBaseManifest() {
    byte[] masterKey = AEAD.generateRawAEADKeyData();
    owner = Members.createNewCredentials(Consts.RECOVERY_DEVICE_NAME, Consts.ROLE_OWNER, masterKey, CryptoUtils.generateRandomBytes(32));
    admin = Members.createNewCredentials("desktop-01", Consts.ROLE_ADMIN, masterKey, CryptoUtils.generateRandomBytes(32));
    MemberInfoBasics account = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    byte[] mgrKey = Members.getManagerKey(masterKey);
    String encList = Members.encryptMemberList(Json.arr(admin.memberEncryptedDetail, owner.memberEncryptedDetail), mgrKey);
    String encArea = Helpers.base64(AEAD.encrypt(mgrKey, Helpers.utf8(Json.canonical(Json.obj("v", 1, "invites", Json.arr())))));
    String ts = Helpers.isoNow();
    Map<String, Object> payload =
        Json.obj(
            "suite", Consts.CRYPTO_SUITE,
            "prevVersion", 0,
            "name", "trustchain",
            "email", "a@b.cd",
            "type", Consts.VAULT_TYPE_ACCOUNT,
            "id", account.memberId,
            "dsaPubkey", Helpers.base64(account.dsaKeys.publicKey),
            "kemPubkey", Helpers.base64(account.kemKeys.publicKey),
            "memberSlots", Json.arr(admin.memberSlot, owner.memberSlot),
            "managerOnlyMemberList", encList,
            "managerOnlyArea", encArea,
            "keyEpoch", 0,
            "createdAt", ts,
            "updatedAt", ts);
    registered = sign(payload, owner.secrets);
  }

  private static Map<String, Object> sign(Map<String, Object> payload, MemberInfoBasics signer) {
    return Json.obj(
        "payload", payload,
        "signerId", signer.memberId,
        "signature", Helpers.base64(CryptoPQ.sign(signer.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> cloneManifest(Map<String, Object> m) {
    return Json.parseObject(Json.canonical(m));
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> payloadOf(Map<String, Object> m) {
    return (Map<String, Object>) m.get("payload");
  }

  private static Map<String, Object> editAndSign(Map<String, Object> base, Map<String, Object> overrides, MemberInfoBasics by) {
    Map<String, Object> copy = cloneManifest(base);
    payloadOf(copy).putAll(overrides);
    return sign(payloadOf(copy), by);
  }

  @SuppressWarnings("unchecked")
  private static Object[] withExtraMember(Map<String, Object> base, String role, String status) {
    MemberInfoBasics extra = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    Map<String, Object> copy = cloneManifest(base);
    List<Object> slots = new ArrayList<>((List<Object>) payloadOf(copy).get("memberSlots"));
    Map<String, Object> slot = new LinkedHashMap<>((Map<String, Object>) slots.get(0));
    slot.put("memberId", extra.memberId);
    slot.put("memberRole", role);
    slot.put("memberStatus", status);
    slot.put("memberDsaPubkey", Helpers.base64(extra.dsaKeys.publicKey));
    slots.add(slot);
    payloadOf(copy).put("memberSlots", slots);
    return new Object[] {sign(payloadOf(copy), owner.secrets), extra};
  }

  // ── isValidVaultManifest ──

  @Test
  void acceptsOwnerAndAdminSignedManifestsAndTeamVaultNames() {
    assertTrue(Validators.isValidVaultManifest(registered, Consts.VAULT_TYPE_ACCOUNT));
    assertTrue(Validators.isValidVaultManifest(editAndSign(registered, Json.obj("prevVersion", 1), admin.secrets), Consts.VAULT_TYPE_ACCOUNT));

    // Team vaults use validateVaultName (printable ASCII 3..128 chars, trimmed).
    assertTrue(Validators.isValidVaultManifest(
        editAndSign(registered, Json.obj("type", Consts.VAULT_TYPE_TEAM, "name", "Engineering Team"), owner.secrets),
        Consts.VAULT_TYPE_TEAM));
    for (Object badTeamName : new Object[] {null, "ab", "a\nb", String.join("", Collections.nCopies(129, "x"))}) {
      assertFalse(Validators.isValidVaultManifest(
          editAndSign(registered, Json.obj("type", Consts.VAULT_TYPE_TEAM, "name", badTeamName), owner.secrets),
          Consts.VAULT_TYPE_TEAM));
    }
  }

  @Test
  void rejectsMalformedManifestStructureSuiteVersionsIdsSlotsAndTypeMismatch() {
    assertFalse(Validators.isValidVaultManifest(null, Consts.VAULT_TYPE_ACCOUNT));
    assertFalse(Validators.isValidVaultManifest(Json.obj(), Consts.VAULT_TYPE_ACCOUNT));
    assertFalse(Validators.isValidVaultManifest(Json.obj("payload", null, "signerId", owner.secrets.memberId, "signature", "x"), Consts.VAULT_TYPE_ACCOUNT));
    assertFalse(Validators.isValidVaultManifest(registered, Consts.VAULT_TYPE_TEAM));

    // Missing required payload key.
    Map<String, Object> missingKey = cloneManifest(registered);
    payloadOf(missingKey).remove("managerOnlyArea");
    assertFalse(Validators.isValidVaultManifest(missingKey, Consts.VAULT_TYPE_ACCOUNT));

    // Bad suite, prevVersion, id, name, memberSlots.
    List<Map<String, Object>> badOverrides = Arrays.asList(
        Json.obj("suite", 1),
        Json.obj("suite", "2"),
        Json.obj("prevVersion", -1),
        Json.obj("prevVersion", "0"),
        Json.obj("id", "not-64-hex"),
        Json.obj("id", null),
        Json.obj("name", "admin"),
        Json.obj("memberSlots", null),
        Json.obj("memberSlots", Collections.emptyList()),
        Json.obj("memberSlots", Collections.singletonList("not-a-map")),
        Json.obj("memberSlots", Collections.singletonList(Json.obj("memberId", owner.secrets.memberId))));
    for (Map<String, Object> bad : badOverrides) {
      assertFalse(Validators.isValidVaultManifest(editAndSign(registered, bad, owner.secrets), Consts.VAULT_TYPE_ACCOUNT), String.valueOf(bad));
    }
  }

  @Test
  @SuppressWarnings("unchecked")
  void rejectsMissingNonManagerOrMismatchedSignersAndMalformedSignatures() {
    // Unknown signerId.
    Map<String, Object> unknownSigner = cloneManifest(registered);
    unknownSigner.put("signerId", String.join("", Collections.nCopies(64, "f")));
    assertFalse(Validators.isValidVaultManifest(unknownSigner, Consts.VAULT_TYPE_ACCOUNT));

    // Owner's signature claimed under admin's signerId.
    Map<String, Object> wrongSigner = cloneManifest(registered);
    wrongSigner.put("signerId", admin.secrets.memberId);
    assertFalse(Validators.isValidVaultManifest(wrongSigner, Consts.VAULT_TYPE_ACCOUNT));

    // Non-manager (MEMBER) signer refused even with valid signature.
    Object[] withMember = withExtraMember(registered, Consts.ROLE_MEMBER, Consts.STATUS_ACTIVE);
    Map<String, Object> memberSigned = editAndSign((Map<String, Object>) withMember[0], Json.obj(), (MemberInfoBasics) withMember[1]);
    assertFalse(Validators.isValidVaultManifest(memberSigned, Consts.VAULT_TYPE_ACCOUNT));

    // Direct isValidSignature error branches.
    byte[] msg = Helpers.utf8("payload");
    assertThrows(IllegalArgumentException.class, () -> Validators.isValidSignature(null, "AA==", owner.memberSlot));
    assertThrows(IllegalArgumentException.class, () -> Validators.isValidSignature(msg, null, owner.memberSlot));
    assertThrows(IllegalArgumentException.class, () -> Validators.isValidSignature(msg, "   ", owner.memberSlot));
    assertThrows(IllegalArgumentException.class, () -> Validators.isValidSignature(msg, "AA==", null));
    assertThrows(IllegalArgumentException.class, () -> Validators.isValidSignature(msg, Helpers.base64(new byte[10]), owner.memberSlot));
    Map<String, Object> badPubSlot = new LinkedHashMap<>(owner.memberSlot);
    badPubSlot.put("memberDsaPubkey", Helpers.base64(new byte[10]));
    assertThrows(IllegalArgumentException.class, () -> Validators.isValidSignature(msg, Helpers.base64(new byte[Consts.ML_DSA_SIGNATURE_SIZE]), badPubSlot));
    assertNull(Validators.getMemberFromMemberSlots(null, owner.secrets.memberId));
  }

  // ── follows (anchored trust chain) ──

  @Test
  void followsAcceptsValidProgressionAndRejectsRegressionWrongIdOrBadEpoch() {
    assertTrue(Validators.follows(registered, 1, editAndSign(registered, Json.obj("prevVersion", 1), owner.secrets), 2));
    assertTrue(Validators.follows(registered, 1, editAndSign(registered, Json.obj("prevVersion", 4, "keyEpoch", 3), admin.secrets), 9));

    Map<String, Object> held = editAndSign(registered, Json.obj("keyEpoch", 2), owner.secrets);
    // nextVersion must strictly rise.
    assertFalse(Validators.follows(held, 3, editAndSign(held, Json.obj("prevVersion", 3), owner.secrets), 3));
    assertFalse(Validators.follows(held, 3, editAndSign(held, Json.obj("prevVersion", 3), owner.secrets), 2));
    // prevVersion must be >= trustedVersion.
    assertFalse(Validators.follows(held, 3, editAndSign(held, Json.obj("prevVersion", 2), owner.secrets), 4));
    // Lower or non-whole keyEpoch, different vault id, different type, or malformed manifest.
    assertFalse(Validators.follows(held, 1, editAndSign(held, Json.obj("prevVersion", 1, "keyEpoch", 1), owner.secrets), 2));
    assertFalse(Validators.follows(held, 1, editAndSign(held, Json.obj("prevVersion", 1, "keyEpoch", "2"), owner.secrets), 2));
    assertFalse(Validators.follows(held, 1, editAndSign(held, Json.obj("prevVersion", 1, "id", String.join("", Collections.nCopies(64, "a"))), owner.secrets), 2));
    assertFalse(Validators.follows(held, 1, editAndSign(held, Json.obj("prevVersion", 1, "type", Consts.VAULT_TYPE_TEAM), owner.secrets), 2));
    assertFalse(Validators.follows(held, 1, Json.obj(), 2));
  }

  @Test
  @SuppressWarnings("unchecked")
  void followsRejectsNonManagerInactiveOrUnknownSignerAndKeySwapAttack() {
    // Non-manager, REMOVED manager, INVITED manager all refused.
    String[][] disallowed = {
      {Consts.ROLE_MEMBER, Consts.STATUS_ACTIVE},
      {Consts.ROLE_ADMIN, Consts.STATUS_REMOVED},
      {Consts.ROLE_ADMIN, Consts.STATUS_INVITED},
    };
    for (String[] pair : disallowed) {
      Object[] built = withExtraMember(registered, pair[0], pair[1]);
      Map<String, Object> held = (Map<String, Object>) built[0];
      MemberInfoBasics signer = (MemberInfoBasics) built[1];
      assertFalse(Validators.follows(held, 1, editAndSign(held, Json.obj("prevVersion", 1), signer), 2), pair[0] + "/" + pair[1]);
    }

    // Newcomer listed only in `next` (not in `trusted`) is refused.
    Object[] newcomerBuilt = withExtraMember(registered, Consts.ROLE_ADMIN, Consts.STATUS_ACTIVE);
    Map<String, Object> nextWithNewcomer = editAndSign((Map<String, Object>) newcomerBuilt[0], Json.obj("prevVersion", 1), (MemberInfoBasics) newcomerBuilt[1]);
    assertFalse(Validators.follows(registered, 1, nextWithNewcomer, 2));

    // Key-swap attack: `next` replaces owner's DSA public key with attacker's and signs with attacker's key.
    // `follows` must check the signature against the key from `trusted`, not `next`.
    MemberInfoBasics impostor = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    Map<String, Object> swapped = cloneManifest(registered);
    payloadOf(swapped).put("prevVersion", 1);
    for (Object o : (List<Object>) payloadOf(swapped).get("memberSlots")) {
      Map<String, Object> slot = (Map<String, Object>) o;
      if (owner.secrets.memberId.equals(slot.get("memberId"))) {
        slot.put("memberDsaPubkey", Helpers.base64(impostor.dsaKeys.publicKey));
      }
    }
    Map<String, Object> forged = Json.obj(
        "payload", payloadOf(swapped),
        "signerId", owner.secrets.memberId,
        "signature", Helpers.base64(CryptoPQ.sign(impostor.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payloadOf(swapped))))));
    assertFalse(Validators.follows(registered, 1, forged, 2));
  }

  @Test
  void rolesAndCollectionTypesMatchWireContract() {
    assertTrue(Consts.isManagerRole(Consts.ROLE_OWNER));
    assertTrue(Consts.isManagerRole(Consts.ROLE_ADMIN));
    assertFalse(Consts.isManagerRole(Consts.ROLE_MEMBER));
    assertFalse(Consts.isManagerRole(Consts.ROLE_VIEWER));
    assertFalse(Consts.isManagerRole(Consts.ROLE_TEMP));
    assertThrows(IllegalArgumentException.class, () -> Consts.isManagerRole("SUPERUSER"));
    assertThrows(IllegalArgumentException.class, () -> Consts.isManagerRole(null));

    for (String t : new String[] {Consts.COLLECTION_TYPE_KV, Consts.COLLECTION_TYPE_VFS, Consts.COLLECTION_TYPE_LIST, Consts.COLLECTION_TYPE_CRDTLIST}) {
      assertTrue(Validators.isValidCollectionType(t), t);
    }
    assertFalse(Validators.isValidCollectionType("OTHER"));
    assertFalse(Validators.isValidCollectionType(null));
  }
}

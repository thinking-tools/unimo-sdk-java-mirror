package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.Client;
import com.unimo.sdk.client.Members.MemberInfoBasics;
import com.unimo.sdk.crypto.AEAD;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoPQ;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Invite drop-box crypto ({@link Invites}) and full invite lifecycle across {@link Client#claimInvite}
 * and {@link VaultController#createInvite}/{@link VaultController#finalizeInvite}/{@link VaultController#cancelInvite}
 * — mirrors ts-sdk's {@code tests/invites.test.ts}.
 */
class InvitesTest {
  private static final String ACCOUNT = "inviteshome";

  private StandInGateway gateway;
  private Client client;
  private byte[] managerSeed;

  @BeforeEach
  void setUp() throws Exception {
    gateway = new StandInGateway();
    client = new Client(gateway.url());
    managerSeed = CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
    await(client.register(ACCOUNT, "a@b.cd", "laptop-01", managerSeed));
  }

  @AfterEach
  void tearDown() {
    gateway.stop();
  }

  private static Map<String, Object> claimFor(byte[] secret, MemberInfoBasics by, String requestedName) {
    return Json.obj(
        "inviteId", Invites.deriveInviteId(secret),
        "kemPub", Helpers.base64(by.kemKeys.publicKey),
        "dsaPub", Helpers.base64(by.dsaKeys.publicKey),
        "requestedName", requestedName,
        "timestamp", 1L);
  }

  private static String sealRaw(byte[] secret, Map<String, Object> raw) {
    return Helpers.base64(AEAD.encrypt(Invites.deriveChannelKey(secret), Helpers.utf8(Json.canonical(raw))));
  }

  private static Map<String, Object> signed(Map<String, Object> payload, MemberInfoBasics by) {
    return Json.obj(
        "payload", payload,
        "signature", Helpers.base64(CryptoPQ.sign(by.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));
  }

  // ── Invites crypto & proof-of-possession ──

  @Test
  void sealedClaimsOpenAndVerifyAndCodesSurviveChatWhitespace() {
    byte[] secret = CryptoUtils.generateRandomBytes(Consts.INVITE_SECRET_LENGTH_BYTES);
    byte[] key = Invites.deriveChannelKey(secret);
    MemberInfoBasics invitee = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    Map<String, Object> payload = claimFor(secret, invitee, "phone-01");

    Invites.OpenedClaim opened = Invites.openClaim(key, Invites.sealClaim(key, payload, invitee.dsaKeys));
    assertTrue(opened.verified);
    assertEquals(payload, opened.payload);

    String code = Invites.encodeInviteCode(secret);
    assertArrayEquals(secret, Invites.decodeInviteCode(" " + code.substring(0, 16) + "\n" + code.substring(16) + "\r\n"));
    assertTrue(Invites.deriveInviteId(secret).matches("^[0-9a-f]{32}$"));
    assertNotEquals(Invites.deriveInviteId(secret), Invites.deriveInviteId(CryptoUtils.generateRandomBytes(32)));
  }

  @Test
  void claimsFailToDecryptOnBitFlipOrWrongChannelKey() {
    byte[] secret = CryptoUtils.generateRandomBytes(Consts.INVITE_SECRET_LENGTH_BYTES);
    byte[] key = Invites.deriveChannelKey(secret);
    MemberInfoBasics invitee = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    byte[] sealed = Helpers.fromBase64(Invites.sealClaim(key, claimFor(secret, invitee, "phone-01"), invitee.dsaKeys));

    for (int pos : new int[] {0, 12, sealed.length / 2, sealed.length - 1}) {
      byte[] bad = sealed.clone();
      bad[pos] ^= 1;
      assertEquals("DECRYPTION_FAILED", assertThrows(CodedException.class, () -> Invites.openClaim(key, Helpers.base64(bad))).getCode());
    }
    byte[] otherKey = Invites.deriveChannelKey(CryptoUtils.generateRandomBytes(32));
    assertEquals("DECRYPTION_FAILED", assertThrows(CodedException.class, () -> Invites.openClaim(otherKey, Helpers.base64(sealed))).getCode());
  }

  @Test
  void tamperedOrMalformedClaimsFailProofOfPossession() {
    byte[] secret = CryptoUtils.generateRandomBytes(Consts.INVITE_SECRET_LENGTH_BYTES);
    byte[] key = Invites.deriveChannelKey(secret);
    MemberInfoBasics invitee = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    MemberInfoBasics stranger = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    Map<String, Object> payload = claimFor(secret, invitee, "phone-01");
    Map<String, Object> validSigned = signed(payload, invitee);

    Map<String, Object> swappedDsa = new LinkedHashMap<>(payload);
    swappedDsa.put("dsaPub", Helpers.base64(stranger.dsaKeys.publicKey));
    Map<String, Object> swappedKem = new LinkedHashMap<>(payload);
    swappedKem.put("kemPub", Helpers.base64(stranger.kemKeys.publicKey));
    Map<String, Object> swappedName = new LinkedHashMap<>(payload);
    swappedName.put("requestedName", "admin-pc");
    Map<String, Object> extraField = new LinkedHashMap<>(payload);
    extraField.put("extra", 1L);
    Map<String, Object> shortDsa = new LinkedHashMap<>(payload);
    shortDsa.put("dsaPub", "AAAA");

    List<Map<String, Object>> tampered = Arrays.asList(
        Json.obj("payload", swappedDsa, "signature", validSigned.get("signature")),
        Json.obj("payload", swappedKem, "signature", validSigned.get("signature")),
        Json.obj("payload", swappedName, "signature", validSigned.get("signature")),
        Json.obj("payload", extraField, "signature", validSigned.get("signature")),
        signed(payload, stranger), // signed by a key it does not present
        Json.obj("payload", payload, "signature", "junk!"),
        Json.obj("payload", payload, "signature", Helpers.base64(new byte[Consts.ML_DSA_SIGNATURE_SIZE])),
        Json.obj("payload", payload, "signature", 123L),
        Json.obj("payload", shortDsa, "signature", validSigned.get("signature")),
        Json.obj("payload", null, "signature", validSigned.get("signature")),
        Json.obj("signature", validSigned.get("signature")));
    for (Map<String, Object> claim : tampered) {
      assertFalse(Invites.openClaim(key, sealRaw(secret, claim)).verified, String.valueOf(claim.keySet()));
    }

    // Sealed non-JSON fails outright.
    String badJson = Helpers.base64(AEAD.encrypt(key, Helpers.utf8("{not json")));
    assertThrows(IllegalArgumentException.class, () -> Invites.openClaim(key, badJson));
  }

  // ── End-to-end invite lifecycle over StandInGateway ──

  @Test
  void fullCreateClaimFinalizeEnrolsInviteeAndPrunesInviteOnBothSides() throws Exception {
    VaultController manager = await(client.login(ACCOUNT, managerSeed));
    VaultController.InviteCreated created = await(manager.createInvite(Consts.ROLE_MEMBER, 60));
    assertEquals(123L, created.expiresAt);
    assertEquals(60L, gateway.requestBodies.get("POST /api/auth/invite").get("ttlSeconds"));
    assertNotNull(manager.getPendingInvite(created.inviteId));

    // Invitee claims with null seed (auto-generated) and whitespace around code + name.
    Client.InviteClaim claimed = await(client.claimInvite(" " + created.code + "\n", " phone-01 ", null));
    assertEquals(ACCOUNT, claimed.accountName);
    assertEquals(Consts.ROLE_MEMBER, claimed.role);
    assertEquals(Consts.DEFAULT_SEED_LENGTH_BYTES, claimed.deviceSeed.length);

    Map<String, Object> slot = await(manager.finalizeInvite(created.inviteId));
    assertEquals(Consts.ROLE_MEMBER, slot.get("memberRole"));
    assertFalse(gateway.invites.containsKey(created.inviteId));
    assertNull(manager.getPendingInvite(created.inviteId));

    // Invitee logs in with the claimed seed as a non-manager.
    VaultController phone = await(client.login(ACCOUNT, claimed.deviceSeed));
    assertFalse(phone.isManagerMember());
    assertTrue(phone.getMemberList().isEmpty());
    assertEquals("NOT_MANAGER", assertThrows(CodedException.class, () -> phone.createInvite(Consts.ROLE_MEMBER, null)).getCode());
    assertEquals("NOT_MANAGER", assertThrows(CodedException.class, () -> phone.getPendingInvite(created.inviteId)).getCode());
  }

  @Test
  void finalizeRejectsUnclaimedBadChannelBadPopMismatchedIdMissingPendingAndFetchFailure() throws Exception {
    VaultController manager = await(client.login(ACCOUNT, managerSeed));
    VaultController.InviteCreated created = await(manager.createInvite(Consts.ROLE_ADMIN, null));
    assertFalse(gateway.requestBodies.get("POST /api/auth/invite").containsKey("ttlSeconds"));

    byte[] secret = Invites.decodeInviteCode(created.code);
    byte[] other = CryptoUtils.generateRandomBytes(32);
    MemberInfoBasics invitee = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    MemberInfoBasics stranger = Members.buildMember(CryptoUtils.generateRandomBytes(32));
    Map<String, Object> payload = claimFor(secret, invitee, "phone-01");
    int manifestsBefore = gateway.manifests.size();

    // 1. Unclaimed
    assertEquals("INVITE_NOT_CLAIMED", codeOf(manager.finalizeInvite(created.inviteId)));

    // 2. Sealed under another invite's channel key -> DECRYPTION_FAILED
    gateway.invites.get(created.inviteId).put("status", "claimed");
    gateway.invites.get(created.inviteId).put("sealed", Invites.sealClaim(Invites.deriveChannelKey(other), payload, invitee.dsaKeys));
    assertEquals("DECRYPTION_FAILED", codeOf(manager.finalizeInvite(created.inviteId)));

    // 3. Forged proof-of-possession -> INVITE_POP_FAILED
    Map<String, Object> forged = signed(payload, stranger);
    gateway.invites.get(created.inviteId).put("sealed", sealRaw(secret, forged));
    assertEquals("INVITE_POP_FAILED", codeOf(manager.finalizeInvite(created.inviteId)));

    // 4. Mismatched inviteId inside signed claim -> INVITE_ID_MISMATCH
    Map<String, Object> wrongId = new LinkedHashMap<>(payload);
    wrongId.put("inviteId", Invites.deriveInviteId(other));
    gateway.invites.get(created.inviteId).put("sealed", Invites.sealClaim(Invites.deriveChannelKey(secret), wrongId, invitee.dsaKeys));
    assertEquals("INVITE_ID_MISMATCH", codeOf(manager.finalizeInvite(created.inviteId)));

    // 5. Server fetch failure (404 / ok:false) -> INVITE_FETCH_FAILED
    gateway.nextInviteAnswer = Json.obj("ok", false, "statusCode", 404, "message", "gone");
    assertEquals("INVITE_FETCH_FAILED", codeOf(manager.finalizeInvite(created.inviteId)));

    // 6. Unknown pending invite -> NO_PENDING_INVITE (synchronous, no request sent)
    int reqs = gateway.requests.size();
    String unknownId = Invites.deriveInviteId(other);
    assertEquals("NO_PENDING_INVITE", assertThrows(CodedException.class, () -> manager.finalizeInvite(unknownId)).getCode());
    assertEquals(reqs, gateway.requests.size());
    assertEquals(manifestsBefore, gateway.manifests.size(), "no rejected claim enrolled anyone");
  }

  @Test
  void cancelPrunesManifestFirstAndReportsServerDeleteFailure() throws Exception {
    VaultController manager = await(client.login(ACCOUNT, managerSeed));
    VaultController.InviteCreated first = await(manager.createInvite(Consts.ROLE_MEMBER, null));
    await(manager.cancelInvite(first.inviteId));
    assertNull(manager.getPendingInvite(first.inviteId));
    assertFalse(gateway.invites.containsKey(first.inviteId));

    // Removing a non-existent pending invite sends no manifest PUT.
    int manifestsBefore = gateway.manifests.size();
    await(manager.removePendingInvite(first.inviteId));
    assertEquals(manifestsBefore, gateway.manifests.size());

    VaultController.InviteCreated second = await(manager.createInvite(Consts.ROLE_MEMBER, null));
    gateway.nextInviteAnswer = Json.obj("ok", false, "statusCode", 500, "message", "boom");
    assertEquals("INVITE_CANCEL_FAILED", codeOf(manager.cancelInvite(second.inviteId)));
    assertNull(manager.getPendingInvite(second.inviteId), "pruned from manifest before server delete");
  }

  @Test
  void createInvitePropagatesGatewayCodesAndClaimInviteRejectsBadAnswersAndBadSeed() throws Exception {
    VaultController manager = await(client.login(ACCOUNT, managerSeed));

    gateway.nextInviteAnswer = Json.obj("ok", false, "statusCode", 403, "code", "SEAT_REQUIRED", "message", "pay");
    assertEquals("SEAT_REQUIRED", codeOf(manager.createInvite(Consts.ROLE_MEMBER, null)));

    gateway.nextInviteRawBody = "<html>bad gateway</html>";
    gateway.nextInviteRawStatus = 502;
    assertEquals("HTTP_502", codeOf(manager.createInvite(Consts.ROLE_MEMBER, null)));

    gateway.nextInviteAnswer = Json.obj("ok", false, "statusCode", 200, "message", "rejected");
    assertEquals("HTTP_200", codeOf(manager.createInvite(Consts.ROLE_MEMBER, null)));

    String code = Invites.encodeInviteCode(CryptoUtils.generateRandomBytes(32));
    // Bad seed fails synchronously before any request is sent.
    int sent = gateway.requests.size();
    assertEquals("INVALID_SEED", assertThrows(CodedException.class, () -> client.claimInvite(code, "phone-01", new byte[32])).getCode());
    assertEquals(sent, gateway.requests.size());

    // Malformed server responses on claimInvite -> INVITE_CLAIM_FAILED.
    List<Map<String, Object>> badClaims = Arrays.asList(
        Json.obj("ok", false, "statusCode", 200, "message", "expired"),
        Json.obj("ok", true, "statusCode", 200),
        Json.obj("ok", true, "statusCode", 200, "accountName", ACCOUNT));
    for (Map<String, Object> bad : badClaims) {
      gateway.nextInviteAnswer = bad;
      assertEquals("INVITE_CLAIM_FAILED", codeOf(client.claimInvite(code, "phone-01", CryptoUtils.generateRandomBytes(32))));
    }
  }

  @Test
  void addPendingInvitePrunesExpiredEntriesWhileKeepingFreshOnes() throws Exception {
    VaultController manager = await(client.login(ACCOUNT, managerSeed));
    long expiredAt = System.currentTimeMillis() - (Consts.INVITE_MAX_TTL_SECONDS + 60) * 1000L;
    await(manager.addPendingInvite(Json.obj("inviteId", "expired1", "inviteSecret", "AA==", "role", "MEMBER", "createdAt", expiredAt)));
    await(manager.addPendingInvite(Json.obj("inviteId", "fresh1", "inviteSecret", "AA==", "role", "MEMBER", "createdAt", System.currentTimeMillis())));

    assertNull(manager.getPendingInvite("expired1"), "expired invite should be pruned on next add");
    assertNotNull(manager.getPendingInvite("fresh1"));
  }

  private static String codeOf(CompletableFuture<?> f) {
    ExecutionException e = assertThrows(ExecutionException.class, () -> await(f));
    return ((CodedException) e.getCause()).getCode();
  }

  private static <T> T await(CompletableFuture<T> pending) throws Exception {
    return pending.get(20, TimeUnit.SECONDS);
  }
}

package com.unimo.sdk;

import com.unimo.sdk.client.Account;
import com.unimo.sdk.client.ApiClient;
import com.unimo.sdk.client.CacheStore;
import com.unimo.sdk.client.Invites;
import com.unimo.sdk.client.Members;
import com.unimo.sdk.client.Members.MemberCredentials;
import com.unimo.sdk.client.Members.MemberInfoBasics;
import com.unimo.sdk.client.VaultController;
import com.unimo.sdk.crypto.AEAD;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoPQ;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import com.unimo.sdk.shared.Validators;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * Port of {@code sdk/ts/src_ts/Client.ts} (the {@code LatticeStoreClient} entry point) — Phase 2
 * surface: {@code register} and {@code login}. The browser security-context probe is dropped
 * (Android N/A). {@code login} returns a {@link VaultController}; the full {@code Account}
 * wrapper (Tasker / Connection / Billing) arrives in later phases.
 */
public final class Client {
  private final String serviceUrl;
  /** Where a login keeps the manifest this device trusts; null keeps nothing (each login trusts the server's). */
  private final CacheStore cache;

  public Client(String serviceUrl) {
    this(serviceUrl, null);
  }

  public Client(String serviceUrl, CacheStore cache) {
    this.serviceUrl = serviceUrl;
    this.cache = cache;
  }

  /** Outcome of {@link #register}: the seeds of the two provisioned devices. The caller keeps the device seed
   *  where it keeps secrets, shows the recovery seed once, and zeroes both when done: the SDK keeps neither. */
  public static final class RegisterResult {
    public final boolean ok;
    public final byte[] recoverySeed;
    public final byte[] thisDeviceSeed;

    RegisterResult(boolean ok, byte[] recoverySeed, byte[] thisDeviceSeed) {
      this.ok = ok;
      this.recoverySeed = recoverySeed;
      this.thisDeviceSeed = thisDeviceSeed;
    }
  }

  private static String normalizeEmail(String email) {
    return email.trim().toLowerCase(Locale.ROOT);
  }

  /** Mail a 6-digit verification code to {@code email} (gateway-limited per IP and per address). */
  public CompletableFuture<Void> requestEmailCode(String email) {
    return ApiClient.makeRequest("POST", serviceUrl + "/api/auth/email/start", Json.obj("email", normalizeEmail(email)))
        .thenApply(r -> null);
  }

  /** Verify the mailed code. On success {@link #register} with this email is accepted for 15 minutes. */
  public CompletableFuture<Void> verifyEmailCode(String email, String code) {
    return ApiClient.makeRequest(
            "POST",
            serviceUrl + "/api/auth/email/verify",
            Json.obj("email", normalizeEmail(email), "code", code.trim()))
        .thenApply(r -> null);
  }

  /**
   * Provision a new account: an active ADMIN device + an OWNER recovery device (both wrapping the
   * same fresh master key), an account identity keypair (the vaultId), and a manager-only area
   * holding the account seed. The manifest is signed by the recovery (OWNER) device.
   * {@code email} must have passed {@link #verifyEmailCode} within the last 15 minutes. A taken
   * {@code accountName} fails with the {@link CodedException} code {@code NAME_TAKEN} and leaves that
   * verification unspent: another name can be tried without a new code.
   */
  public CompletableFuture<RegisterResult> register(
      String accountName, String email, String deviceName, byte[] deviceSeed) {
    String mail = normalizeEmail(email);
    if (!Validators.validateEmail(mail)) throw new CodedException("Invalid email", "INVALID_EMAIL");
    byte[] thisDeviceSeed = deviceSeed != null ? deviceSeed : CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
    byte[] recoverySeed = CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
    // Before any key exists: one refused mid-way would leave the master key and the recovery seed's keys unzeroed.
    CryptoUtils.assertSeed(thisDeviceSeed);
    byte[] masterKey = AEAD.generateRawAEADKeyData();

    MemberCredentials thisDevice = Members.createNewCredentials(deviceName.trim(), Consts.ROLE_ADMIN, masterKey, thisDeviceSeed);
    MemberCredentials recovery = Members.createNewCredentials(Consts.RECOVERY_DEVICE_NAME, Consts.ROLE_OWNER, masterKey, recoverySeed);

    byte[] accountSeed = CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
    MemberInfoBasics accountMember = Members.buildMember(accountSeed);

    byte[] managersKey = Members.getManagerKey(masterKey);
    Arrays.fill(masterKey, (byte) 0);

    Map<String, Object> managerArea =
        Json.obj(
            "v", Consts.MANAGER_AREA_VERSION,
            "accountSeed", Helpers.base64(accountSeed),
            "invites", Json.arr());
    Arrays.fill(accountSeed, (byte) 0);
    String encryptedManagerArea = Helpers.base64(AEAD.encrypt(managersKey, Helpers.utf8(Json.canonical(managerArea))));
    String encryptedMemberList =
        Members.encryptMemberList(
            Json.arr(thisDevice.memberEncryptedDetail, recovery.memberEncryptedDetail), managersKey);
    Arrays.fill(managersKey, (byte) 0);

    String timestamp = Helpers.isoNow();
    Map<String, Object> payload =
        Json.obj(
            "suite", Consts.CRYPTO_SUITE,
            "prevVersion", 0,
            "name", accountName.trim(),
            "email", mail,
            "type", Consts.VAULT_TYPE_ACCOUNT,
            "id", accountMember.memberId,
            "dsaPubkey", Helpers.base64(accountMember.dsaKeys.publicKey),
            "kemPubkey", Helpers.base64(accountMember.kemKeys.publicKey),
            "memberSlots", Json.arr(thisDevice.memberSlot, recovery.memberSlot),
            "managerOnlyMemberList", encryptedMemberList,
            "managerOnlyArea", encryptedManagerArea,
            "keyEpoch", 0,
            "createdAt", timestamp,
            "updatedAt", timestamp);

    Map<String, Object> body =
        Json.obj(
            "payload", payload,
            "signerId", recovery.secrets.memberId,
            "signature",
                Helpers.base64(CryptoPQ.sign(recovery.secrets.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));

    return ApiClient.makeRequest("POST", serviceUrl + "/api/auth/register", body)
        .thenApply(
            resp -> {
              if (!Boolean.TRUE.equals(resp.get("ok"))) {
                throw new CodedException(String.valueOf(resp.getOrDefault("message", "Registration failed")), "REGISTER_FAILED");
              }
              return new RegisterResult(true, recoverySeed, thisDeviceSeed);
            });
  }

  /** Authenticate with a device seed, which the session does not keep: the caller's to zero. Returns an
   *  unlocked {@link VaultController}. */
  public CompletableFuture<VaultController> login(String accountName, byte[] deviceSeed) {
    return VaultController.init(serviceUrl, accountName, deviceSeed, cache);
  }

  /** Like {@link #login} but returns an {@link Account} (Tasker + Billing + optional live WS). */
  public CompletableFuture<Account> loginAccount(String accountName, byte[] deviceSeed, boolean keepAlive) {
    return login(accountName, deviceSeed).thenApply(vc -> new Account(serviceUrl, vc, keepAlive));
  }

  /** Outcome of {@link #claimInvite}: the granted account/role + the device seed to log in with
   *  once a manager finalizes. */
  public static final class InviteClaim {
    public final String accountName;
    public final String role;
    public final byte[] deviceSeed;

    InviteClaim(String accountName, String role, byte[] deviceSeed) {
      this.accountName = accountName;
      this.role = role;
      this.deviceSeed = deviceSeed;
    }
  }

  /** Claim an invite as a new device (pre-auth): derive the channel from the in-person code, seal
   *  a proof-of-possession claim for a manager to finalize, and return the granted account/role. */
  public CompletableFuture<InviteClaim> claimInvite(String code, String requestedName, byte[] deviceSeed) {
    byte[] secret = Invites.decodeInviteCode(code);
    String inviteId = Invites.deriveInviteId(secret);
    byte[] channelKey = Invites.deriveChannelKey(secret);
    Arrays.fill(secret, (byte) 0);
    byte[] seed = deviceSeed != null ? deviceSeed : CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
    String sealed;
    try {
      MemberInfoBasics member = Members.buildMember(seed);
      Map<String, Object> payload =
          Json.obj(
              "inviteId", inviteId,
              "kemPub", Helpers.base64(member.kemKeys.publicKey),
              "dsaPub", Helpers.base64(member.dsaKeys.publicKey),
              "requestedName", requestedName.trim(),
              "timestamp", System.currentTimeMillis());
      sealed = Invites.sealClaim(channelKey, payload, member.dsaKeys);
    } finally {
      Arrays.fill(channelKey, (byte) 0); // sealed or refused (a bad seed), the claim keeps no key
    }
    return ApiClient.makeRequest(
            "POST", serviceUrl + "/api/auth/invite/" + inviteId + "/claim", Json.obj("sealed", sealed))
        .thenApply(
            res -> {
              if (!Boolean.TRUE.equals(res.get("ok"))) {
                throw new CodedException(String.valueOf(res.getOrDefault("message", "claimInvite failed")), "INVITE_CLAIM_FAILED");
              }
              if (res.get("accountName") == null || res.get("role") == null) {
                throw new CodedException("claimInvite: malformed server response", "INVITE_CLAIM_FAILED");
              }
              return new InviteClaim((String) res.get("accountName"), (String) res.get("role"), seed);
            });
  }
}

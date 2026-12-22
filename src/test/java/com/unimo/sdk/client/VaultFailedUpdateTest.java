package com.unimo.sdk.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.unimo.sdk.Client;
import com.unimo.sdk.client.Members.MemberInfoBasics;
import com.unimo.sdk.client.collections.KVContent;
import com.unimo.sdk.crypto.AEAD;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.crypto.CryptoPQ;
import com.unimo.sdk.crypto.CryptoUtils;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import com.unimo.sdk.shared.Validators;
import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A manifest update that fails leaves the vault on the manifest the server last confirmed, and one
 * that meets another device's update is applied on top of it. A failed update used to stay in
 * memory and go out with the next unrelated one (after a key rotation applied in part: as a manifest
 * no device could open), and a conflicting one used to overwrite what the other device committed.
 */
class VaultFailedUpdateTest {
  private static final String ACCOUNT = "failedupdate";
  private static final String INVITE = "abababab";

  private StandInGateway gateway;
  private Client client;
  private byte[] deviceSeed;
  private byte[] recoverySeed;

  @BeforeEach
  void register() throws Exception {
    gateway = new StandInGateway();
    client = new Client(gateway.url());
    deviceSeed = seed();
    recoverySeed = await(client.register(ACCOUNT, "a@example.com", "laptop", deviceSeed)).recoverySeed;
  }

  @AfterEach
  void stopGateway() {
    gateway.stop();
  }

  @Test
  void aMemberWhoseKemKeyCannotBeUsedIsRefusedAndTheVaultIsAsItWas() throws Exception {
    VaultController vault = login();
    String dsaKey = Helpers.base64(Members.buildMember(seed()).dsaKeys.publicKey);
    String unusableKemKey = Helpers.base64(new byte[16]);

    assertThrows(
        ExecutionException.class,
        () -> await(vault.addMemberByPublicKeys(unusableKemKey, dsaKey, "phone", Consts.ROLE_MEMBER, null)));

    await(invite(vault));
    await(addMember(vault, "tablet"));
    assertEquals(1L, StandInGateway.keyEpoch(gateway.committed()));
    assertEquals(3, memberSlots(gateway.committed()).size());
    // The manifest on the server opens for every device, the recovery one included.
    login();
    await(client.login(ACCOUNT, recoverySeed));
  }

  @Test
  void anInviteIdThatIsNotOneIsRefusedUnsentAndTheInviteKept() throws Exception {
    VaultController vault = login();
    String aimed = "../../storage/x"; // any manager can list an invite: this one aims the token elsewhere
    await(invite(vault, aimed));
    int sent = gateway.requests.size();

    assertEquals("INVALID_INVITE_ID", assertThrows(CodedException.class, () -> vault.finalizeInvite(aimed)).getCode());
    assertEquals("INVALID_INVITE_ID", assertThrows(CodedException.class, () -> vault.cancelInvite(aimed)).getCode());
    assertEquals(sent, gateway.requests.size(), "a request went out");
    assertNotNull(vault.getPendingInvite(aimed), "an invite was pruned on a refused cancel");
  }

  @Test
  void anInviteIdAsInvitesMakeThemGoesToItsPath() throws Exception {
    VaultController vault = login();
    String id = Invites.deriveInviteId(CryptoUtils.generateRandomBytes(32));
    await(invite(vault, id));

    ExecutionException unclaimed = assertThrows(ExecutionException.class, () -> await(vault.finalizeInvite(id)));
    assertEquals("INVITE_NOT_CLAIMED", ((CodedException) unclaimed.getCause()).getCode());
    assertTrue(gateway.requests.contains("GET /api/auth/invite/" + id));
  }

  @Test
  void anUpdateTheServerDoesNotTakeIsNotCarriedIntoTheNextOne() throws Exception {
    VaultController vault = login();

    gateway.refuseNextPut(503);
    ExecutionException refused = assertThrows(ExecutionException.class, () -> await(addMember(vault, "phone")));
    assertTrue(refused.getCause().getMessage().contains("503"), refused.getCause().getMessage());

    await(vault.timeToFetchUpdate()); // the server's manifest is not behind the one held
    await(invite(vault));
    assertEquals(0L, StandInGateway.keyEpoch(gateway.committed()));
    assertEquals(2, memberSlots(gateway.committed()).size());
    login();
  }

  @Test
  void anUpdateSentWithAnExpiredTokenSignsInAgainAndGoesThrough() throws Exception {
    VaultController vault = login();

    gateway.refuseNextPut(401);
    await(invite(vault));

    assertEquals(1, gateway.reauths.get());
    assertEquals(2, gateway.manifests.size());
  }

  @Test
  void anUpdateThatMeetsAnotherDevicesIsAppliedOnTopOfIt() throws Exception {
    VaultController here = login();
    VaultController elsewhere = login();
    AtomicBoolean announced = new AtomicBoolean();
    here.onAdopted = () -> announced.set(true);

    await(invite(elsewhere));
    await(addMember(here, "tablet"));

    assertEquals(3, memberSlots(gateway.committed()).size());
    assertNotNull(login().getPendingInvite(INVITE));
    assertTrue(announced.get(), "the other device's manifest was taken in without a word");
    // Announced once: a refresh asked for meanwhile finds nothing newer here, and the update there.
    assertFalse(await(here.timeToFetchUpdate()));
    assertTrue(await(elsewhere.timeToFetchUpdate()));
  }

  @Test
  void aRefreshTheGatewayDidNotAnswerIsOneTheWatchAsksAgain() throws Exception {
    VaultController vault = login();
    gateway.nextManifestGetStatus = 503; // the gateway's "Manifest read failed", as a proxy's 502 or 504

    ExecutionException failed = assertThrows(ExecutionException.class, () -> await(vault.timeToFetchUpdate()));
    assertEquals("HTTP_503", ((CodedException) failed.getCause()).getCode());
    assertTrue(Tasker.isTransient(failed.getCause()), "the watch would drop it until the socket reopens");
    assertFalse(await(vault.timeToFetchUpdate()));
  }

  @Test
  void aRefreshThatFindsTheManifestAlreadyHeldChangesNothing() throws Exception {
    VaultController vault = login();
    Map<String, Object> held = vault.getManifest();

    assertFalse(await(vault.timeToFetchUpdate()));

    assertSame(held, vault.getManifest()); // nothing was verified, unwrapped or decrypted again
  }

  @Test
  void aDeviceBehindByAKeyRotationCatchesUp() throws Exception {
    VaultController here = login();
    VaultController elsewhere = login();

    await(addMember(elsewhere, "tablet"));
    await(invite(here));

    assertEquals(3, memberSlots(gateway.committed()).size());
    assertNotNull(login().getPendingInvite(INVITE));
  }

  @Test
  void aCollectionWhoseManifestIsRefusedIsNotLeftBehind() throws Exception {
    VaultController vault = login();
    Tasker tasker = new Tasker(gateway.url());
    await(vault.createCollection("notes", Consts.COLLECTION_TYPE_KV, tasker));
    CollectionController notes = vault.listCollections().get(0);

    gateway.refuseNextPut(503);
    assertThrows(
        ExecutionException.class, () -> await(vault.createCollection("drafts", Consts.COLLECTION_TYPE_KV, tasker)));

    assertEquals(1, vault.listCollections().size());
    assertSame(notes, vault.listCollections().get(0)); // the one handed out keeps its tasker and content
    await(invite(vault));
    assertEquals(1, login().listCollections().size());
  }

  @Test
  void aCollectionNameIsTakenOnlyAsGiven() throws Exception {
    VaultController vault = login();
    Tasker tasker = new Tasker(gateway.url());
    await(vault.createCollection("notes", Consts.COLLECTION_TYPE_KV, tasker));
    await(vault.createCollection("todo", Consts.COLLECTION_TYPE_KV, tasker));
    String todo = vault.listCollections().get(1).getId();
    int sent = gateway.manifests.size();

    for (String name : new String[] {" notes", "notes ", "\tlinks", "", "a/b", "n\u00f6tes", String.join("", java.util.Collections.nCopies(65, "x"))}) {
      CodedException created = assertThrows(CodedException.class, () -> vault.createCollection(name, Consts.COLLECTION_TYPE_KV, tasker));
      assertEquals("INVALID_COLLECTION_NAME", created.getCode(), name);
      CodedException renamed = assertThrows(CodedException.class, () -> vault.renameCollectionById(todo, name));
      assertEquals("INVALID_COLLECTION_NAME", renamed.getCode(), name);
    }
    ExecutionException taken = assertThrows(ExecutionException.class, () -> await(vault.renameCollectionById(todo, "notes")));
    assertEquals("DUPLICATE_COLLECTION", ((CodedException) taken.getCause()).getCode());
    assertEquals(sent, gateway.manifests.size()); // nothing refused went out

    await(vault.renameCollectionById(todo, "todo")); // its own name is not taken
    await(vault.renameCollectionById(todo, "tasks"));
    List<CollectionController> listed = login().listCollections();
    assertEquals(Arrays.asList("notes", "tasks"), Arrays.asList(listed.get(0).getName(), listed.get(1).getName()));
  }

  @Test
  void aRenameTheServerDoesNotTakeGoesBack() throws Exception {
    VaultController vault = login();
    await(vault.createCollection("notes", Consts.COLLECTION_TYPE_KV, new Tasker(gateway.url())));
    CollectionController notes = vault.listCollections().get(0);

    gateway.refuseNextPut(503);
    assertThrows(ExecutionException.class, () -> await(vault.renameCollectionById(notes.getId(), "drafts")));

    assertEquals("notes", notes.getName());
  }

  @Test
  void aMemberAlreadyListedIsNotListedAgain() throws Exception {
    VaultController vault = login();
    MemberInfoBasics phone = Members.buildMember(seed());
    String kemKey = Helpers.base64(phone.kemKeys.publicKey);
    String dsaKey = Helpers.base64(phone.dsaKeys.publicKey);

    Map<String, Object> slot = await(vault.addMemberByPublicKeys(kemKey, dsaKey, "phone", Consts.ROLE_MEMBER, null));
    int committedBefore = gateway.manifests.size();

    assertEquals(slot, await(vault.addMemberByPublicKeys(kemKey, dsaKey, "phone", Consts.ROLE_MEMBER, null)));
    assertEquals(committedBefore, gateway.manifests.size());
    assertEquals(3, memberSlots(gateway.committed()).size());
  }

  @Test
  @SuppressWarnings("unchecked")
  void aRoleAServerWritesIntoAMembersPublicSlotDoesNotReachTheKeysOfTheNextRotation() throws Exception {
    VaultController vault = login();
    MemberInfoBasics laptop = Members.buildMember(deviceSeed);
    MemberInfoBasics phone = Members.buildMember(seed());
    await(vault.addMemberByPublicKeys(
        Helpers.base64(phone.kemKeys.publicKey), Helpers.base64(phone.dsaKeys.publicKey), "phone", Consts.ROLE_MEMBER, null));

    // A manifest listing the phone as an admin, signed by a manager the device trusts (the chain refuses
    // a manager slot the server signs with), as a faulty or taken-over manager device could.
    Map<String, Object> forged = Json.parseObject(Json.canonical(gateway.committed()));
    Map<String, Object> payload = StandInGateway.payload(forged);
    payload.put("prevVersion", gateway.manifests.size());
    for (Object slot : memberSlots(forged)) {
      if (phone.memberId.equals(((Map<String, Object>) slot).get("memberId"))) ((Map<String, Object>) slot).put("memberRole", Consts.ROLE_ADMIN);
    }
    forged.put("signature", Helpers.base64(CryptoPQ.sign(laptop.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));
    gateway.manifests.add(forged);
    assertTrue(await(vault.timeToFetchUpdate()));

    await(addMember(vault, "tablet")); // rotates the vault key

    assertEquals(Consts.ROLE_MEMBER, slotOf(gateway.committed(), phone).get("memberRole"));
    byte[] root = keyOf(gateway.committed(), laptop);
    assertTrue(Arrays.equals(CryptoUtils.hkdf384(root, Consts.CUSTOM_COLLECTION_LIST_STRING, 32), keyOf(gateway.committed(), phone)));
  }

  @Test
  void aRoleAnAdminWritesIntoTheMemberListDoesNotMakeOrUnmakeAnOwnerAtTheNextRotation() throws Exception {
    VaultController vault = login();
    MemberInfoBasics laptop = Members.buildMember(deviceSeed);
    MemberInfoBasics owner = Members.buildMember(recoverySeed);
    MemberInfoBasics intruder = Members.buildMember(seed());
    await(vault.addMemberByPublicKeys(
        Helpers.base64(intruder.kemKeys.publicKey), Helpers.base64(intruder.dsaKeys.publicKey), "invited", Consts.ROLE_ADMIN, null));

    // The intruder lists itself as OWNER and the recovery member as MEMBER in the encrypted list only: the
    // gateway, which lets only an OWNER make or unmake an OWNER, sees no slot change.
    Map<String, Object> forged = Json.parseObject(Json.canonical(gateway.committed()));
    Map<String, Object> payload = StandInGateway.payload(forged);
    payload.put("prevVersion", gateway.manifests.size());
    byte[] managersKey = Members.getManagerKey(keyOf(forged, laptop));
    List<Map<String, Object>> list = Members.decryptMemberList((String) payload.get("managerOnlyMemberList"), managersKey);
    for (Map<String, Object> detail : list) {
      if (intruder.memberId.equals(detail.get("memberId"))) detail.put("memberRole", Consts.ROLE_OWNER);
      if (owner.memberId.equals(detail.get("memberId"))) detail.put("memberRole", Consts.ROLE_MEMBER);
    }
    payload.put("managerOnlyMemberList", Members.encryptMemberList(list, managersKey));
    forged.put("signerId", intruder.memberId);
    forged.put("signature", Helpers.base64(CryptoPQ.sign(intruder.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));
    gateway.manifests.add(forged);

    // A recovery: the recovery member's session adds a device, which rotates the vault key.
    VaultController recovery = await(client.login(ACCOUNT, recoverySeed));
    await(addMember(recovery, "tablet"));

    assertEquals(
        List.of(Consts.ROLE_ADMIN, Consts.ROLE_OWNER),
        List.of(slotOf(gateway.committed(), intruder).get("memberRole"), slotOf(gateway.committed(), owner).get("memberRole")));
    // The list, which an app's member rows show, says so too: as held, and as committed.
    for (List<Map<String, Object>> listed : List.of(
        recovery.getMemberList(),
        Members.decryptMemberList(
            (String) StandInGateway.payload(gateway.committed()).get("managerOnlyMemberList"),
            Members.getManagerKey(keyOf(gateway.committed(), owner))))) {
      assertEquals(
          List.of(Consts.ROLE_ADMIN, Consts.ROLE_OWNER),
          List.of(
              Validators.getMemberFromMemberSlots(listed, intruder.memberId).get("memberRole"),
              Validators.getMemberFromMemberSlots(listed, owner.memberId).get("memberRole")));
    }
  }

  @Test
  @SuppressWarnings("unchecked")
  void aManagerSlotTheServerAddedAndSignedWithIsRefused() throws Exception {
    VaultController vault = login();
    MemberInfoBasics intruder = Members.buildMember(seed());
    Map<String, Object> forged = Json.parseObject(Json.canonical(gateway.committed()));
    Map<String, Object> payload = StandInGateway.payload(forged);
    payload.put("prevVersion", gateway.manifests.size());
    Map<String, Object> slot = new HashMap<>((Map<String, Object>) memberSlots(forged).get(0));
    slot.put("memberId", intruder.memberId);
    slot.put("memberRole", Consts.ROLE_ADMIN);
    slot.put("memberDsaPubkey", Helpers.base64(intruder.dsaKeys.publicKey));
    ((List<Object>) payload.get("memberSlots")).add(slot);
    forged.put("signerId", intruder.memberId);
    forged.put("signature", Helpers.base64(CryptoPQ.sign(intruder.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));
    gateway.manifests.add(forged);

    assertThrows(ExecutionException.class, () -> await(vault.timeToFetchUpdate()));
    assertEquals(1, vault.getManifestVersion());
  }

  @Test
  void anOlderManifestTheServerNumbersAfterTheHeldOneIsRefused() throws Exception {
    VaultController vault = login();
    await(invite(vault));
    gateway.manifests.add(gateway.manifests.get(0));

    assertThrows(ExecutionException.class, () -> await(vault.timeToFetchUpdate()));
    assertNotNull(vault.getPendingInvite(INVITE));
  }

  @Test
  void aManifestOlderThanTheSavedOneIsRefusedAtLoginAfterARestart() throws Exception {
    Client cached = new Client(gateway.url(), new MapStore());
    await(invite(await(cached.login(ACCOUNT, deviceSeed))));
    gateway.manifests.remove(gateway.manifests.size() - 1);

    ExecutionException refused = assertThrows(ExecutionException.class, () -> await(cached.login(ACCOUNT, deviceSeed)));
    assertEquals("MANIFEST_ROLLBACK", ((CodedException) refused.getCause()).getCode());
  }

  @Test
  @SuppressWarnings("unchecked")
  void theManifestItSavesAfterItsOwnUpdateIsTheSignedOneItSent() throws Exception {
    MapStore store = new MapStore();
    await(invite(await(new Client(gateway.url(), store).login(ACCOUNT, deviceSeed))));

    MemberInfoBasics laptop = Members.buildMember(deviceSeed);
    String sealed = store.get("unimo-manifest-" + laptop.memberId);
    assertNotNull(sealed);
    Map<String, Object> saved =
        Json.parseObject(new String(AEAD.decrypt(CryptoUtils.hkdf384(deviceSeed, "unimo-cache-v1", 32), Helpers.fromBase64(sealed)), "UTF-8"));
    assertEquals(2, ((Number) saved.get("version")).intValue());
    assertEquals(Json.canonical(gateway.committed()), Json.canonical((Map<String, Object>) saved.get("vault")));
  }

  @Test
  void theSeedALoginIsGivenIsLeftToTheAppAndWhatItSavesAfterTheAppZeroedItOpensUnderThatSeed() throws Exception {
    MapStore store = new MapStore();
    byte[] given = deviceSeed.clone();
    VaultController vault = await(new Client(gateway.url(), store).login(ACCOUNT, given));
    assertTrue(Arrays.equals(deviceSeed, given)); // not zeroed under the app: it is the app's to store
    Arrays.fill(given, (byte) 0); // as an app does once logged in

    await(invite(vault));

    String sealed = store.get("unimo-manifest-" + Members.buildMember(deviceSeed).memberId);
    AEAD.decrypt(CryptoUtils.hkdf384(deviceSeed, "unimo-cache-v1", 32), Helpers.fromBase64(sealed)); // not under the zeroed seed
  }

  @Test
  void theKeyTheSavedManifestIsSealedUnderIsZeroedWhenTheAccountIsDestroyed() throws Exception {
    Account account = await(new Client(gateway.url(), new MapStore()).loginAccount(ACCOUNT, deviceSeed, false));
    Field vaultOf = Account.class.getDeclaredField("vault");
    Field sealKeyOf = VaultController.class.getDeclaredField("sealKey");
    vaultOf.setAccessible(true);
    sealKeyOf.setAccessible(true);
    VaultController vault = (VaultController) vaultOf.get(account);
    byte[] sealKey = (byte[]) sealKeyOf.get(vault);
    assertNotNull(sealKey);

    account.destroy();
    assertTrue(Arrays.equals(new byte[sealKey.length], sealKey));
    assertNull(sealKeyOf.get(vault)); // nothing is sealed under it after
  }

  @Test
  void aMemberListAnAppChangesReachesNeitherTheVaultNorTheKeysOfTheNextRotation() throws Exception {
    VaultController vault = login();
    String intruderKem = Helpers.base64(Members.buildMember(seed()).kemKeys.publicKey);
    for (Map<String, Object> d : vault.getMemberList()) d.put("memberKemPubkey", intruderKem);
    vault.getMemberList().clear();

    await(addMember(vault, "tablet")); // rotates the vault key, wrapped for each member listed

    assertEquals(3, vault.getMemberList().size());
    keyOf(gateway.committed(), Members.buildMember(deviceSeed)); // still wrapped for each member's own key
    keyOf(gateway.committed(), Members.buildMember(recoverySeed));
  }

  @Test
  void theSlotAnAddedMemberIsHandedBackIsACopyAndWhatAnAppDoesToItIsNotSigned() throws Exception {
    VaultController vault = login();
    Map<String, Object> slot = await(addMember(vault, "phone"));
    Object phone = slot.get("memberId");
    slot.put("memberRole", Consts.ROLE_OWNER);

    await(invite(vault)); // the next update signs the manifest held
    Map<?, ?> signed = (Map<?, ?>) Validators.getMemberFromMemberSlots(memberSlots(gateway.committed()), phone);
    assertEquals(Consts.ROLE_MEMBER, signed.get("memberRole"));
  }

  @Test
  void theCollectionsAnAppIsHandedCannotBeChangedAndWhatItSetsReachesNoManifest() throws Exception {
    VaultController vault = login();
    await(vault.createCollection("notes", Consts.COLLECTION_TYPE_KV, new Tasker(gateway.url())));

    assertThrows(UnsupportedOperationException.class, () -> vault.listCollections().clear());
    assertThrows(UnsupportedOperationException.class, () -> vault.collections.get().clear());
    vault.collections.set(java.util.Collections.emptyList());

    await(addMember(vault, "tablet")); // rotates, listing the collections again under the new key
    assertEquals(1, vault.listCollections().size());
    assertEquals("notes", login().listCollections().get(0).getName());
  }

  @Test
  void theLatestManifestIsTakenInOneStepWhenAManagerItTrustsSignedIt() throws Exception {
    VaultController here = login();
    VaultController elsewhere = login();
    await(invite(elsewhere));
    await(invite(elsewhere, "cdcdcdcd"));

    assertTrue(await(here.timeToFetchUpdate()));
    assertEquals(3, here.getManifestVersion());
    assertNotNull(here.getPendingInvite("cdcdcdcd"));
    assertEquals(0, gateway.chainFetches.get());
  }

  @Test
  void aLoginBehindTheServerFetchesNoVersionsInBetweenWhenAManagerItTrustsSignedTheLatest() throws Exception {
    Client cached = new Client(gateway.url(), new MapStore());
    await(cached.login(ACCOUNT, deviceSeed));
    VaultController elsewhere = login();
    await(invite(elsewhere));
    await(invite(elsewhere, "cdcdcdcd"));

    assertEquals(3, await(cached.login(ACCOUNT, deviceSeed)).getManifestVersion());
    assertEquals(0, gateway.chainFetches.get());
  }

  @Test
  void aManagerAddedWhileItWasAwayIsLearnedOnTheWayToAManifestItSigned() throws Exception {
    VaultController laptop = login();
    byte[] tabletSeed = seed();
    await(laptop.addMemberWithSeed(tabletSeed, "tablet", Consts.ROLE_MEMBER, null));
    VaultController tablet = await(client.login(ACCOUNT, tabletSeed));
    byte[] phoneSeed = seed();
    await(laptop.addMemberWithSeed(phoneSeed, "phone", Consts.ROLE_ADMIN, null));
    await(invite(await(client.login(ACCOUNT, phoneSeed))));

    assertTrue(await(tablet.timeToFetchUpdate()));
    assertEquals(4, tablet.getManifestVersion());
    assertEquals(1, gateway.chainFetches.get()); // the phone is no manager it knew: the versions in between show who added it
  }

  @Test
  void aManifestThatLowersTheKeyEpochIsRefusedEvenFromATrustedManager() throws Exception {
    VaultController vault = login();
    MemberInfoBasics laptop = Members.buildMember(deviceSeed);
    Map<String, Object> lower = Json.parseObject(Json.canonical(gateway.committed()));
    Map<String, Object> payload = StandInGateway.payload(lower);
    payload.put("prevVersion", gateway.manifests.size());
    payload.put("keyEpoch", -1);
    lower.put("signerId", laptop.memberId);
    lower.put("signature", Helpers.base64(CryptoPQ.sign(laptop.dsaKeys.secretKey, Helpers.utf8(Json.canonical(payload)))));
    gateway.manifests.add(lower);

    assertThrows(ExecutionException.class, () -> await(vault.timeToFetchUpdate()));
    assertEquals(1, vault.getManifestVersion());
  }

  @Test
  void aNotAMemberFromTheGatewayRevokesAtTokenRefreshAndAtLogin() throws Exception {
    VaultController laptop = login();
    byte[] phoneSeed = seed();
    await(laptop.addMemberWithSeed(phoneSeed, "phone", Consts.ROLE_MEMBER, null));
    Client phoneApp = new Client(gateway.url(), new MapStore());
    VaultController phone = await(phoneApp.login(ACCOUNT, phoneSeed));
    AtomicBoolean revoked = new AtomicBoolean();
    phone.onRevoked = () -> revoked.set(true);

    await(laptop.removeMember(Members.buildMember(phoneSeed).memberId));

    assertEquals(VaultController.ReauthOutcome.REVOKED, await(phone.reauth()));
    assertTrue(revoked.get());
    ExecutionException refused = assertThrows(ExecutionException.class, () -> await(phoneApp.login(ACCOUNT, phoneSeed)));
    assertEquals("MEMBER_REVOKED", ((CodedException) refused.getCause()).getCode());
  }

  @Test
  void aNotAMemberOnADeviceWithoutASavedAccountStaysAsItIs() throws Exception {
    VaultController laptop = login();
    byte[] phoneSeed = seed();
    await(laptop.addMemberWithSeed(phoneSeed, "phone", Consts.ROLE_MEMBER, null));
    await(laptop.removeMember(Members.buildMember(phoneSeed).memberId));

    Client freshApp = new Client(gateway.url(), new MapStore());
    ExecutionException refused = assertThrows(ExecutionException.class, () -> await(freshApp.login(ACCOUNT, phoneSeed)));
    assertEquals("NOT_A_MEMBER", ((CodedException) refused.getCause()).getCode());
  }

  @Test
  void aKeyRotationGivesEveryCollectionANewKeyAndTheEarlierOneDoesNotOpenItsNextSave() throws Exception {
    gateway.keepUploads = true;
    VaultController laptop = login();
    KVContent notes = await(laptop.createCollection("notes", Consts.COLLECTION_TYPE_KV, new Tasker(gateway.url())));
    CollectionController collection = laptop.listCollections().get(0);
    byte[] earlier = collection.getEncKey();

    await(addMember(laptop, "phone"));
    notes.set("k", "written after the rotation");
    await(collection.flush());

    byte[] blob = gateway.files.get("/api/storage/" + laptop.getId() + "/" + collection.getId());
    assertThrows(CodedException.class, () -> AEAD.decrypt(earlier, blob, Helpers.utf8(Consts.AAD_BLOB)));
  }

  @Test
  void aCollectionUnderItsEarlierKeyStillOpensNotSavedSinceOrSavedByADeviceThatMissedTheRotation() throws Exception {
    gateway.keepUploads = true;
    VaultController laptop = login();
    KVContent notes = await(laptop.createCollection("notes", Consts.COLLECTION_TYPE_KV, new Tasker(gateway.url())));
    notes.set("a", "before");
    await(laptop.listCollections().get(0).flush());
    VaultController behind = login();

    await(addMember(laptop, "phone"));
    assertEquals("before", loaded(login(), "a"));

    KVContent stale = await(behind.listCollections().get(0).load(new Tasker(gateway.url()), false));
    stale.set("b", "from the device behind");
    await(behind.listCollections().get(0).flush());
    assertEquals("from the device behind", loaded(login(), "b"));
  }

  @Test
  void aCollectionKeepsItsKeyUntilTheRotationThatChangesItIsTaken() throws Exception {
    gateway.keepUploads = true;
    VaultController laptop = login();
    await(laptop.createCollection("notes", Consts.COLLECTION_TYPE_KV, new Tasker(gateway.url())));
    CollectionController collection = laptop.listCollections().get(0);
    byte[] earlier = collection.getEncKey();
    AtomicReference<byte[]> whilePut = new AtomicReference<>();
    gateway.onNextPut = () -> whilePut.set(collection.getEncKey());
    gateway.refuseNextPut(503);

    assertThrows(ExecutionException.class, () -> await(addMember(laptop, "phone")));
    assertTrue(Arrays.equals(earlier, whilePut.get()), "a save while the rotation was on its way used another key");
    assertTrue(Arrays.equals(earlier, collection.getEncKey()));
  }

  @Test
  void aCollectionUnderAnEarlierKeyIsReadWithOneDownload() throws Exception {
    gateway.keepUploads = true;
    VaultController laptop = login();
    KVContent notes = await(laptop.createCollection("notes", Consts.COLLECTION_TYPE_KV, new Tasker(gateway.url())));
    notes.set("a", "before");
    await(laptop.listCollections().get(0).flush());
    await(addMember(laptop, "phone"));
    VaultController fresh = login();

    int before = gateway.downloads.get();
    assertEquals("before", loaded(fresh, "a"));
    assertEquals(1, gateway.downloads.get() - before);
  }

  @Test
  void anUpdateTheServerAnswersWithAVersionNotAboveItsBaseIsRefused() throws Exception {
    VaultController vault = login();
    AtomicReference<CodedException> told = new AtomicReference<>();
    vault.onUntrusted = told::set;
    gateway.answerNextPutWith = 1;

    ExecutionException refused = assertThrows(ExecutionException.class, () -> await(invite(vault)));
    assertEquals("MANIFEST_UNTRUSTED", ((CodedException) refused.getCause()).getCode());
    assertSame(refused.getCause(), told.get()); // the app hears of it
    assertEquals(1, vault.getManifestVersion());
    assertEquals(null, vault.getPendingInvite(INVITE));
  }

  @Test
  void aMemberRemovedByAnUpdateWhoseAnswerWasLostIsRemovedOnce() throws Exception {
    VaultController laptop = login();
    int slots = memberSlots(gateway.committed()).size();
    byte[] phoneSeed = seed();
    await(laptop.addMemberWithSeed(phoneSeed, "phone", Consts.ROLE_MEMBER, null));
    int sent = gateway.manifests.size();

    gateway.loseNextPutAnswer = true;
    assertTrue(await(laptop.removeMember(Members.buildMember(phoneSeed).memberId))); // not MEMBER_NOT_FOUND

    assertEquals(sent + 1, gateway.manifests.size());
    assertEquals(slots, memberSlots(gateway.committed()).size());
    assertEquals(slots, memberSlots(laptop.getManifest()).size());
  }

  @Test
  void aCollectionWhoseRemovalIsRefusedStaysListedWithItsBlob() throws Exception {
    VaultController vault = login();
    Tasker tasker = new Tasker(gateway.url());
    KVContent content = await(vault.createCollection("notes", Consts.COLLECTION_TYPE_KV, tasker));
    CollectionController notes = vault.listCollections().get(0);
    String delete = "DELETE /api/storage/" + vault.getId() + "/" + notes.getId();

    gateway.refuseNextPut(503);
    assertThrows(ExecutionException.class, () -> await(vault.removeCollectionById(tasker, notes.getId())));

    assertSame(notes, vault.listCollections().get(0));
    assertFalse(gateway.requests.contains(delete), "the blob of a collection still listed was trashed");
    content.set("k", "kept");
    await(notes.flush()); // not disposed: it still saves

    assertTrue(await(vault.removeCollectionById(tasker, notes.getId())));
    assertTrue(vault.listCollections().isEmpty());
    assertTrue(gateway.requests.contains(delete));
    assertTrue(login().listCollections().isEmpty());
    content.set("k", "after");
    ExecutionException disposed = assertThrows(ExecutionException.class, () -> await(notes.flush()));
    assertEquals("DISPOSED", ((CodedException) disposed.getCause()).getCode());
  }

  @Test
  void reauthSkipsGatewayWhenFailedTokenWasAlreadyRotatedUnlessNewerRefreshIsInFlight() throws Exception {
    VaultController vault = login();
    String initial = vault.getAuthToken();

    assertEquals(VaultController.ReauthOutcome.REFRESHED, await(vault.reauth(initial)));
    String rotated = vault.getAuthToken();
    assertFalse(initial.equals(rotated));
    assertEquals(1, gateway.reauths.get());

    // Stale caller carrying the old token reuses the rotated token without overwriting it on the gateway.
    assertEquals(VaultController.ReauthOutcome.REFRESHED, await(vault.reauth(initial)));
    assertEquals(1, gateway.reauths.get());

    // If a newer refresh is already in flight, a stale caller awaits it instead of returning early.
    CountDownLatch arrived = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    gateway.reauthArrived = arrived;
    gateway.releaseReauth = release;
    CompletableFuture<VaultController.ReauthOutcome> active = vault.reauth();
    assertTrue(arrived.await(5, TimeUnit.SECONDS));
    CompletableFuture<VaultController.ReauthOutcome> stale = vault.reauth(initial);
    release.countDown();
    assertEquals(VaultController.ReauthOutcome.REFRESHED, await(active));
    assertEquals(VaultController.ReauthOutcome.REFRESHED, await(stale));
    assertEquals(2, gateway.reauths.get());
    assertFalse(rotated.equals(vault.getAuthToken()));
  }

  @Test
  void reauthFiresOnTokenRefreshedAndOnAuthRejectedOnlyOnDefinitiveRejections() throws Exception {
    VaultController vault = login();
    AtomicInteger refreshed = new AtomicInteger();
    AtomicReference<CodedException> rejected = new AtomicReference<>();
    vault.onTokenRefreshed = () -> {
      refreshed.incrementAndGet();
      throw new RuntimeException("listener bug must not corrupt outcome");
    };
    vault.onAuthRejected = err -> {
      rejected.set(err);
      throw new RuntimeException("listener bug must not corrupt outcome");
    };

    assertEquals(VaultController.ReauthOutcome.REFRESHED, await(vault.reauth()));
    assertEquals(1, refreshed.get());
    assertEquals(null, rejected.get());

    gateway.reauthStatus = 503;
    assertEquals(VaultController.ReauthOutcome.TRANSIENT, await(vault.reauth()));
    assertEquals(null, rejected.get());

    gateway.reauthStatus = 401;
    assertEquals(VaultController.ReauthOutcome.REJECTED, await(vault.reauth()));
    assertNotNull(rejected.get());
    assertEquals("HTTP_401", rejected.get().getCode());

    gateway.reauthStatus = 0;
    gateway.reauthEmptyToken = true;
    rejected.set(null);
    assertEquals(VaultController.ReauthOutcome.REJECTED, await(vault.reauth()));
    assertNotNull(rejected.get());
    assertEquals("AUTH_REJECTED", rejected.get().getCode());
  }

  @Test
  void accountNotifiesAuthRejectedAndFlushesFailedCollectionsWhenLaterRefreshSucceeds() throws Exception {
    Account account = await(client.loginAccount(ACCOUNT, deviceSeed, false));
    AtomicReference<CodedException> rejected = new AtomicReference<>();
    account.onAuthRejected(rejected::set);
    AtomicInteger refreshed = new AtomicInteger();
    account.onTokenRefreshed(refreshed::incrementAndGet);

    KVContent notes = await(account.createNewCollection("notes", Consts.COLLECTION_TYPE_KV));
    CollectionController col = account.listCollections().get(0);

    // Save hits 401 while /reauth is rejected (clock skew): fails as UNAUTHORIZED, notifies app.
    gateway.reauthStatus = 401;
    gateway.nextStoragePutStatus = 401;
    notes.set("k", "v");
    ExecutionException failed = assertThrows(ExecutionException.class, () -> await(col.flush()));
    assertEquals("UNAUTHORIZED", ((CodedException) failed.getCause()).getCode());
    assertNotNull(rejected.get());
    assertEquals("HTTP_401", rejected.get().getCode());
    assertTrue(col.hasFailedSave());
    assertTrue(notes.hasPending());

    // Once clock skew clears, refreshToken() mints a fresh token and flushes the failed collection.
    gateway.reauthStatus = 0;
    assertEquals(0, refreshed.get());
    assertTrue(await(account.refreshToken()));
    assertEquals(1, refreshed.get(), "the app was not told of the new token");
    long deadline = System.currentTimeMillis() + 5_000;
    while ((notes.hasPending() || col.hasFailedSave()) && System.currentTimeMillis() < deadline) Thread.sleep(10);
    assertFalse(notes.hasPending(), "the failed edit was not flushed after token refresh");
    assertFalse(col.hasFailedSave());
    account.destroy();
  }

  @Test
  void accountStopsConnectionOnRevokedEvenWithoutARegisteredCallback() throws Exception {
    VaultController laptop = login();
    byte[] phoneSeed = seed();
    await(laptop.addMemberWithSeed(phoneSeed, "phone", Consts.ROLE_MEMBER, null));
    Account phone = await(client.loginAccount(ACCOUNT, phoneSeed, true));
    // Intentionally do NOT call phone.onRevoked(...)
    await(laptop.removeMember(Members.buildMember(phoneSeed).memberId));

    // The stand-in answers no socket upgrade, so the connection reauths by itself: this may join one begun before the removal.
    VaultController.ReauthOutcome outcome = await(phone.vault().reauth());
    long deadline = System.currentTimeMillis() + 5_000;
    while (outcome != VaultController.ReauthOutcome.REVOKED && System.currentTimeMillis() < deadline) {
      outcome = await(phone.vault().reauth());
    }
    assertEquals(VaultController.ReauthOutcome.REVOKED, outcome);
    // Connection must already be stopped so a subsequent networkAvailable() cannot reopen it.
    AtomicInteger opened = new AtomicInteger();
    phone.connection().socketFactory = (req, listener) -> {
      opened.incrementAndGet();
      throw new AssertionError("revoked connection must not reopen");
    };
    phone.connection().networkAvailable();
    assertEquals(0, opened.get());
    phone.destroy();
  }

  /** The value at {@code key} in the vault's first collection, as a fresh load reads it. */
  private Object loaded(VaultController vault, String key) throws Exception {
    return await(vault.listCollections().get(0).load(new Tasker(gateway.url()), false)).get(key);
  }

  /** A {@link CacheStore} in memory. */
  private static final class MapStore extends HashMap<String, String> implements CacheStore {
    @Override
    public String getItem(String key) {
      return get(key);
    }

    @Override
    public void setItem(String key, String value) {
      put(key, value);
    }

    @Override
    public void removeItem(String key) {
      remove(key);
    }
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> slotOf(Map<String, Object> manifest, MemberInfoBasics member) {
    for (Object slot : memberSlots(manifest)) {
      if (member.memberId.equals(((Map<String, Object>) slot).get("memberId"))) return (Map<String, Object>) slot;
    }
    throw new AssertionError("no slot for " + member.memberId);
  }

  /** The key `member`'s slot wraps for it. */
  private static byte[] keyOf(Map<String, Object> manifest, MemberInfoBasics member) {
    Map<String, Object> slot = slotOf(manifest, member);
    byte[] shared = CryptoPQ.decapsulate(member.kemKeys, Helpers.fromBase64((String) slot.get("memberKemCiphertext")));
    return AEAD.decrypt(shared, Helpers.fromBase64((String) slot.get("memberVaultKeyWrapped")));
  }

  private VaultController login() throws Exception {
    return await(client.login(ACCOUNT, deviceSeed));
  }

  private static CompletableFuture<Void> invite(VaultController vault) {
    return invite(vault, INVITE);
  }

  private static CompletableFuture<Void> invite(VaultController vault, String inviteId) {
    return vault.addPendingInvite(
        Json.obj(
            "inviteId", inviteId,
            "inviteSecret", "c2VjcmV0",
            "role", Consts.ROLE_MEMBER,
            "createdAt", System.currentTimeMillis()));
  }

  private static CompletableFuture<Map<String, Object>> addMember(VaultController vault, String name) {
    return vault.addMemberWithSeed(seed(), name, Consts.ROLE_MEMBER, null);
  }

  private static byte[] seed() {
    return CryptoUtils.generateRandomBytes(Consts.DEFAULT_SEED_LENGTH_BYTES);
  }

  private static <T> T await(CompletableFuture<T> pending) throws Exception {
    return pending.get(20, TimeUnit.SECONDS);
  }

  private static List<?> memberSlots(Map<String, Object> manifest) {
    return (List<?>) StandInGateway.payload(manifest).get("memberSlots");
  }
}

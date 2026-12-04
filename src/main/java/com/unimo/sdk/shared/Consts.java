package com.unimo.sdk.shared;

import java.util.Arrays;

/**
 * Port of {@code sdk/ts/src_ts/shared/Consts.ts}. Wire-contract constants shared with the
 * gateway and the TypeScript SDK — values here are load-bearing for cross-language interop
 * and MUST match the TS source exactly.
 */
public final class Consts {
  private Consts() {}

  // ── Roles ──
  public static final String ROLE_OWNER = "OWNER";
  public static final String ROLE_ADMIN = "ADMIN";
  public static final String ROLE_MEMBER = "MEMBER";
  public static final String ROLE_VIEWER = "VIEWER";
  public static final String ROLE_TEMP = "TEMP";

  // ── Member status ──
  public static final String STATUS_ACTIVE = "ACTIVE";
  public static final String STATUS_INVITED = "INVITED";
  public static final String STATUS_REMOVED = "REMOVED";

  // ── Vault types ──
  public static final String VAULT_TYPE_ACCOUNT = "a";
  public static final String VAULT_TYPE_TEAM = "t";

  public static final String RECOVERY_DEVICE_NAME = "__RECOVERY__";

  // ── Name lengths (VALIDATION_RULES.accountName / .deviceName) ──
  public static final int ACCOUNT_NAME_MIN_LENGTH = 5;
  public static final int ACCOUNT_NAME_MAX_LENGTH = 256;
  public static final int DEVICE_NAME_MIN_LENGTH = 5;
  public static final int DEVICE_NAME_MAX_LENGTH = 48;

  /** Mirrors {@code IS_MANAGER_ROLE} — a role holding the {@code manage} permission. */
  public static boolean isManagerRole(String role) {
    if (!Arrays.asList(ROLE_OWNER, ROLE_ADMIN, ROLE_MEMBER, ROLE_VIEWER, ROLE_TEMP).contains(role)) {
      throw new IllegalArgumentException("Invalid member role: " + role);
    }
    return ROLE_OWNER.equals(role) || ROLE_ADMIN.equals(role);
  }

  // ── Key / token lengths ──
  public static final int KEM_KEY_LENGTH_BYTES = 64;
  public static final int DSA_KEY_LENGTH_BYTES = 32;
  public static final int TOKEN_LENGTH_BYTES = 64;
  public static final int DEFAULT_AEAD_KEY_LENGTH_BYTES = 32;
  public static final int DEFAULT_SEED_LENGTH_BYTES = 32;

  // ── ML-DSA-87 fixed sizes (FIPS-204) ──
  public static final int ML_DSA_SIGNATURE_SIZE = 4627;
  public static final int ML_DSA_SECRET_KEY_SIZE = 4896;
  public static final int ML_DSA_PUBLIC_KEY_SIZE = 2592;

  // ── HKDF info strings (domain separation); byte-identical to ts-sdk's ──
  public static final String CUSTOM_KEM_STRING = "*incredibly_unique-custom_string_for_KEM&LatticeStore*";
  public static final String CUSTOM_DSA_STRING = "*incredibly_unique-custom_string_for_ML-DSA&LatticeStore*";
  public static final String CUSTOM_MANAGER_KEY_STRING = "*incredibly_unique-custom_string_for_MANAGER_KEY&LatticeStore*";
  public static final String CUSTOM_COLLECTION_LIST_STRING =
      "*incredibly_unique-custom_string_for_COLLECTIONS_LISTcrypt0&LatticeStore*";

  // ── Invites ──
  public static final String INVITE_ID_INFO = "unimo-invite-id";
  public static final String INVITE_CHANNEL_INFO = "unimo-invite-chan";
  public static final int INVITE_ID_LENGTH_BYTES = 16;
  public static final int INVITE_SECRET_LENGTH_BYTES = 32;
  public static final long INVITE_MAX_TTL_SECONDS = 7L * 24 * 60 * 60;
  public static final int MANAGER_AREA_VERSION = 1;

  // ── Storage v2 ──
  public static final int STORAGE_MAX_BLOB_BYTES = 8 * 1024 * 1024;
  public static final int AEAD_OVERHEAD_BYTES = 28;
  public static final int CHUNK_SIZE = STORAGE_MAX_BLOB_BYTES - 1024;
  public static final int STORAGE_MAX_CHUNKS_PER_FILE = 8192;
  /** Chunks of one upload or download in flight at a time. It bounds the memory a large file takes:
   *  without it every chunk is encrypted and held at once. */
  public static final int TRANSFER_CONCURRENCY = 4;
  /** Schema version of the multi-chunk file head blob: 3 = drive-core's layout with SHA-384 chunk ids. */
  public static final int HEAD_BLOB_SCHEMA_VERSION = 3;
  /** Associated data a file's pieces are sealed with, so none passes for another (same bytes in ts-sdk
   *  and drive-core): a whole single-chunk file, a multi-chunk head, one chunk. */
  public static final String AAD_BLOB = "blob";
  public static final String AAD_HEAD = "head";
  public static final String AAD_CHUNK = "chunk";

  /** API version this SDK speaks, stated on every gateway request. Bumped only by a breaking
   *  change: the gateway refuses a version it no longer serves. */
  public static final int API_VERSION = 2;
  /** Crypto suite of everything this SDK signs, derives and seals (gateway: GET /api/crypto). 2 = CNSA
   *  2.0: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, HKDF-SHA-384. Stated in every manifest. */
  public static final int CRYPTO_SUITE = 2;
  public static final String HEADER_API_VERSION = "x-api-version";
  /** The same version on the WebSocket upgrade, whose URL carries the credentials too. */
  public static final String QUERY_API_VERSION = "api";
  /** On a refusal only: the oldest API version the gateway serves. */
  public static final String HEADER_MIN_API_VERSION = "x-min-api-version";

  public static final String HEADER_EXPECTED_VERSION = "x-expected-version";
  public static final String HEADER_CHUNK_COUNT = "x-chunk-count";
  /** On a multi-chunk commit: the version directory its chunks were uploaded under. */
  public static final String HEADER_CHUNK_VERSION = "x-chunk-version";
  public static final String HEADER_STORAGE_VERSION = "x-storage-version";
  /** On a HEAD response: the version the file's next commit is issued. */
  public static final String HEADER_STORAGE_NEXT_VERSION = "x-storage-next-version";
  public static final String HEADER_STORAGE_ENDPOINT = "x-storage-endpoint";

  public static final int KV_KEY_SIZE_LIMIT_BYTES = 64;
  public static final long TOKEN_EXPIRATION_MS = 1000L * 60 * 60 * 2;

  // ── Collections ──
  /**
   * The index of a drive: node id → {@code { p, n, t, k?, s?, v? }} (parent id, name, modified ms,
   * file key, size, storage version; see ts-sdk {@code VFS.ts}) in the KV wire format, so it syncs
   * and merges exactly like one. A node is changed with a patch, so a rename on one device and an
   * edit on another both survive a merge. Tree rules belong to the reader.
   */
  public static final String COLLECTION_TYPE_VFS = "VFS";
  public static final String COLLECTION_TYPE_KV = "KV";
  public static final String COLLECTION_TYPE_LIST = "LIST";
  public static final String COLLECTION_TYPE_CRDTLIST = "CRDTLIST";
  public static final long SYNC_DEBOUNCE_MS = 810;
}

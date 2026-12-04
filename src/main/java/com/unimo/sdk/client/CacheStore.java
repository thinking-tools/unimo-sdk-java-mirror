package com.unimo.sdk.client;

/**
 * Port of the TS {@code CacheStore}: a small string store the SDK keeps the manifest this device
 * trusts in, sealed under a key from the device's seed before it gets here. The next login takes
 * manifests along a chain from it. Calls come from the SDK's own threads and may block.
 */
public interface CacheStore {
  /** The value at {@code key}, or null. */
  String getItem(String key);

  void setItem(String key, String value);

  void removeItem(String key);
}

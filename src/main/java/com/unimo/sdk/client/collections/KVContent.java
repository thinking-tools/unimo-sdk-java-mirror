package com.unimo.sdk.client.collections;

import com.unimo.sdk.client.ReactiveValue;
import com.unimo.sdk.crypto.CodedException;
import com.unimo.sdk.shared.Consts;
import com.unimo.sdk.shared.Helpers;
import com.unimo.sdk.shared.Json;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Port of {@code sdk/ts/src_ts/client/collections/KV.ts}. A key→value map collection whose values
 * are JSON-compatible ({@code String}, {@code Long}, {@code Double}, {@code Boolean}, nested
 * {@code Map}/{@code List}, or null). Local edits stay unsaved ops until the owning
 * {@link com.unimo.sdk.client.CollectionController} persists them. The reactive {@link #data} drives UI bindings.
 *
 * <p>Threads (Java only; the TS original has one): the app's thread, the save timer and the network
 * threads all come here, so every method holds this object's lock. Listeners of {@link #data} and
 * {@link #changes} run under that lock, on the thread that made the change: they must not block,
 * and must not take a lock that is ever held while calling in here (so never wait there for a save
 * or a pull). Edits change the map inside {@link #data} in place: a copy per edit would make a bulk
 * sync quadratic. So read that map only through these methods or on the one thread that writes, and
 * a listener that hands it to another thread must hand over a copy.
 */
public final class KVContent {
  public final ReactiveValue<Map<String, Object>> data = new ReactiveValue<>(new LinkedHashMap<>());
  /** The keys whose value changed, told after {@link #data} holds the new state. */
  public final ReactiveValue<Set<String>> changes = new ReactiveValue<>(Collections.emptySet());

  /**
   * A local change the server has not confirmed. A patch carries only the fields that changed, so
   * a merge keeps what another device changed in the rest of the value.
   */
  public static final class Op {
    private enum Kind {
      SET,
      DELETE,
      PATCH
    }

    private final String key;
    private final Kind kind;
    private final Object value;

    private Op(String key, Kind kind, Object value) {
      this.key = key;
      this.kind = kind;
      this.value = value;
    }

    public static Op set(String key, Object value) {
      return new Op(key, Kind.SET, value);
    }

    public static Op delete(String key) {
      return new Op(key, Kind.DELETE, null);
    }

    /** Change some fields of an object value; it cannot remove one. */
    public static Op patch(String key, Map<String, Object> fields) {
      return new Op(key, Kind.PATCH, Objects.requireNonNull(fields, "fields")); // here, not halfway through a batch
    }
  }

  /**
   * Unsaved ops, in two piles: {@code sent} is what the save in flight (or the last one, when it
   * failed) uploaded, {@code pending} what was done since. A change made during an upload never
   * joins an op that upload carried, so once it lands a merge replays only what came after it.
   */
  private Map<String, Op> sent = new LinkedHashMap<>();

  private final Map<String, Op> pending = new LinkedHashMap<>();

  public KVContent() {}

  public KVContent(Map<String, Object> initial) {
    if (initial != null) data.set(new LinkedHashMap<>(initial));
  }

  public static KVContent deserialize(byte[] bytes) {
    if (bytes.length == 0) return new KVContent();
    if (bytes.length >= 3 && (bytes[0] & 0xFF) == 0xEF && (bytes[1] & 0xFF) == 0xBB && (bytes[2] & 0xFF) == 0xBF) {
      throw new CodedException("Collection content must not start with a UTF-8 BOM", "BAD_JSON");
    }
    String text;
    try {
      text =
          StandardCharsets.UTF_8
              .newDecoder()
              .onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT)
              .decode(ByteBuffer.wrap(bytes))
              .toString();
    } catch (CharacterCodingException e) {
      throw new CodedException("Collection content is not valid UTF-8", "BAD_JSON");
    }
    Map<String, Object> parsed;
    try {
      parsed = Json.parseObjectStrict(text);
    } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
      throw new CodedException("Invalid collection JSON: " + e.getMessage(), "BAD_JSON");
    }
    String why = unsaveable(parsed, Collections.newSetFromMap(new IdentityHashMap<>()));
    if (why != null) {
      throw new CodedException("Collection content holds " + why, "BAD_JSON");
    }
    return new KVContent(parsed);
  }

  /** Serialize the map to an I-JSON object (UTF-8). Order-free: the blob is parsed, never hashed. */
  public synchronized byte[] serialize() {
    Map<String, Object> snapshot = data.get();
    String why = unsaveable(snapshot, Collections.newSetFromMap(new IdentityHashMap<>()));
    if (why != null) {
      throw new CodedException("Collection content holds " + why, "UNSAVEABLE_VALUE");
    }
    return Helpers.utf8(Json.write(snapshot));
  }

  public synchronized Object get(String key) {
    return data.get().get(key);
  }

  public void set(String key, Object value) {
    apply(Collections.singletonList(Op.set(key, value)));
  }

  public boolean delete(String key) {
    return !apply(Collections.singletonList(Op.delete(key))).isEmpty();
  }

  /** {@link Op#patch} one key. False when the key is not there or holds no object. */
  public boolean patch(String key, Map<String, Object> fields) {
    return !apply(Collections.singletonList(Op.patch(key, fields))).isEmpty();
  }

  /**
   * Apply several ops and notify once, so a burst costs one save. A delete of a key that is not
   * there, or a patch of one that holds no object, does nothing. Returns the keys that changed.
   */
  public synchronized Set<String> apply(List<Op> ops) {
    for (Op op : ops) {
      if (op.kind == Op.Kind.DELETE) continue;
      if (op.kind == Op.Kind.SET) validateKey(op.key);
      Set<Object> path = Collections.newSetFromMap(new IdentityHashMap<>());
      String keyIssue = stringIssue(op.key);
      String why = keyIssue != null ? keyIssue : unsaveable(op.value, path);
      if (why != null) {
        throw new CodedException(
            "Key \"" + op.key + "\" holds " + why + ", which a save would not carry as it is", "UNSAVEABLE_VALUE");
      }
    }
    Map<String, Object> map = data.get();
    Set<String> changed = new LinkedHashSet<>();
    for (Op op : ops) {
      if (!applyOp(map, op)) continue;
      pending.put(op.key, fold(pending.get(op.key), op));
      changed.add(op.key);
    }
    if (!changed.isEmpty()) {
      data.set(map);
      changes.set(changed);
    }
    return changed;
  }

  public synchronized boolean has(String key) {
    return data.get().containsKey(key);
  }

  public synchronized Set<String> keys() {
    return new LinkedHashMap<>(data.get()).keySet();
  }

  /**
   * Replace the local map with a remote snapshot, then re-apply the unsaved ops. The remote is the
   * base, not a union with the local map: a key another device deleted must not survive here, or
   * this device's next save re-uploads it.
   */
  public synchronized void merge(KVContent remote) {
    Map<String, Object> merged = new LinkedHashMap<>(remote.data.get());
    for (Map<String, Op> pile : Arrays.asList(sent, pending)) {
      // A patch of a key another device deleted: the delete wins over a change to some of its fields.
      pile.values().removeIf(op -> !applyOp(merged, op) && op.kind == Op.Kind.PATCH);
    }
    Map<String, Object> before = data.get();
    data.set(merged);
    // Remote values are fresh objects, so finding what changed means comparing every value.
    if (!changes.observed()) return;
    Set<String> changed = new LinkedHashSet<>();
    for (Map.Entry<String, Object> e : merged.entrySet()) {
      if (!before.containsKey(e.getKey()) || !Objects.equals(before.get(e.getKey()), e.getValue())) changed.add(e.getKey());
    }
    for (String key : before.keySet()) if (!merged.containsKey(key)) changed.add(key);
    if (!changed.isEmpty()) changes.set(changed);
  }

  /**
   * Non-null when there are unsaved changes, else null: per key the value set, the fields patched,
   * or null for a delete.
   */
  public synchronized Map<String, Object> getPendingChanges() {
    Map<String, Op> all = unsaved();
    if (all.isEmpty()) return null;
    Map<String, Object> out = new LinkedHashMap<>();
    for (Op op : all.values()) out.put(op.key, op.value);
    return out;
  }

  public synchronized boolean hasPending() {
    return !sent.isEmpty() || !pending.isEmpty();
  }

  /**
   * A save starts: every unsaved op is in the upload that follows. What is handed back names this
   * save to {@link #clearPending}.
   */
  public synchronized Object beginSave() {
    sent = unsaved();
    pending.clear();
    return sent;
  }

  /**
   * Forget what the save {@code save} names ({@link #beginSave}) uploaded. A save that a later one
   * has replaced forgets nothing: the later one carries its ops too.
   */
  public synchronized void clearPending(Object save) {
    if (save == sent) sent.clear();
  }

  /** Every unsaved op: what was done during an upload, folded onto what that upload carried. */
  private Map<String, Op> unsaved() {
    Map<String, Op> all = new LinkedHashMap<>(sent);
    for (Op op : pending.values()) all.put(op.key, fold(all.get(op.key), op));
    return all;
  }

  /**
   * {@code op} made on top of {@code prior}, as the one op that stands for both. The server has
   * nothing to patch under an unsaved set, so a patch of one stays a set, of the patched value.
   */
  private static Op fold(Op prior, Op op) {
    if (op.kind != Op.Kind.PATCH || prior == null || prior.kind == Op.Kind.DELETE) return op;
    return new Op(op.key, prior.kind, patched(prior.value, op.value));
  }

  /** Apply {@code op} to {@code map}. False when it deletes a key that is not there, or patches one that holds no object. */
  private static boolean applyOp(Map<String, Object> map, Op op) {
    Object current = map.get(op.key);
    if (op.kind == Op.Kind.SET) map.put(op.key, op.value);
    else if (op.kind == Op.Kind.DELETE && map.containsKey(op.key)) map.remove(op.key);
    else if (op.kind == Op.Kind.PATCH && current instanceof Map) map.put(op.key, patched(current, op.value));
    else return false;
    return true;
  }

  /** {@code object} with {@code fields} laid over it, as a new map: both are JSON objects where a patch applies. */
  @SuppressWarnings("unchecked")
  private static Map<String, Object> patched(Object object, Object fields) {
    Map<String, Object> out = new LinkedHashMap<>((Map<String, Object>) object);
    out.putAll((Map<String, Object>) fields);
    return out;
  }

  private static String stringIssue(String s) {
    if (!Json.isWellFormed(s)) return "half a character";
    return Json.hasNoncharacter(s) ? "a Unicode noncharacter" : null;
  }

  /**
   * What in {@code value} a save would not carry to every SDK as it is, or null. What passes is I-JSON (RFC
   * 7493), which the TS, Java and Swift SDKs all read alike: null, booleans, strings without half a character
   * (a surrogate without its pair, which UTF-8 cannot hold) or Unicode noncharacters (U+FDD0..U+FDEF,
   * U+nFFFE/U+nFFFF), finite numbers within +-(2^53 - 1) (JS holds no more exactly: store a larger one as a
   * string), and lists and string-keyed maps of these.
   * {@code path} holds the containers {@code value} is inside of, to find a cycle.
   */
  private static String unsaveable(Object v, Set<Object> path) {
    if (v == null || v instanceof Boolean) return null;
    if (v instanceof String) return stringIssue((String) v);
    if (v instanceof Long || v instanceof Integer || v instanceof Short || v instanceof Byte) {
      long n = ((Number) v).longValue();
      return n >= -Json.MAX_SAFE_INTEGER && n <= Json.MAX_SAFE_INTEGER ? null : n + " (beyond 2^53 - 1: store it as a string)";
    }
    if (v instanceof Double || v instanceof Float) {
      double d = ((Number) v).doubleValue();
      if (!Double.isFinite(d)) return String.valueOf(d);
      return Math.abs(d) <= Json.MAX_SAFE_INTEGER ? null : d + " (beyond 2^53 - 1: store it as a string)";
    }
    if (!(v instanceof Map) && !(v instanceof List)) return "a " + v.getClass().getName();
    if (!path.add(v)) return "a cycle";
    Collection<?> items;
    if (v instanceof Map) {
      for (Object key : ((Map<?, ?>) v).keySet()) {
        if (!(key instanceof String)) return "a key that is not a string";
        String keyIssue = stringIssue((String) key);
        if (keyIssue != null) return keyIssue;
      }
      items = ((Map<?, ?>) v).values();
    } else {
      items = (List<?>) v;
    }
    for (Object item : items) {
      String why = unsaveable(item, path);
      if (why != null) return why;
    }
    path.remove(v); // the same list twice, not inside itself, is no cycle
    return null;
  }

  private void validateKey(String key) {
    if (Helpers.utf8(key).length > Consts.KV_KEY_SIZE_LIMIT_BYTES) {
      throw new CodedException("Key exceeds " + Consts.KV_KEY_SIZE_LIMIT_BYTES + " bytes", "KEY_TOO_LARGE");
    }
  }
}

# Formal Verification Audit of `vertx-core` with OpenJML 21.0.30

While running **OpenJML 21.0.30 (`openjml --esc`)** with external `.jml` specifications (zero modifications to `.java` source files) against pure-Java parsers and core value types in `eclipse-vertx/vert.x` (`vertx-core`, `master`), we audited **6 classes** and reproduced **11 edge-case bugs** across 4 of them.

---

## Summary of Audited Files

| File | Scope | Result |
|---|---|---|
| `io.vertx.core.net.impl.Rfc5234Parser` | RFC 5234 Appendix B.1 ABNF predicates | Clean (0 bugs) |
| `io.vertx.core.http.impl.HttpParser` | RFC 9110 quoted-string, token, OWS, character predicates | Clean (0 bugs) |
| `io.vertx.core.net.impl.UriParser` | RFC 3986 host / IPv4 / IPv6 / port parser | **4 bugs** (incl. uncaught `AssertionError` DoS) |
| `io.vertx.core.net.impl.pkcs1.PrivateKeyParser` | ASN.1 DER / PKCS#1 / PKCS#8 / EC key & OID parser | **4 bugs** (incl. negative DER length & `int` overflow) |
| `io.vertx.core.json.pointer.impl.JsonPointerImpl` | RFC 6901 JSON Pointer `tracedQuery` & `isParent` | **2 bugs** (`IOOBE` & `NPE`) |
| `io.vertx.core.net.impl.SocketAddressImpl` | Socket address port validation | **1 bug** (missing `port < 0` check) |

---

## Detailed Findings

### 1. `UriParser` (`vertx-core/src/main/java/io/vertx/core/net/impl/UriParser.java`)

#### 1.1 Uncaught `AssertionError` DoS in `parseIPv6Address` (**High**)
- **Location:** `UriParser.java#L184-L234`
- **Root Cause:** The `while (true)` loop counting `h16:` groups after `::` (`count2`) has no upper bound. Any input with `>= 8` groups after `::` exits with `count2 >= 6` and hits `default: throw new AssertionError();` instead of returning `-1`.
- **Impact:** Reachable directly from untrusted HTTP `Host` / `:authority` headers via `HostAndPortImpl.isValidAuthority(...)` and `HostAndPortImpl.parseAuthority(...)`.
- **Reproducer:**
  ```java
  UriParser.parseHost("[::1:2:3:4:5:6:7:8]", 0, 19);
  // Throws java.lang.AssertionError at UriParser.parseIPv6Address(UriParser.java:233)
  ```
- **Fix:** Return `-1` in `default:` instead of `throw new AssertionError();` (or break/return `-1` once `count2 > 6`).

#### 1.2 Arbitrary garbage prefix before `::` accepted as valid IPv6 (**High**)
- **Location:** `UriParser.java#L170-L182`
- **Root Cause:** When `parseH16(s, from, a)` returns `-1` before `::`, the loop simply `break`s without verifying that `from == doubleColonIdx`. Parsing then jumps straight to `from = doubleColonIdx + 2`, silently ignoring unparsed non-hex characters before `::`.
- **Reproducer:**
  ```java
  UriParser.parseIPLiteral("[g::1]", 0, 6);          // returns 6 (expected -1)
  UriParser.parseIPLiteral("[not-ipv6::1]", 0, 13);  // returns 13 (expected -1)
  UriParser.parseIPLiteral("[1:g::1]", 0, 8);        // returns 8 (expected -1)
  ```
- **Fix:** Track the last valid cursor before `parseH16` returns `-1`; if `prevFrom != doubleColonIdx`, return `-1`.

#### 1.3 Valid RFC 3986 IPv4-embedded IPv6 literals rejected & `s.length()` used instead of `to` (**Medium–High**)
- **Location:** `UriParser.java#L121-L139`
- **Root Cause:** `parseIPv4Address(String s, int from, int to)` checks `if (from + 1 == s.length()) return -1;` (using `s.length()` instead of `to`) and `if (s.charAt(from) != ':') return -1;`. When `parseIPv6Address` delegates the trailing IPv4 portion inside `[...]` to `parseIPv4Address`, the next character is `']'` (not `':'`), causing valid RFC 3986 IPv4-mapped / NAT64 IPv6 literals to fail.
- **Reproducer:**
  ```java
  UriParser.parseIPLiteral("[::1.2.3.4]", 0, 11);           // returns -1 (expected 11)
  UriParser.parseIPLiteral("[::ffff:192.0.2.128]", 0, 20);  // returns -1 (expected 20)
  UriParser.parseIPLiteral("[64:ff9b::192.0.2.33]", 0, 21); // returns -1 (expected 21)
  ```
- **Fix:** Have `parseIPv4Address(s, from, to)` return `from` upon parsing 4 valid decimal octets (bounded by `to`, not `s.length()`), and let callers (`HostAndPortImpl` / `parseIPLiteral`) validate the delimiter (`:` or `]`).

#### 1.4 Empty port after `:` parsed as port `0` (**Medium**)
- **Location:** `UriParser.java#L395-L408`
- **Root Cause:** When `pos` points to a trailing `':'` (`pos + 1 == s.length()`), `while (++pos < s.length())` executes 0 times and returns `0`. As a result, `HostAndPortImpl.parseAuthority("example.com:", 80)` returns port `0` instead of rejecting or falling back to `schemePort`.
- **Reproducer:**
  ```java
  UriParser.parseAndEvalPort("example.com:", 11); // returns 0
  UriParser.parseAndEvalPort("[::1]:", 5);        // returns 0
  ```
- **Fix:** Check `if (pos + 1 >= s.length()) return -1;` (or handle empty port explicitly per RFC 3986 §3.2.3 by returning `schemePort` in `HostAndPortImpl.parseAuthority`).

---

### 2. `PrivateKeyParser` (`vertx-core/src/main/java/io/vertx/core/net/impl/pkcs1/PrivateKeyParser.java`)

#### 2.1 Negative 4-byte DER length & `pos + len` integer overflow (**High**)
- **Location:** `PrivateKeyParser.java#L334-L394` (`DerParser.getLength` & `DerParser.readBytes`)
- **Root Cause:**
  - `getLength()` allows `num == 4` bytes and converts `new BigInteger(1, bytes).intValue()`. Any 4-byte unsigned length with bit 31 set (`0x80000000`–`0xFFFFFFFF`) wraps to a **negative signed `int`**. It also fails to reject `num == 0` (`0x80`, BER indefinite length, illegal in DER).
  - `readBytes(int len)` checks `if (pos + len > in.length())`. When `len < 0` (or when `len` is large positive and `pos + len` overflows `int`), the check is bypassed and `in.slice(pos, pos + len)` throws an uncaught `IllegalArgumentException` instead of `VertxException`.
- **Reproducer (6-byte crafted DER payload):**
  ```java
  byte[] bad = { 0x30, (byte) 0x84, (byte) 0x80, 0x00, 0x00, 0x01, 0x00 };
  PrivateKeyParser.getRSAKeySpec(bad);
  // Throws java.lang.IllegalArgumentException: maxCapacity : -2147483647 (expected: >= 0)
  ```
- **Fix:**
  - In `getLength()`: reject `num == 0 || num > 4` and reject `bigLen.bitLength() > 31` with `VertxException`.
  - In `readBytes(int len)`: check `if (len < 0 || len > in.length() - pos)` (subtraction avoids `int` overflow).

#### 2.2 Off-by-one in `DerParser.readByte()` (**Medium**)
- **Location:** `PrivateKeyParser.java#L327-L332`
- **Root Cause:** `if (pos + 1 >= in.length())` refuses to read the last byte of the buffer (`pos == in.length() - 1`), breaking any trailing zero-length TLV (e.g., DER `NULL` `05 00`) at the end of a sequence.
- **Fix:** Change `if (pos + 1 >= in.length())` to `if (pos >= in.length())`.

#### 2.3 `oidToString(byte[] oid)` corrupts 3+ byte VLQ OID arcs (**Medium–High**)
- **Location:** `PrivateKeyParser.java#L60-L80`
- **Root Cause:** For base-128 (VLQ) continuation bytes (`bValue < 0`), `oidToString` only reads 2 bytes instead of looping while bit 7 (`0x80`) is set. Any OID arc `>= 16384` (3+ bytes) is split and corrupted. (Also, for root arc `2`, `value / 40` yields `3` when `value >= 120` instead of capping root at `2` per X.690 §8.19.4.)
- **Reproducer:**
  ```java
  // OID_RSA_PUBLIC_KEY = 1.2.840.113549.1.1.1
  byte[] rsaOid = { 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x01 };
  // oidToString(rsaOid) returns "1.2.840.887.13.1.1.1" instead of "1.2.840.113549.1.1.1"
  ```
- **Fix:** Loop `do { ... } while ((b & 0x80) != 0);` accumulating `value = (value << 7) | (b & 0x7f)` with bounds checks, and compute `int root = Math.min(first / 40, 2);`.

#### 2.4 `oidToString(byte[] oid)` crashes on empty OID (**Low–Medium**)
- **Location:** `PrivateKeyParser.java#L62`
- **Root Cause:** Unchecked `oid[0]` throws `ArrayIndexOutOfBoundsException` when `oid.length == 0` instead of `IllegalArgumentException("Invalid OID")`.
- **Fix:** Add `if (oid == null || oid.length == 0) throw new IllegalArgumentException("Invalid OID");`.

---

### 3. `JsonPointerImpl` (`vertx-core/src/main/java/io/vertx/core/json/pointer/impl/JsonPointerImpl.java`)

#### 3.1 `tracedQuery` throws `IndexOutOfBoundsException` on root pointer with `null` target (**Medium**)
- **Location:** `JsonPointerImpl.java#L201-L210`
- **Root Cause:**
  ```java
  if (isRootPointer() && !iterator.isNull(objectToQuery))
    list.add(objectToQuery);
  else {
    ...
    String lastKey = decodedTokens.get(decodedTokens.size() - 1); // size == 0 -> get(-1)!
  ```
  When `isRootPointer()` is `true` and `iterator.isNull(objectToQuery)` is `true`, execution enters `else` and indexes `decodedTokens.get(-1)`.
- **Reproducer:**
  ```java
  JsonPointer.create().tracedQuery(null, JsonPointerIterator.JSON_ITERATOR);
  // Throws java.lang.IndexOutOfBoundsException: Index -1 out of bounds for length 0
  ```
- **Fix:**
  ```java
  if (isRootPointer()) {
    if (!iterator.isNull(objectToQuery)) {
      list.add(objectToQuery);
    }
  } else {
    ...
  }
  ```

#### 3.2 `isParent` throws `NullPointerException` when child URI is `null` (**Medium**)
- **Location:** `JsonPointerImpl.java#L95-L99`
- **Root Cause:** `(child.getURIWithoutFragment() == null && this.getURIWithoutFragment() == null || child.getURIWithoutFragment().equals(this.getURIWithoutFragment()))` dereferences `child.getURIWithoutFragment()` when it is `null` and `this.getURIWithoutFragment()` is non-null.
- **Reproducer:**
  ```java
  JsonPointer parent = JsonPointer.fromURI(URI.create("http://example.com/doc#/a"));
  JsonPointer child = new JsonPointerImpl(null, Arrays.asList("a", "b"));
  parent.isParent(child); // Throws NullPointerException at JsonPointerImpl.java:98
  ```
- **Fix:** Replace with `Objects.equals(child.getURIWithoutFragment(), this.getURIWithoutFragment())`.

---

### 4. `SocketAddressImpl` (`vertx-core/src/main/java/io/vertx/core/net/impl/SocketAddressImpl.java`)

#### 4.1 Missing `port < 0` check in `SocketAddressImpl(int port, String host)` (**Low**)
- **Location:** `SocketAddressImpl.java#L62-L65`
- **Root Cause:** Unlike `SocketAddressImpl(InetSocketAddress)` (line 45, which enforces `0 <= p <= 65535`), `SocketAddressImpl(int port, String host)` only checks `if (port > 65535)` and accepts negative ports.
- **Reproducer:**
  ```java
  new SocketAddressImpl(-42, "localhost").port(); // returns -42
  ```
- **Fix:** Use `Arguments.requireInRange(port, 0, 65535, "port p must be in range 0 <= p <= 65535");` (or check if negative ports are intentionally used internally as a sentinel — verify callers first).

---

## Methodology
All findings were discovered using **OpenJML 21.0.30 (`openjml --esc`)** with external `.jml` specification files kept outside the Maven source tree (zero impact on production code or builds), followed by standalone Java reproducers compiled directly against `vertx-core`.

<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">
<html>
<head>
  <meta http-equiv="Content-Type" content="text/html; charset=utf-8">
  <meta http-equiv="Content-Style-Type" content="text/css">
  <title></title>
  <meta name="Generator" content="Cocoa HTML Writer">
  <meta name="CocoaVersion" content="2775.2">
  <style type="text/css">
    p.p1 {margin: 0.0px 0.0px 0.0px 0.0px; font: 12.0px Times; -webkit-text-stroke: #000000}
    p.p2 {margin: 0.0px 0.0px 0.0px 0.0px; font: 12.0px Times; -webkit-text-stroke: #000000; min-height: 14.0px}
    span.s1 {font-kerning: none}
  </style>
</head>
<body>
<p class="p1"><span class="s1"># Formal Verification Audit of `vertx-core` with OpenJML 21.0.30</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">While running **OpenJML 21.0.30 (`openjml --esc`)** with external `.jml` specifications (zero modifications to `.java` source files) against pure-Java parsers and core value types in `eclipse-vertx/vert.x` (`vertx-core`, `master`), we audited **6 classes** and reproduced **11 edge-case bugs** across 4 of them.</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">---</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">## Summary of Audited Files</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">| File | Scope | Result |</span></p>
<p class="p1"><span class="s1">|---|---|---|</span></p>
<p class="p1"><span class="s1">| `io.vertx.core.net.impl.Rfc5234Parser` | RFC 5234 Appendix B.1 ABNF predicates | Clean (0 bugs) |</span></p>
<p class="p1"><span class="s1">| `io.vertx.core.http.impl.HttpParser` | RFC 9110 quoted-string, token, OWS, character predicates | Clean (0 bugs) |</span></p>
<p class="p1"><span class="s1">| `io.vertx.core.net.impl.UriParser` | RFC 3986 host / IPv4 / IPv6 / port parser | **4 bugs** (incl. uncaught `AssertionError` DoS) |</span></p>
<p class="p1"><span class="s1">| `io.vertx.core.net.impl.pkcs1.PrivateKeyParser` | ASN.1 DER / PKCS#1 / PKCS#8 / EC key &amp; OID parser | **4 bugs** (incl. negative DER length &amp; `int` overflow) |</span></p>
<p class="p1"><span class="s1">| `io.vertx.core.json.pointer.impl.JsonPointerImpl` | RFC 6901 JSON Pointer `tracedQuery` &amp; `isParent` | **2 bugs** (`IOOBE` &amp; `NPE`) |</span></p>
<p class="p1"><span class="s1">| `io.vertx.core.net.impl.SocketAddressImpl` | Socket address port validation | **1 bug** (missing `port &lt; 0` check) |</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">---</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">## Detailed Findings</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">### 1. `UriParser` (`vertx-core/src/main/java/io/vertx/core/net/impl/UriParser.java`)</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 1.1 Uncaught `AssertionError` DoS in `parseIPv6Address` (**High**)</span></p>
<p class="p1"><span class="s1">- **Location:** `UriParser.java#L184-L234`</span></p>
<p class="p1"><span class="s1">- **Root Cause:** The `while (true)` loop counting `h16:` groups after `::` (`count2`) has no upper bound. Any input with `&gt;= 8` groups after `::` exits with `count2 &gt;= 6` and hits `default: throw new AssertionError();` instead of returning `-1`.</span></p>
<p class="p1"><span class="s1">- **Impact:** Reachable directly from untrusted HTTP `Host` / `:authority` headers via `HostAndPortImpl.isValidAuthority(...)` and `HostAndPortImpl.parseAuthority(...)`.</span></p>
<p class="p1"><span class="s1">- **Reproducer:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>UriParser.parseHost("[::1:2:3:4:5:6:7:8]", 0, 19);</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>// Throws java.lang.AssertionError at UriParser.parseIPv6Address(UriParser.java:233)</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p1"><span class="s1">- **Fix:** Return `-1` in `default:` instead of `throw new AssertionError();` (or break/return `-1` once `count2 &gt; 6`).</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 1.2 Arbitrary garbage prefix before `::` accepted as valid IPv6 (**High**)</span></p>
<p class="p1"><span class="s1">- **Location:** `UriParser.java#L170-L182`</span></p>
<p class="p1"><span class="s1">- **Root Cause:** When `parseH16(s, from, a)` returns `-1` before `::`, the loop simply `break`s without verifying that `from == doubleColonIdx`. Parsing then jumps straight to `from = doubleColonIdx + 2`, silently ignoring unparsed non-hex characters before `::`.</span></p>
<p class="p1"><span class="s1">- **Reproducer:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>UriParser.parseIPLiteral("[g::1]", 0, 6);<span class="Apple-converted-space">          </span>// returns 6 (expected -1)</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>UriParser.parseIPLiteral("[not-ipv6::1]", 0, 13);<span class="Apple-converted-space">  </span>// returns 13 (expected -1)</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>UriParser.parseIPLiteral("[1:g::1]", 0, 8);<span class="Apple-converted-space">        </span>// returns 8 (expected -1)</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p1"><span class="s1">- **Fix:** Track the last valid cursor before `parseH16` returns `-1`; if `prevFrom != doubleColonIdx`, return `-1`.</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 1.3 Valid RFC 3986 IPv4-embedded IPv6 literals rejected &amp; `s.length()` used instead of `to` (**Medium–High**)</span></p>
<p class="p1"><span class="s1">- **Location:** `UriParser.java#L121-L139`</span></p>
<p class="p1"><span class="s1">- **Root Cause:** `parseIPv4Address(String s, int from, int to)` checks `if (from + 1 == s.length()) return -1;` (using `s.length()` instead of `to`) and `if (s.charAt(from) != ':') return -1;`. When `parseIPv6Address` delegates the trailing IPv4 portion inside `[...]` to `parseIPv4Address`, the next character is `']'` (not `':'`), causing valid RFC 3986 IPv4-mapped / NAT64 IPv6 literals to fail.</span></p>
<p class="p1"><span class="s1">- **Reproducer:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>UriParser.parseIPLiteral("[::1.2.3.4]", 0, 11); <span class="Apple-converted-space">          </span>// returns -1 (expected 11)</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>UriParser.parseIPLiteral("[::ffff:192.0.2.128]", 0, 20);<span class="Apple-converted-space">  </span>// returns -1 (expected 20)</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>UriParser.parseIPLiteral("[64:ff9b::192.0.2.33]", 0, 21); // returns -1 (expected 21)</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p1"><span class="s1">- **Fix:** Have `parseIPv4Address(s, from, to)` return `from` upon parsing 4 valid decimal octets (bounded by `to`, not `s.length()`), and let callers (`HostAndPortImpl` / `parseIPLiteral`) validate the delimiter (`:` or `]`).</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 1.4 Empty port after `:` parsed as port `0` (**Medium**)</span></p>
<p class="p1"><span class="s1">- **Location:** `UriParser.java#L395-L408`</span></p>
<p class="p1"><span class="s1">- **Root Cause:** When `pos` points to a trailing `':'` (`pos + 1 == s.length()`), `while (++pos &lt; s.length())` executes 0 times and returns `0`. As a result, `HostAndPortImpl.parseAuthority("example.com:", 80)` returns port `0` instead of rejecting or falling back to `schemePort`.</span></p>
<p class="p1"><span class="s1">- **Reproducer:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>UriParser.parseAndEvalPort("example.com:", 11); // returns 0</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>UriParser.parseAndEvalPort("[::1]:", 5);<span class="Apple-converted-space">        </span>// returns 0</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p1"><span class="s1">- **Fix:** Check `if (pos + 1 &gt;= s.length()) return -1;` (or handle empty port explicitly per RFC 3986 §3.2.3 by returning `schemePort` in `HostAndPortImpl.parseAuthority`).</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">---</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">### 2. `PrivateKeyParser` (`vertx-core/src/main/java/io/vertx/core/net/impl/pkcs1/PrivateKeyParser.java`)</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 2.1 Negative 4-byte DER length &amp; `pos + len` integer overflow (**High**)</span></p>
<p class="p1"><span class="s1">- **Location:** `PrivateKeyParser.java#L334-L394` (`DerParser.getLength` &amp; `DerParser.readBytes`)</span></p>
<p class="p1"><span class="s1">- **Root Cause:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>- `getLength()` allows `num == 4` bytes and converts `new BigInteger(1, bytes).intValue()`. Any 4-byte unsigned length with bit 31 set (`0x80000000`–`0xFFFFFFFF`) wraps to a **negative signed `int`**. It also fails to reject `num == 0` (`0x80`, BER indefinite length, illegal in DER).</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>- `readBytes(int len)` checks `if (pos + len &gt; in.length())`. When `len &lt; 0` (or when `len` is large positive and `pos + len` overflows `int`), the check is bypassed and `in.slice(pos, pos + len)` throws an uncaught `IllegalArgumentException` instead of `VertxException`.</span></p>
<p class="p1"><span class="s1">- **Reproducer (6-byte crafted DER payload):**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>byte[] bad = { 0x30, (byte) 0x84, (byte) 0x80, 0x00, 0x00, 0x01, 0x00 };</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>PrivateKeyParser.getRSAKeySpec(bad);</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>// Throws java.lang.IllegalArgumentException: maxCapacity : -2147483647 (expected: &gt;= 0)</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p1"><span class="s1">- **Fix:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>- In `getLength()`: reject `num == 0 || num &gt; 4` and reject `bigLen.bitLength() &gt; 31` with `VertxException`.</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>- In `readBytes(int len)`: check `if (len &lt; 0 || len &gt; in.length() - pos)` (subtraction avoids `int` overflow).</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 2.2 Off-by-one in `DerParser.readByte()` (**Medium**)</span></p>
<p class="p1"><span class="s1">- **Location:** `PrivateKeyParser.java#L327-L332`</span></p>
<p class="p1"><span class="s1">- **Root Cause:** `if (pos + 1 &gt;= in.length())` refuses to read the last byte of the buffer (`pos == in.length() - 1`), breaking any trailing zero-length TLV (e.g., DER `NULL` `05 00`) at the end of a sequence.</span></p>
<p class="p1"><span class="s1">- **Fix:** Change `if (pos + 1 &gt;= in.length())` to `if (pos &gt;= in.length())`.</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 2.3 `oidToString(byte[] oid)` corrupts 3+ byte VLQ OID arcs (**Medium–High**)</span></p>
<p class="p1"><span class="s1">- **Location:** `PrivateKeyParser.java#L60-L80`</span></p>
<p class="p1"><span class="s1">- **Root Cause:** For base-128 (VLQ) continuation bytes (`bValue &lt; 0`), `oidToString` only reads 2 bytes instead of looping while bit 7 (`0x80`) is set. Any OID arc `&gt;= 16384` (3+ bytes) is split and corrupted. (Also, for root arc `2`, `value / 40` yields `3` when `value &gt;= 120` instead of capping root at `2` per X.690 §8.19.4.)</span></p>
<p class="p1"><span class="s1">- **Reproducer:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>// OID_RSA_PUBLIC_KEY = 1.2.840.113549.1.1.1</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>byte[] rsaOid = { 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x01 };</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>// oidToString(rsaOid) returns "1.2.840.887.13.1.1.1" instead of "1.2.840.113549.1.1.1"</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p1"><span class="s1">- **Fix:** Loop `do { ... } while ((b &amp; 0x80) != 0);` accumulating `value = (value &lt;&lt; 7) | (b &amp; 0x7f)` with bounds checks, and compute `int root = Math.min(first / 40, 2);`.</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 2.4 `oidToString(byte[] oid)` crashes on empty OID (**Low–Medium**)</span></p>
<p class="p1"><span class="s1">- **Location:** `PrivateKeyParser.java#L62`</span></p>
<p class="p1"><span class="s1">- **Root Cause:** Unchecked `oid[0]` throws `ArrayIndexOutOfBoundsException` when `oid.length == 0` instead of `IllegalArgumentException("Invalid OID")`.</span></p>
<p class="p1"><span class="s1">- **Fix:** Add `if (oid == null || oid.length == 0) throw new IllegalArgumentException("Invalid OID");`.</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">---</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">### 3. `JsonPointerImpl` (`vertx-core/src/main/java/io/vertx/core/json/pointer/impl/JsonPointerImpl.java`)</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 3.1 `tracedQuery` throws `IndexOutOfBoundsException` on root pointer with `null` target (**Medium**)</span></p>
<p class="p1"><span class="s1">- **Location:** `JsonPointerImpl.java#L201-L210`</span></p>
<p class="p1"><span class="s1">- **Root Cause:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>if (isRootPointer() &amp;&amp; !iterator.isNull(objectToQuery))</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">    </span>list.add(objectToQuery);</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>else {</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">    </span>...</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">    </span>String lastKey = decodedTokens.get(decodedTokens.size() - 1); // size == 0 -&gt; get(-1)!</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>When `isRootPointer()` is `true` and `iterator.isNull(objectToQuery)` is `true`, execution enters `else` and indexes `decodedTokens.get(-1)`.</span></p>
<p class="p1"><span class="s1">- **Reproducer:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>JsonPointer.create().tracedQuery(null, JsonPointerIterator.JSON_ITERATOR);</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>// Throws java.lang.IndexOutOfBoundsException: Index -1 out of bounds for length 0</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p1"><span class="s1">- **Fix:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>if (isRootPointer()) {</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">    </span>if (!iterator.isNull(objectToQuery)) {</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">      </span>list.add(objectToQuery);</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">    </span>}</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>} else {</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">    </span>...</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>}</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 3.2 `isParent` throws `NullPointerException` when child URI is `null` (**Medium**)</span></p>
<p class="p1"><span class="s1">- **Location:** `JsonPointerImpl.java#L95-L99`</span></p>
<p class="p1"><span class="s1">- **Root Cause:** `(child.getURIWithoutFragment() == null &amp;&amp; this.getURIWithoutFragment() == null || child.getURIWithoutFragment().equals(this.getURIWithoutFragment()))` dereferences `child.getURIWithoutFragment()` when it is `null` and `this.getURIWithoutFragment()` is non-null.</span></p>
<p class="p1"><span class="s1">- **Reproducer:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>JsonPointer parent = JsonPointer.fromURI(URI.create("http://example.com/doc#/a"));</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>JsonPointer child = new JsonPointerImpl(null, Arrays.asList("a", "b"));</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>parent.isParent(child); // Throws NullPointerException at JsonPointerImpl.java:98</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p1"><span class="s1">- **Fix:** Replace with `Objects.equals(child.getURIWithoutFragment(), this.getURIWithoutFragment())`.</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">---</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">### 4. `SocketAddressImpl` (`vertx-core/src/main/java/io/vertx/core/net/impl/SocketAddressImpl.java`)</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">#### 4.1 Missing `port &lt; 0` check in `SocketAddressImpl(int port, String host)` (**Low**)</span></p>
<p class="p1"><span class="s1">- **Location:** `SocketAddressImpl.java#L62-L65`</span></p>
<p class="p1"><span class="s1">- **Root Cause:** Unlike `SocketAddressImpl(InetSocketAddress)` (line 45, which enforces `0 &lt;= p &lt;= 65535`), `SocketAddressImpl(int port, String host)` only checks `if (port &gt; 65535)` and accepts negative ports.</span></p>
<p class="p1"><span class="s1">- **Reproducer:**</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```java</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>new SocketAddressImpl(-42, "localhost").port(); // returns -42</span></p>
<p class="p1"><span class="s1"><span class="Apple-converted-space">  </span>```</span></p>
<p class="p1"><span class="s1">- **Fix:** Use `Arguments.requireInRange(port, 0, 65535, "port p must be in range 0 &lt;= p &lt;= 65535");` (or check if negative ports are intentionally used internally as a sentinel — verify callers first).</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">---</span></p>
<p class="p2"><span class="s1"></span><br></p>
<p class="p1"><span class="s1">## Methodology</span></p>
<p class="p1"><span class="s1">All findings were discovered using **OpenJML 21.0.30 (`openjml --esc`)** with external `.jml` specification files kept outside the Maven source tree (zero impact on production code or builds), followed by standalone Java reproducers compiled directly against `vertx-core`.</span></p>
</body>
</html>

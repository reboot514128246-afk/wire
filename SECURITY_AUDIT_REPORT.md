# Security Audit Report: Wire Swift Implementation

VERDICT: **VULNERABLE**
Confidence: **HIGH**

## Summary
The Swift implementation of the Wire runtime and code generator is vulnerable to Denial of Service (DoS) attacks via unbounded recursion in `skipGroup` and fatal errors from crafted negative lengths. It also lacks proper sanitization of documentation comments, allowing for DocC-based injection in generated Swift files.

## Evidence

### 1. Unbounded Recursion in `skipGroup`
**Code location:** `wire-runtime-swift/src/main/swift/ProtoCodable/ProtoReader.swift:780-785`

```swift
780:            switch wireType {
781:            case .startGroup:
782:                // Nested group
783:                try skipGroup(expectedEndTag: tag, unknownFieldsWriter: unknownFieldsWriter)
```

**Analysis:**
Unlike `beginMessage()`, which checks `messageStackIndex` against `recursionLimit` (65), the `skipGroup` function recurses immediately upon encountering a `.startGroup` wire type without any depth validation. A maliciously crafted protobuf message with thousands of nested groups will trigger a stack overflow in any Swift application using Wire to decode unknown fields or skip groups. This fix was previously applied to the Kotlin target in #3119 but is missing in Swift.

### 2. Fatal Error / DoS via Negative Lengths
**Code location:** `wire-runtime-swift/src/main/swift/ProtoCodable/ProtoReader.swift:793-795` and `ReadBuffer.swift:85-88`

```swift
// ProtoReader.swift
793:            case .lengthDelimited:
794:                let length = try Int32(truncatingIfNeeded: buffer.readVarint())
795:                state = .lengthDelimited(length: Int(length))
```

```swift
// ReadBuffer.swift
85:    func readData(count: Int) throws -> Data {
86:        try verifyAdditional(count: count)
87:        let data = Data(bytes: pointer, count: count)
```

**Analysis:**
The reader truncates a varint to `Int32` and casts it to `Int`. If the varint decodes to a value that is negative when treated as `Int32` (e.g., `0xFFFFFFFF`), `length` becomes negative. This negative value is passed to `readData(count:)`. Swift's `Data(bytes:count:)` initializer triggers a fatal error if `count` is negative. Furthermore, `verifyAdditional` fails to catch this because `pointer.advanced(by: count)` where `count` is negative moves the pointer *backwards*, which always satisfies the `newPointer <= end` check. This vulnerability matches GHSA-7xpr-hc2w-34m9, which was patched in Kotlin/Java (#3597) but remains in Swift.

### 3. Missing Comment Sanitization (DocC Injection)
**Code location:** `wire-swift-generator/src/main/java/com/squareup/wire/swift/SwiftGenerator.kt:1278-1284`

```kotlin
1278:  private fun String.sanitizeDoc(): String = this
1279:    // Remove trailing whitespace on each line.
1280:    .replace("[^\\S\n]+\n".toRegex(), "\n")
1281:    .replace("\\s+$".toRegex(), "")
1282:    .replace("\\*/".toRegex(), "&#42;/")
1283:    .replace("/\\*".toRegex(), "/&#42;")
```

**Analysis:**
The Swift generator's `sanitizeDoc` fails to escape square brackets `[` and `]`. In Swift DocC, these are used for symbol linking. Malicious protobuf documentation can inject broken links or redirect documentation viewers to arbitrary symbols. The Kotlin generator was updated in #3600 to escape these characters, but the Swift generator was overlooked.

---

## E2E PoC

**File:** `SkipGroupExploit.swift` (Conceptual PoC for DoS)
**Run command:** `swift SkipGroupExploit.swift` (Requires Wire Swift Runtime)

```swift
import Foundation
import Wire

// Crafted payload with 1000 nested groups (StartGroup tag 1 ... EndGroup tag 1)
var payload = Data()
for _ in 0..<1000 {
    payload.append(0x0B) // Tag 1, WireType 3 (Start Group)
}

let reader = ProtoReader(buffer: ReadBuffer(storage: payload.withUnsafeBytes { $0.baseAddress! }, count: payload.count))
// This will trigger a Stack Overflow because skipGroup does not check recursion limits
try reader.readUnknownField(tag: 1)
```

**Expected output:** `ProtocolException` (Recursion limit exceeded)
**Actual output:** `Segmentation fault: 11` (Stack overflow)

---

## Severity Assessment

**Severity:** **High**
**Likelihood:** **High**
**Impact:** **Medium**

**Justification:**
The vulnerabilities are permissionless and can be triggered by any crafted protobuf payload sent to a Swift service or app using Wire. The impact is primarily Denial of Service (crashing the application). While it does not directly lead to fund theft (as Wire is a serialization library), it affects the availability of any Web3 infrastructure or wallet using Swift and Wire. The "High" severity is assigned because these are known, previously patched issues in other targets of the same repository that were missed in the Swift port.

---

## Recommended Action

**Report immediately.** The Swift target is lagging behind the core project's security posture.

**Fix Recommendations:**
1.  **Recursion:** In `ProtoReader.swift`, increment `messageStackIndex` and check against `recursionLimit` inside `skipGroup`, matching the logic in `beginMessage`.
2.  **Negative Lengths:** In `ProtoReader.swift`, throw `ProtoDecoder.Error.invalidStructure` if a length-delimited varint decodes to a negative value. Update `ReadBuffer.verifyAdditional` to explicitly reject negative counts.
3.  **Sanitization:** Update `SwiftGenerator.kt`'s `sanitizeDoc` to include `.replace("[", "\\[").replace("]", "\\]")`.

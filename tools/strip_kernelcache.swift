import Foundation
import Compression

func r16(_ d: Data, _ off: Int) -> UInt16 { d.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: off, as: UInt16.self) } }
func r32(_ d: Data, _ off: Int) -> UInt32 { d.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: off, as: UInt32.self) } }
func r64(_ d: Data, _ off: Int) -> UInt64 { d.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: off, as: UInt64.self) } }
func w32(_ d: inout Data, _ off: Int, _ v: UInt32) { withUnsafeBytes(of: v) { d.replaceSubrange(off..<(off+4), with: $0) } }
func w64(_ d: inout Data, _ off: Int, _ v: UInt64) { withUnsafeBytes(of: v) { d.replaceSubrange(off..<(off+8), with: $0) } }
func cstr(_ d: Data, _ off: Int, _ maxLen: Int) -> String {
    if off < 0 || off >= d.count { return "" }
    let end = min(d.count, off + maxLen)
    let sub = d.subdata(in: off..<end).prefix { $0 != 0 }
    return String(bytes: sub, encoding: .utf8) ?? ""
}

let args = CommandLine.arguments
guard args.count >= 4 else { fputs("usage: strip input output report.json\n", stderr); exit(2) }
let input = URL(fileURLWithPath: args[1])
let output = URL(fileURLWithPath: args[2])
let reportURL = URL(fileURLWithPath: args[3])
let raw = try Data(contentsOf: input)

var off = 0
if let r = raw.prefix(min(raw.count, 4096)).range(of: Data("bvx".utf8)) { off = r.lowerBound }
let cap = 512 * 1024 * 1024
let decBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
defer { decBuf.deallocate() }
let n: Int = raw.withUnsafeBytes { ptr in
    guard let base = ptr.bindMemory(to: UInt8.self).baseAddress else { return 0 }
    return compression_decode_buffer(decBuf, cap, base.advanced(by: off), raw.count - off, nil, COMPRESSION_LZFSE)
}
guard n > 0 else { fputs("LZFSE decode failed\n", stderr); exit(1) }
let kc = Data(bytes: decBuf, count: n)

guard r32(kc, 0) == 0xfeedfacf else { fputs("bad top magic\n", stderr); exit(1) }
let topNcmds = Int(r32(kc, 16))
let topSizeofcmds = Int(r32(kc, 20))
var kernOff = 0
var kernVmaddr: UInt64 = 0
var p = 32
let topEnd = min(kc.count, 32 + topSizeofcmds)
for _ in 0..<topNcmds {
    if p + 8 > topEnd { break }
    let cmd = r32(kc, p); let cmdsize = Int(r32(kc, p + 4))
    if cmdsize < 8 || p + cmdsize > topEnd { break }
    if cmd == 0x80000035 && cmdsize >= 32 {
        let idoff = Int(r32(kc, p + 24))
        let id = cstr(kc, p + idoff, cmdsize - idoff)
        if id == "com.apple.kernel" {
            kernVmaddr = r64(kc, p + 8)
            kernOff = Int(r64(kc, p + 16))
            break
        }
    }
    p += cmdsize
}
guard kernOff > 0 && kernVmaddr != 0 else { fputs("com.apple.kernel not found\n", stderr); exit(1) }
guard r32(kc, kernOff) == 0xfeedfacf else { fputs("bad kernel magic\n", stderr); exit(1) }
let kNcmds = Int(r32(kc, kernOff + 16))
let kSizeofcmds = Int(r32(kc, kernOff + 20))
let kHeaderSize = 32 + kSizeofcmds
var teVmaddr: UInt64 = 0, teSize: UInt64 = 0, teFileoff: UInt64 = 0
var uuidHex = ""
var q = kernOff + 32
let kEnd = min(kc.count, kernOff + 32 + kSizeofcmds)
for _ in 0..<kNcmds {
    if q + 8 > kEnd { break }
    let cmd = r32(kc, q); let cmdsize = Int(r32(kc, q + 4))
    if cmdsize < 8 || q + cmdsize > kEnd { break }
    if cmd == 0x19 && cmdsize >= 72 {
        let seg = cstr(kc, q + 8, 16)
        if seg == "__TEXT_EXEC" {
            teVmaddr = r64(kc, q + 24)
            teSize = r64(kc, q + 32)
            teFileoff = r64(kc, q + 40)
        }
    } else if cmd == 0x1b && cmdsize >= 24 {
        uuidHex = kc.subdata(in: (q + 8)..<(q + 24)).map { String(format: "%02X", $0) }.joined()
    }
    q += cmdsize
}
guard teVmaddr != 0 && teSize > 0 && teFileoff != 0 else { fputs("kernel __TEXT_EXEC missing\n", stderr); exit(1) }
guard teFileoff + teSize <= UInt64(kc.count) else { fputs("__TEXT_EXEC out of range\n", stderr); exit(1) }

var verData = Data()
if let r = kc.range(of: Data("Darwin Kernel Version".utf8)) {
    let start = r.lowerBound
    let tail = kc.subdata(in: start..<min(kc.count, start + 512))
    if let zero = tail.firstIndex(of: 0) {
        verData = tail.subdata(in: 0..<(zero + 1))
    } else {
        verData = tail
    }
}

let yOff = 0x1000
let verOff = 0x2800
let xOff = 0x4000
let name = Array("com.apple.kernel".utf8) + [0]
let entryCmdSize = ((32 + name.count) + 7) & ~7
let segCmdSize = 72
let headerCmdsSize = segCmdSize + entryCmdSize

var out = Data(repeating: 0, count: xOff)
// top-level Mach-O header
let topHeader = kc.subdata(in: 0..<32)
out.replaceSubrange(0..<32, with: topHeader)
w32(&out, 16, 2)
w32(&out, 20, UInt32(headerCmdsSize))
// LC_SEGMENT_64 __TEXT_EXEC
var lcOff = 32
w32(&out, lcOff, 0x19)
w32(&out, lcOff + 4, UInt32(segCmdSize))
out.replaceSubrange((lcOff + 8)..<(lcOff + 24), with: Data("__TEXT_EXEC".utf8) + Data(count: 5))
w64(&out, lcOff + 24, teVmaddr)
w64(&out, lcOff + 32, teSize)
w64(&out, lcOff + 40, UInt64(xOff))
w64(&out, lcOff + 48, teSize)
w32(&out, lcOff + 56, 5)
w32(&out, lcOff + 60, 5)
w32(&out, lcOff + 64, 0)
w32(&out, lcOff + 68, 0)
lcOff += segCmdSize
// LC_FILESET_ENTRY com.apple.kernel
w32(&out, lcOff, 0x80000035)
w32(&out, lcOff + 4, UInt32(entryCmdSize))
w64(&out, lcOff + 8, kernVmaddr)
w64(&out, lcOff + 16, UInt64(yOff))
w32(&out, lcOff + 24, 32)
w32(&out, lcOff + 28, 0)
out.replaceSubrange((lcOff + 32)..<(lcOff + 32 + name.count), with: Data(name))

// kernel Mach-O header + load commands (includes UUID)
guard yOff + kHeaderSize <= out.count else { fputs("header space too small\n", stderr); exit(1) }
out.replaceSubrange(yOff..<(yOff + kHeaderSize), with: kc.subdata(in: kernOff..<(kernOff + kHeaderSize)))
if !verData.isEmpty && verOff + verData.count <= xOff {
    out.replaceSubrange(verOff..<(verOff + verData.count), with: verData)
}
let teBytes = kc.subdata(in: Int(teFileoff)..<Int(teFileoff + teSize))
out.append(teBytes)

let compCap = out.count + 65536
let compBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: compCap)
defer { compBuf.deallocate() }
let compN: Int = out.withUnsafeBytes { ptr in
    guard let base = ptr.bindMemory(to: UInt8.self).baseAddress else { return 0 }
    return compression_encode_buffer(compBuf, compCap, base, out.count, nil, COMPRESSION_LZFSE)
}
guard compN > 0 else { fputs("LZFSE encode failed\n", stderr); exit(1) }
var final = Data(repeating: 0, count: 64)
final.append(Data(bytes: compBuf, count: compN))
try final.write(to: output)

let report: [String: Any] = [
    "input_bytes": raw.count,
    "decompressed_bytes": n,
    "stripped_raw_bytes": out.count,
    "stripped_compressed_bytes": final.count,
    "kern_fileoff": String(format: "0x%llx", kernOff),
    "kern_vmaddr": String(format: "0x%llx", kernVmaddr),
    "te_vmaddr": String(format: "0x%llx", teVmaddr),
    "te_size": String(format: "0x%llx", teSize),
    "te_source_fileoff": String(format: "0x%llx", teFileoff),
    "uuid": uuidHex,
    "version_string_bytes": verData.count
]
let rd = try JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys])
try rd.write(to: reportURL)
print(String(data: rd, encoding: .utf8) ?? "{}")

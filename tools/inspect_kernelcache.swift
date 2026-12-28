import Foundation
import Compression

func r16(_ d: Data, _ off: Int) -> UInt16 {
    return d.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: off, as: UInt16.self) }
}
func r32(_ d: Data, _ off: Int) -> UInt32 {
    return d.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: off, as: UInt32.self) }
}
func r64(_ d: Data, _ off: Int) -> UInt64 {
    return d.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: off, as: UInt64.self) }
}
func cstr(_ d: Data, _ off: Int, _ maxLen: Int) -> String {
    if off < 0 || off >= d.count { return "" }
    let end = min(d.count, off + maxLen)
    let sub = d.subdata(in: off..<end)
    let bytes = sub.prefix { $0 != 0 }
    return String(bytes: bytes, encoding: .utf8) ?? ""
}

let args = CommandLine.arguments
guard args.count >= 3 else { fputs("usage: inspect input out.json\n", stderr); exit(2) }
let input = URL(fileURLWithPath: args[1])
let output = URL(fileURLWithPath: args[2])
let raw = try Data(contentsOf: input)

var off = 0
if raw.count >= 4 {
    let scope = raw.prefix(min(raw.count, 4096))
    if let r = scope.range(of: Data("bvx".utf8)) { off = r.lowerBound }
}
let cap = 512 * 1024 * 1024
let dst = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
defer { dst.deallocate() }
let n: Int = raw.withUnsafeBytes { ptr in
    guard let base = ptr.bindMemory(to: UInt8.self).baseAddress else { return 0 }
    return compression_decode_buffer(dst, cap, base.advanced(by: off), raw.count - off, nil, COMPRESSION_LZFSE)
}
guard n > 0 else { fputs("LZFSE decode failed\n", stderr); exit(1) }
let kc = Data(bytes: dst, count: n)

var report: [String: Any] = ["input_bytes": raw.count, "decompressed_bytes": n, "lzfse_offset": off]
func parseHeader(name: String, base: Int) -> [String: Any] {
    var out: [String: Any] = ["name": name, "base": base]
    guard base + 32 <= kc.count, r32(kc, base) == 0xfeedfacf else {
        out["error"] = "not MH_MAGIC_64"
        return out
    }
    let ncmds = Int(r32(kc, base + 16))
    let sizeofcmds = Int(r32(kc, base + 20))
    out["ncmds"] = ncmds
    out["sizeofcmds"] = sizeofcmds
    var segs: [[String: Any]] = []
    var entries: [[String: Any]] = []
    var uuid = ""
    var p = base + 32
    let end = min(kc.count, p + sizeofcmds)
    for _ in 0..<ncmds {
        if p + 8 > end { break }
        let cmd = r32(kc, p)
        let cmdsize = Int(r32(kc, p + 4))
        if cmdsize < 8 || p + cmdsize > end { break }
        if cmd == 0x19 && cmdsize >= 72 {
            let name = cstr(kc, p + 8, 16)
            let vmaddr = r64(kc, p + 24)
            let vmsize = r64(kc, p + 32)
            let fileoff = r64(kc, p + 40)
            let filesize = r64(kc, p + 48)
            segs.append(["seg": name, "vmaddr": String(format: "0x%llx", vmaddr),
                         "vmsize": String(format: "0x%llx", vmsize),
                         "fileoff": String(format: "0x%llx", fileoff),
                         "filesize": String(format: "0x%llx", filesize)])
        } else if cmd == 0x80000035 && cmdsize >= 32 {
            let vmaddr = r64(kc, p + 8)
            let fileoff = r64(kc, p + 16)
            let idoff = Int(r32(kc, p + 24))
            let id = cstr(kc, p + idoff, cmdsize - idoff)
            entries.append(["id": id, "vmaddr": String(format: "0x%llx", vmaddr),
                            "fileoff": String(format: "0x%llx", fileoff)])
        } else if cmd == 0x1b && cmdsize >= 24 {
            let u = kc.subdata(in: (p + 8)..<(p + 24))
            uuid = u.map { String(format: "%02X", $0) }.joined()
        }
        p += cmdsize
    }
    out["segments"] = segs
    out["fileset_entries"] = entries
    out["uuid"] = uuid
    return out
}

report["top"] = parseHeader(name: "top", base: 0)

if let top = report["top"] as? [String: Any],
   let entries = top["fileset_entries"] as? [[String: Any]],
   let kern = entries.first(where: { ($0["id"] as? String) == "com.apple.kernel" }) {
    let s = kern["fileoff"] as? String ?? "0x0"
    let koff = Int(s.replacingOccurrences(of: "0x", with: ""), radix: 16) ?? 0
    report["kernel"] = parseHeader(name: "com.apple.kernel", base: koff)
}
for needle in ["Darwin Kernel Version", "XNU", "RELEASE_ARM64"] {
    if let r = kc.range(of: Data(needle.utf8)) {
        report["string_\(needle)"] = r.lowerBound
    }
}
let data = try JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys])
try data.write(to: output)
print(String(data: data, encoding: .utf8) ?? "{}")

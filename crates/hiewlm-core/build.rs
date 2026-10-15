//! Compress the built-in rule tables at build time.
//!
//! The tables are indicator strings a malware-analysis tool must carry — API
//! names, packer markers, PowerShell download-cradle tokens. Embedded as
//! plaintext they sit contiguously in `.rdata`, and antivirus heuristics flag
//! the cluster as if the tool were the threat it detects. Shipping them
//! deflated (and inflating at load) keeps the data without advertising it in
//! cleartext — the same reason AV engines compress their own signature sets.

use std::io::Write;

fn main() {
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    for name in ["apis", "packers", "indicators", "documents", "needles"] {
        let src = format!("data/{name}.txt");
        println!("cargo:rerun-if-changed={src}");
        let text = std::fs::read(&src).unwrap_or_else(|e| panic!("read {src}: {e}"));
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(&text).expect("deflate");
        let comp = enc.finish().expect("finish");
        std::fs::write(format!("{out}/{name}.deflate"), comp).expect("write");
    }
}

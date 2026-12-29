//! The verifier library makes no network calls and does no I/O (plan Section 4.3): its sources use no file, network,
//! process, environment or clock API. `deny.toml` bans HTTP, TLS and socket crates from the dependency graph.
use std::path::PathBuf;

/// @req INK-INV-01 INK-FR-20
#[test]
fn library_sources_use_no_io_network_process_environment_or_clock_api() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden = [
        "std::fs",
        "std::net",
        "std::process",
        "std::env",
        "SystemTime",
        "Instant::now",
        "std::io::stdin",
        "TcpStream",
        "unsafe {",
        "unsafe fn",
        "unsafe impl",
    ];
    let mut checked = 0;
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for word in forbidden {
            assert!(!text.contains(word), "{} uses {word}", path.display());
        }
        checked += 1;
    }
    assert!(checked >= 10);
    let deny = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../deny.toml")).unwrap();
    for banned in ["reqwest", "hyper", "rustls", "socket2", "tokio"] {
        assert!(deny.contains(&format!("{{ crate = \"{banned}\" }}")), "deny.toml does not ban {banned}");
    }
}

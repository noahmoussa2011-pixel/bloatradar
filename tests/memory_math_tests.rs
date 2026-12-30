use bloatradar::model::MemoryMetricKind;
use bloatradar::platform::linux::parse_smaps_rollup;

#[test]
fn parses_valid_smaps_rollup_with_exact_math() {
    let fixture = "\
55b4c2e00000-7ffc12345000 ---p 00000000 00:00 0 [rollup]
Rss:              256000 kB
Pss:              140500 kB
Pss_Dirty:        100000 kB
Shared_Clean:      80000 kB
Shared_Dirty:      40000 kB
Private_Clean:     36000 kB
Private_Dirty:     90000 kB
Referenced:       210000 kB
Anonymous:        120000 kB
Swap:              12000 kB
SwapPss:            4096 kB
";
    let stats = parse_smaps_rollup(fixture).expect("should parse valid smaps_rollup");
    assert_eq!(stats.metric, MemoryMetricKind::Pss);
    assert_eq!(stats.physical_bytes, 140_500 * 1024);
    assert_eq!(stats.unique_bytes, (36_000 + 90_000) * 1024);
    assert_eq!(stats.rss_bytes, 256_000 * 1024);
    assert_eq!(stats.swap_bytes, 4_096 * 1024);
}

#[test]
fn returns_none_for_empty_or_malformed_smaps_rollup() {
    assert!(parse_smaps_rollup("").is_none());
    assert!(parse_smaps_rollup("not valid kernel output\nRss: 123 kB\n").is_none());
    assert!(parse_smaps_rollup("Pss: notanumber kB\n").is_none());
}

#[test]
fn falls_back_rss_to_pss_if_rss_line_missing() {
    let fixture = "Pss: 10240 kB\nPrivate_Dirty: 8192 kB\n";
    let stats = parse_smaps_rollup(fixture).expect("should parse minimal smaps_rollup");
    assert_eq!(stats.physical_bytes, 10_240 * 1024);
    assert_eq!(stats.rss_bytes, 10_240 * 1024);
    assert_eq!(stats.unique_bytes, 8_192 * 1024);
    assert_eq!(stats.swap_bytes, 0);
}

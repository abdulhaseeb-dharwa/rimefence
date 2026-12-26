use super::*;

const SAMPLE: &str = include_str!("../tests/fixtures/sample.jsonl");

#[test]
fn sample_decodes_with_no_loss() {
    for (i, line) in SAMPLE.lines().enumerate() {
        let lost = lost_field(line).expect("decodes");
        assert_eq!(lost, None, "line {} lost a field", i + 1);
    }
}

#[test]
fn reads_every_line_and_skips_blanks() {
    let text = format!("{SAMPLE}\n\n");
    let events = read_all(text.as_bytes()).expect("read");
    assert_eq!(events.len(), SAMPLE.lines().count());
}

#[test]
fn bad_line_reports_its_number() {
    let text = format!("{}\nnot json\n", SAMPLE.lines().next().expect("first"));
    let err = read_all(text.as_bytes()).expect_err("second line is bad");
    assert!(err.to_string().starts_with("line 2:"));
}

#[test]
fn write_then_read_round_trips() {
    let events = read_all(SAMPLE.as_bytes()).expect("read");
    let mut buf = Vec::new();
    for ev in &events {
        write_one(&mut buf, ev).expect("write");
    }
    assert_eq!(read_all(buf.as_slice()).expect("reread"), events);
}

#[test]
fn loss_is_detected() {
    let line = r#"{"process_exec":{"process":{"binary":"/x","no_such_field":1}}}"#;
    let lost = lost_field(line);
    assert!(lost.is_err() || lost.expect("ok").is_some());
}

#[test]
fn times_compare_without_trailing_zeros() {
    assert_eq!(
        trim_time("2026-12-26T10:00:00.120Z"),
        "2026-12-26T10:00:00.12Z"
    );
    assert_eq!(
        trim_time("2026-12-26T10:00:00.000Z"),
        "2026-12-26T10:00:00Z"
    );
    assert_eq!(
        trim_time("2026-12-26T10:00:00+00:00"),
        "2026-12-26T10:00:00Z"
    );
}

use crate::*;

#[test]
fn subc_arg_parsing() {
    let _kdf_slot = crate::test_support::kdf();
    let ok = parse_subc_arg(vec![
        OsString::from("--subc"),
        OsString::from("/tmp/c.json"),
    ]);
    assert_eq!(ok.unwrap(), PathBuf::from("/tmp/c.json"));
    let eq = parse_subc_arg(vec![OsString::from("--subc=/tmp/d.json")]);
    assert_eq!(eq.unwrap(), PathBuf::from("/tmp/d.json"));
    assert!(parse_subc_arg(vec![OsString::from("--other")]).is_err());
    assert!(parse_subc_arg(vec![]).is_err());
}

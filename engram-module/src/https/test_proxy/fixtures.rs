//! Certificates for the proxy tests only. The server's certificate is for the DNS name
//! `backup.example`, which no name server knows. The authority is passed through
//! `SSL_CERT_FILE`.

pub(super) const CA_DER: &str = concat!(
    "MIIBfDCCASOgAwIBAgIBATAKBggqhkjOPQQDAjAlMSMwIQYDVQQDDBpFbmdyYW0g",
    "UHJveHkgVGVzdHMgT25seSBDQTAgFw0wMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAw",
    "MDAwMFowJTEjMCEGA1UEAwwaRW5ncmFtIFByb3h5IFRlc3RzIE9ubHkgQ0EwWTAT",
    "BgcqhkjOPQIBBggqhkjOPQMBBwNCAAT8z4/liokUvs16W+R50t+Tku8H3jgBrdHg",
    "V8xNU/QLkjiwoPMG6zyqp72X3zYHJf32etS5qLa8pywIOpZ+Uq6po0IwQDAPBgNV",
    "HRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUptDU71n7nUWP",
    "xgNjeVBY7ZwbAzswCgYIKoZIzj0EAwIDRwAwRAIgG/BtK60gurs17BaHrGgLqAZO",
    "qfckFutYHZBQvFllWBQCIFcNkePl8V1WPb+vBuVl8LsEepAPvbAIY/rl5PvY19dB",
);

pub(super) const SERVER_DER: &str = concat!(
    "MIIBoDCCAUagAwIBAgIBAjAKBggqhkjOPQQDAjAlMSMwIQYDVQQDDBpFbmdyYW0g",
    "UHJveHkgVGVzdHMgT25seSBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTAwMDEwMTAw",
    "MDAwMFowGTEXMBUGA1UEAwwOYmFja3VwLmV4YW1wbGUwWTATBgcqhkjOPQIBBggq",
    "hkjOPQMBBwNCAAT7g7VrTRdlYkbco85AyycRPPkYmaYFl5e9VfOGDiZl9O9NEUaH",
    "ZGvrAwq0WMwayiUL2x8ucpexxPmb5Xac2jIVo3EwbzAMBgNVHRMBAf8EAjAAMA4G",
    "A1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAZBgNVHREEEjAQgg5i",
    "YWNrdXAuZXhhbXBsZTAfBgNVHSMEGDAWgBSm0NTvWfudRY/GA2N5UFjtnBsDOzAK",
    "BggqhkjOPQQDAgNIADBFAiAUs5KlM2M/MXDWpngf0ODcsbmNTkzxj4tmuRDiQzFv",
    "bgIhAPOt7c3Z/mQ2E0mQhdjdGkM/P342qgmIPU/pA/L4aCjx",
);

// Published test key: never use this key or certificates outside these tests.
pub(super) const SERVER_KEY: &str = concat!(
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgrXRhLozNce80QIqY",
    "wtFgmHETmw4OoYpPf+cvolKZR52hRANCAAT7g7VrTRdlYkbco85AyycRPPkYmaYF",
    "l5e9VfOGDiZl9O9NEUaHZGvrAwq0WMwayiUL2x8ucpexxPmb5Xac2jIV",
);

//! What every client for a server on the internet shares: which certificates it
//! accepts, which proxy it takes, and how it names a fault of either or of this
//! computer's clock.

use std::error::Error;

use cortexkit_tls::{proxy, Fault};
use rustls::{crypto::aws_lc_rs, ClientConfig};

pub(crate) const CERTIFICATE_UNVERIFIED_CODE: &str = "cloud_certificate_unverified";
pub(crate) const CERTIFICATE_UNVERIFIED_MESSAGE: &str =
    "Backup and Restore can't verify the server's certificate. A company network or an antivirus \
     program may be inspecting the connection.";

pub(crate) fn certificate_refusal() -> (String, String) {
    (
        CERTIFICATE_UNVERIFIED_CODE.into(),
        CERTIFICATE_UNVERIFIED_MESSAGE.into(),
    )
}

pub(crate) fn client_config() -> ClientConfig {
    let mut config = cortexkit_tls::client_config(aws_lc_rs::default_provider().into())
        .expect("AWS-LC and the built-in roots must support TLS");
    // Reqwest normally sets the TLS application protocol (ALPN) itself, but
    // takes preconfigured TLS as-is. Its HTTP/2 feature is not enabled here.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// The proxy for a client that talks to the internet: the one from the variables,
/// else the one from this computer's network settings. It's asked for each new
/// connection, so a client that is already running follows a change of the
/// settings. This computer and private addresses always go direct. A proxy that
/// fails is never gone around.
///
/// Clients for this computer, such as those for the daemon or the hub, don't take it.
pub(crate) fn proxy() -> reqwest::Proxy {
    reqwest::Proxy::custom(|url| proxy_for(url).map(|proxy| proxy.url()))
}

/// Where every client for a server on the internet starts. The blocking one for
/// ordinary requests has a builder of another type (`cloud::http`).
pub(crate) fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_preconfigured_tls(client_config())
        .proxy(proxy())
}

pub(crate) fn proxy_for(url: &reqwest::Url) -> Option<proxy::Proxy> {
    proxy::for_target(url.scheme(), url.host_str()?, url.port_or_known_default()?)
}

/// What on this computer kept a request from the cloud's service: its proxy, or its
/// clock, by which every signed sign-in is refused as too old or too new, and with a
/// clock that is off by months the server's certificate as well.
///
/// The retries and the schedule treat it like any other unreachable cloud, because
/// it passes by itself when somebody changes the network or sets the clock. So it
/// isn't a kind of error of its own there. The text of the failure carries it
/// (`mark`), and only where people read the failure do its code and words take over
/// (`name_local_fault`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalFault {
    Unreachable,
    Refused,
    SignIn,
    /// Only after the cloud's answer proved it.
    Clock,
    /// By this computer's clock the server's certificate has expired or isn't valid
    /// yet. The clock is the likely reason, but the certificate itself can be too old.
    CertificateDate,
}

#[derive(Debug, thiserror::Error)]
#[error("the proxy could not be reached")]
pub(crate) struct ProxyUnavailable(#[source] pub(crate) std::io::Error);

impl LocalFault {
    const ALL: [Self; 5] = [
        Self::Unreachable,
        Self::Refused,
        Self::SignIn,
        Self::Clock,
        Self::CertificateDate,
    ];

    /// The fault behind a request that failed without an answer from the server.
    pub(crate) fn of(error: &(dyn Error + 'static)) -> Option<Self> {
        let mut cause = Some(error);
        while let Some(error) = cause {
            if error.is::<ProxyUnavailable>() {
                return Some(Self::Unreachable);
            }
            cause = error.source();
        }
        match cortexkit_tls::fault(error) {
            Fault::ProxyUnreachable => Some(Self::Unreachable),
            Fault::ProxyRefused => Some(Self::Refused),
            Fault::ProxyWantsSignIn => Some(Self::SignIn),
            Fault::Expired => Some(Self::CertificateDate),
            _ => None,
        }
    }

    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Unreachable => "cloud_proxy_unreachable",
            Self::Refused => "cloud_proxy_refused",
            Self::SignIn => "cloud_proxy_sign_in",
            Self::Clock => "clock_wrong",
            Self::CertificateDate => "cloud_certificate_date",
        }
    }

    /// Use the fault observed at the transport, not a marker in refusal text.
    /// The reply does not need to identify the host.
    pub(crate) fn tls_cause(self) -> Option<cortexkit_causes::Cause> {
        let fault = match self {
            Self::Unreachable => Fault::ProxyUnreachable,
            Self::Refused => Fault::ProxyRefused,
            Self::SignIn => Fault::ProxyWantsSignIn,
            Self::CertificateDate => Fault::Expired,
            Self::Clock => return None,
        };
        Some(fault.cause(None))
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Unreachable => {
                "Backup and Restore can't reach the proxy that's set on this computer."
            }
            Self::Refused => {
                "The proxy that's set on this computer doesn't let Backup and Restore reach the \
                 backup service."
            }
            Self::SignIn => {
                "The proxy that's set on this computer wants a sign-in that Backup and Restore \
                 doesn't have."
            }
            Self::Clock => {
                "This computer's clock is wrong, so Backup and Restore can't use the cloud. Turn on \
                 automatic date and time."
            }
            Self::CertificateDate => {
                "This computer's clock may be wrong. By its date, the certificate of the backup \
                 service isn't valid. Turn on automatic date and time."
            }
        }
    }

    pub(crate) fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|fault| fault.code() == code)
    }

    /// The text of a failure with this fault in it.
    pub(crate) fn mark(self, detail: &str) -> String {
        format!("[{}] {detail}", self.code())
    }

    /// The fault that `mark` put into a text, also when other texts were put around it.
    pub(crate) fn marked_in(detail: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|fault| detail.contains(&format!("[{}]", fault.code())))
    }

    /// Log what a failed request ran into. The address of a proxy has neither the name
    /// nor the password.
    pub(crate) fn log(self, target: Option<&reqwest::Url>) {
        static LIMIT: engram_store::LogLimit = engram_store::LogLimit::new();
        if !LIMIT.allow() {
            return;
        }
        if self == Self::CertificateDate {
            tracing::warn!(
                code = self.code(),
                "the server's certificate isn't valid by the date of this computer's clock"
            );
        } else {
            let proxy = target.and_then(proxy_for);
            tracing::warn!(
                code = self.code(),
                detail = proxy.map(|proxy| proxy.address().to_string()),
                "a request did not get past the proxy that is set on this computer"
            );
        }
    }
}

/// This computer's fault behind a refusal, if the refusal says no more than that the
/// cloud couldn't be reached. Others keep their code, because it says what to do next:
/// a deletion that is in the cloud but not yet here stays that, whatever kept this
/// computer from reading it back.
pub(crate) fn local_fault_behind(code: &str, detail: &str) -> Option<LocalFault> {
    let is_unreachable = matches!(
        code.strip_prefix("publish_").unwrap_or(code),
        "cloud_unreachable"
            | "cloud_read_error"
            | "cloud_health_failed"
            | "cloud_sync_failed"
            | "cloud_credential_failed"
            | "cloud_head_read_failed"
            | "cloud_wrapper_failed"
            | "cloud_genesis_failed"
            | "cloud_publish_failed"
            | "restore_pin_failed"
            | "gateway_refused"
    ) || matches!(
        code,
        engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE | engram_store::TRANSIENT_DEDUP_READ_CODE
    );
    is_unreachable
        .then(|| LocalFault::marked_in(detail))
        .flatten()
}

/// A failure as people should read it. Only for what leaves the module or is shown:
/// the code that comes in decides about retries and the schedule, the one that comes
/// out doesn't.
pub(crate) fn name_local_fault((code, detail): (String, String)) -> (String, String) {
    match local_fault_behind(&code, &detail) {
        Some(fault) => (fault.code().into(), fault.message().into()),
        None => (code, detail),
    }
}

/// The same for a log line that has only the code. It's all that a public report keeps.
pub(crate) fn logged_code<'a>(code: &'a str, detail: &str) -> &'a str {
    local_fault_behind(code, detail).map_or(code, |fault| fault.code())
}

/// A sentence of our own for a failed read of the cloud. It leaves out the error, but
/// not that this computer's proxy or clock was the reason.
pub(crate) fn read_failure(error: &impl std::fmt::Debug, sentence: &str) -> String {
    match LocalFault::marked_in(&format!("{error:?}")) {
        Some(fault) => fault.mark(sentence),
        None => sentence.into(),
    }
}

#[cfg(test)]
pub(crate) mod test_proxy;
#[cfg(test)]
mod tests;

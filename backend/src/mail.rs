//! Outgoing e-mail (one-time codes for MFA and self-registration) over plain SMTP.
//!
//! The lab and the demo stands send to a local SMTP catcher (Mailpit): nothing leaves the
//! host and the messages are visible in its web UI. A production deployment points the same
//! settings at an external SMTP relay with TLS; no code change is needed:
//!   IFMS_SMTP_HOST, IFMS_SMTP_PORT, IFMS_SMTP_TLS (none | starttls | tls),
//!   IFMS_SMTP_USERNAME, IFMS_SMTP_PASSWORD, IFMS_MAIL_FROM.
//! Without IFMS_SMTP_HOST mail is disabled: enabling MFA and self-registration are refused
//! (fail closed) instead of silently skipping the second factor.

use crate::security::Secret;
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

pub type SendFuture<'a> = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;

/// Sends a plain-text message. Implemented by [`SmtpMailer`] and, for tests,
/// [`RecordingMailer`].
pub trait Mailer: Send + Sync + 'static {
    fn send<'a>(&'a self, to: &'a str, subject: &'a str, body: String) -> SendFuture<'a>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpTls {
    /// Plain SMTP: only for a catcher on the internal Docker network.
    None,
    StartTls,
    /// Implicit TLS (SMTPS, usually port 465).
    Tls,
}

#[derive(Debug, Clone)]
pub struct MailConfig {
    pub host: String,
    pub port: u16,
    pub tls: SmtpTls,
    pub username: Option<String>,
    pub password: Option<Secret<String>>,
    pub from: String,
}

impl MailConfig {
    /// `Ok(None)` when IFMS_SMTP_HOST is not set (mail disabled).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<Self>> {
        let Some(host) = lookup("IFMS_SMTP_HOST").filter(|v| !v.trim().is_empty()) else {
            return Ok(None);
        };
        let tls = match lookup("IFMS_SMTP_TLS").as_deref().unwrap_or("starttls") {
            "none" => SmtpTls::None,
            "starttls" => SmtpTls::StartTls,
            "tls" => SmtpTls::Tls,
            other => anyhow::bail!("IFMS_SMTP_TLS must be none, starttls or tls (got {other:?})"),
        };
        let default_port = match tls {
            SmtpTls::None => 25,
            SmtpTls::StartTls => 587,
            SmtpTls::Tls => 465,
        };
        let port = match lookup("IFMS_SMTP_PORT") {
            Some(p) => p
                .parse()
                .map_err(|_| anyhow::anyhow!("IFMS_SMTP_PORT is invalid"))?,
            None => default_port,
        };
        let from = lookup("IFMS_MAIL_FROM")
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("IFMS_MAIL_FROM is not set"))?;
        from.parse::<Mailbox>()
            .map_err(|e| anyhow::anyhow!("IFMS_MAIL_FROM is invalid: {e}"))?;
        Ok(Some(Self {
            host,
            port,
            tls,
            username: lookup("IFMS_SMTP_USERNAME").filter(|v| !v.is_empty()),
            password: lookup("IFMS_SMTP_PASSWORD")
                .filter(|v| !v.is_empty())
                .map(Secret::new),
            from,
        }))
    }

    pub fn from_env() -> anyhow::Result<Option<Self>> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }
}

pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpMailer {
    pub fn new(cfg: &MailConfig) -> anyhow::Result<Self> {
        let builder = match cfg.tls {
            SmtpTls::None => {
                tracing::warn!(host = %cfg.host, "SMTP without TLS: use only with a local mail catcher");
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host)
            }
            SmtpTls::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)?,
            SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host)?,
        };
        let mut builder = builder.port(cfg.port);
        if let (Some(user), Some(pass)) = (&cfg.username, &cfg.password) {
            builder = builder.credentials(Credentials::new(user.clone(), pass.expose().clone()));
        }
        Ok(Self {
            transport: builder.build(),
            from: cfg.from.parse()?,
        })
    }
}

impl Mailer for SmtpMailer {
    fn send<'a>(&'a self, to: &'a str, subject: &'a str, body: String) -> SendFuture<'a> {
        Box::pin(async move {
            let msg = Message::builder()
                .from(self.from.clone())
                .to(to.parse()?)
                .subject(subject)
                .header(ContentType::TEXT_PLAIN)
                .body(body)?;
            self.transport.send(msg).await?;
            Ok(())
        })
    }
}

/// A sent message captured by [`RecordingMailer`].
#[derive(Debug, Clone)]
pub struct SentMail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

/// Test double: keeps every message in memory instead of sending it.
#[derive(Default)]
pub struct RecordingMailer {
    sent: Mutex<Vec<SentMail>>,
}

impl RecordingMailer {
    pub fn sent(&self) -> Vec<SentMail> {
        self.sent.lock().expect("mailer lock").clone()
    }
}

impl Mailer for RecordingMailer {
    fn send<'a>(&'a self, to: &'a str, subject: &'a str, body: String) -> SendFuture<'a> {
        self.sent.lock().expect("mailer lock").push(SentMail {
            to: to.to_string(),
            subject: subject.to_string(),
            body,
        });
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn cfg(vars: &[(&str, &str)]) -> anyhow::Result<Option<MailConfig>> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        MailConfig::from_lookup(|k| map.get(k).cloned())
    }

    #[test]
    fn disabled_without_host() {
        assert!(cfg(&[]).unwrap().is_none());
    }

    #[test]
    fn defaults_to_starttls_and_requires_sender() {
        assert!(cfg(&[("IFMS_SMTP_HOST", "smtp.example")]).is_err());
        let c = cfg(&[
            ("IFMS_SMTP_HOST", "smtp.example"),
            ("IFMS_MAIL_FROM", "IFMS <no-reply@ifms.local>"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.tls, SmtpTls::StartTls);
        assert_eq!(c.port, 587);
    }

    #[test]
    fn password_is_not_printed() {
        let c = cfg(&[
            ("IFMS_SMTP_HOST", "smtp.example"),
            ("IFMS_MAIL_FROM", "no-reply@ifms.local"),
            ("IFMS_SMTP_USERNAME", "u"),
            ("IFMS_SMTP_PASSWORD", "hunter2"),
        ])
        .unwrap()
        .unwrap();
        assert!(!format!("{c:?}").contains("hunter2"));
    }

    #[test]
    fn rejects_unknown_tls_mode() {
        assert!(
            cfg(&[
                ("IFMS_SMTP_HOST", "h"),
                ("IFMS_MAIL_FROM", "a@b.c"),
                ("IFMS_SMTP_TLS", "ssl")
            ])
            .is_err()
        );
    }
}

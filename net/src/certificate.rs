//! Checks the certificates of the server.
//!
//! `embedded-tls` verifies the signatures, names and dates of a chain, but not whether its
//! certificates may sign others. Anyone with a certificate from the same authority could then make
//! one for our server. So the structure of the chain is checked here first.

use alloc::string::String;
use core::sync::atomic::{AtomicU32, Ordering};

use embedded_tls::{
    Aes128GcmSha256, Certificate, CertificateEntryRef, CertificateRef, CertificateVerifyRef, CryptoProvider,
    CryptoRngCore, Sha256, TlsClock, TlsError, TlsVerifier, pki::CertVerifier,
};
use log::warn;

/// The roots of Let's Encrypt.
pub const LETS_ENCRYPT: &Roots = &[
    include_bytes!("../roots/isrg-root-x1.der"),
    include_bytes!("../roots/isrg-root-x2.der"),
    include_bytes!("../roots/root-yr.der"),
    include_bytes!("../roots/root-ye.der"),
];

pub type Roots = [&'static [u8]];
/// Room for the certificates that the server sends.
const CHAIN: usize = 8 * 1024;

/// Unix time, 0 while it is unknown.
static UNIX_TIME: AtomicU32 = AtomicU32::new(0);

pub fn set_time(unix: u32) {
    UNIX_TIME.store(unix, Ordering::Relaxed);
}

pub struct Clock;

impl TlsClock for Clock {
    fn now() -> Option<u64> {
        // Without the time every certificate is out of date.
        Some(UNIX_TIME.load(Ordering::Relaxed).into())
    }
}

#[derive(Clone, Copy)]
pub struct Rng(pub fn(&mut [u8]));

impl rand_core::CryptoRng for Rng {}
impl rand_core::RngCore for Rng {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        (self.0)(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

type Inner = CertVerifier<'static, Aes128GcmSha256, Clock, CHAIN>;

pub struct Provider<'a> {
    verifier: Verifier<'a>,
    rng: Rng,
}

impl<'a> Provider<'a> {
    pub fn new(roots: &'a Roots, rng: Rng) -> Self {
        let inner = Inner::new(Certificate::X509(roots[0]));
        Self {
            verifier: Verifier {
                roots,
                host: String::new(),
                inner,
            },
            rng,
        }
    }
}

impl CryptoProvider for Provider<'_> {
    type CipherSuite = Aes128GcmSha256;
    type Signature = &'static [u8];

    fn rng(&mut self) -> impl CryptoRngCore {
        self.rng
    }

    fn verifier(&mut self) -> Result<&mut impl TlsVerifier<Aes128GcmSha256>, TlsError> {
        Ok(&mut self.verifier)
    }
}

struct Verifier<'a> {
    roots: &'a Roots,
    host: String,
    inner: Inner,
}

impl TlsVerifier<Aes128GcmSha256> for Verifier<'_> {
    fn set_hostname_verification(&mut self, host: &str) -> Result<(), TlsError> {
        self.host = host.into();
        Ok(())
    }

    fn verify_certificate(&mut self, transcript: &Sha256, chain: CertificateRef) -> Result<(), TlsError> {
        let root = trusted_root(&chain, self.roots).ok_or_else(|| {
            warn!("the certificate of {} does not lead to a trusted root", self.host);
            TlsError::InvalidCertificate
        })?;
        self.inner = Inner::new(Certificate::X509(root));
        self.inner.set_hostname_verification(&self.host)?;
        self.inner.verify_certificate(transcript, chain)
    }

    fn verify_signature(&mut self, verify: CertificateVerifyRef) -> Result<(), TlsError> {
        self.inner.verify_signature(verify)
    }
}

/// The root that issued the last certificate, if all others belong to certificate authorities and
/// every one was issued by the next.
fn trusted_root(chain: &CertificateRef, roots: &Roots) -> Option<&'static [u8]> {
    let mut issuer: Option<&[u8]> = None;
    for (i, entry) in chain.entries.iter().enumerate() {
        let CertificateEntryRef::X509(der) = entry else {
            return None;
        };
        let names = Names::parse(der)?;
        if issuer.is_some_and(|issuer| issuer != names.subject) || i > 0 && !names.is_authority {
            return None;
        }
        issuer = Some(names.issuer);
    }
    let issuer = issuer?;
    roots
        .iter()
        .copied()
        .find(|root| Names::parse(root).is_some_and(|names| names.subject == issuer))
}

/// What decides about the place of a certificate in the chain.
struct Names<'a> {
    issuer: &'a [u8],
    subject: &'a [u8],
    is_authority: bool,
}

const SEQUENCE: u8 = 0x30;
const VERSION: u8 = 0xA0;
const EXTENSIONS: u8 = 0xA3;
const OCTETS: u8 = 0x04;
/// Object identifier 2.5.29.19 with its tag and length.
const BASIC_CONSTRAINTS: [u8; 5] = [6, 3, 0x55, 0x1D, 0x13];

/// Splits the first element off some DER data: tag, content, rest.
fn element(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[tag, first], mut rest) = data.split_first_chunk::<2>()?;
    let mut len = usize::from(first);
    if first >= 0x80 {
        let (bytes, after) = rest
            .split_at_checked(usize::from(first & 0x7F))
            .filter(|b| b.0.len() <= 3)?;
        len = bytes.iter().fold(0, |n, &b| n << 8 | usize::from(b));
        rest = after;
    }
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

impl<'a> Names<'a> {
    fn parse(certificate: &'a [u8]) -> Option<Self> {
        let (_, certificate, _) = element(certificate)?;
        let (_, mut fields, _) = element(certificate)?;
        if fields.first() == Some(&VERSION) {
            fields = element(fields)?.2;
        }
        // Serial number, signature algorithm, issuer, validity, subject, key.
        let mut next = || {
            let (_, content, rest) = element(fields)?;
            fields = rest;
            Some(content)
        };
        (next()?, next()?);
        let issuer = next()?;
        next()?;
        let subject = next()?;
        next()?;
        let mut is_authority = false;
        while let Some((tag, content, rest)) = element(fields) {
            if tag == EXTENSIONS {
                is_authority = authority(content).unwrap_or(false);
            }
            fields = rest;
        }
        Some(Self {
            issuer,
            subject,
            is_authority,
        })
    }
}

/// Looks for "basic constraints: CA" in the extensions.
fn authority(extensions: &[u8]) -> Option<bool> {
    let (_, mut list, _) = element(extensions)?;
    while let Some((SEQUENCE, extension, rest)) = element(list) {
        if let Some(mut value) = extension.strip_prefix(&BASIC_CONSTRAINTS) {
            // Maybe the critical flag, then the value within an octet string.
            loop {
                let (tag, content, rest) = element(value)?;
                if tag == OCTETS {
                    let (_, constraints, _) = element(content)?;
                    return Some(constraints.starts_with(&[1, 1, 0xFF]));
                }
                value = rest;
            }
        }
        list = rest;
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_authorities() {
        for root in LETS_ENCRYPT {
            let names = Names::parse(root).unwrap();
            assert!(names.is_authority && names.issuer == names.subject);
        }
        assert!(Names::parse(&LETS_ENCRYPT[0][..300]).is_none());
    }
}

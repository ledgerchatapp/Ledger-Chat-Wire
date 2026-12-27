//! Phase F0 of Ledger Chat's own message engine: does it work, and what does it cost?
//!
//! Two people and a group on OpenMLS, with the suite the plan chose. It is written against the provider trait, so that the
//! same steps run with both cryptographic providers and the choice between them is made with numbers.
//!
//! **Not for people's messages.** No server, no storage, no account behind a credential: OpenMLS does not check who a
//! credential belongs to, and neither does this.
#![forbid(unsafe_code)]

use openmls::prelude::{tls_codec::Serialize as _, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{types::Ciphersuite, OpenMlsProvider};

/// X25519 with ML-KEM-768, AES-256-GCM, SHA-384 and Ed25519: 0x0011 in draft-ietf-mls-pq-ciphersuites-09.
pub const SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519;
/// Texts are filled up to a multiple of this, so that the size of an envelope says little about the text.
pub const PADDING: usize = 256;

/// What went wrong and where, without any key or text in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpikeError(pub &'static str, pub String);
impl std::fmt::Display for SpikeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.0, self.1)
    }
}
impl std::error::Error for SpikeError {}
pub type Result<T> = std::result::Result<T, SpikeError>;

trait At<T> {
    fn at(self, step: &'static str) -> Result<T>;
}
impl<T, E: std::fmt::Debug> At<T> for std::result::Result<T, E> {
    fn at(self, step: &'static str) -> Result<T> {
        self.map_err(|e| SpikeError(step, format!("{e:?}")))
    }
}

/// One device: its provider, its signing key and what it says about itself.
pub struct Device<P: OpenMlsProvider> {
    pub provider: P,
    pub signer: SignatureKeyPair,
    credential: CredentialWithKey,
}

impl<P: OpenMlsProvider> Device<P> {
    pub fn new(provider: P, name: &str) -> Result<Self> {
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).at("signing key")?;
        signer.store(provider.storage()).at("keep the signing key")?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Self { provider, signer, credential })
    }

    pub fn who(&self) -> CredentialWithKey {
        self.credential.clone()
    }
    /// What this device leaves on the server so that others can add it.
    pub fn key_package(&self) -> Result<KeyPackage> {
        self.key_package_for(SUITE)
    }

    pub fn key_package_for(&self, suite: Ciphersuite) -> Result<KeyPackage> {
        let bundle = KeyPackage::builder()
            .build(suite, &self.provider, &self.signer, self.credential.clone())
            .at("key package")?;
        Ok(bundle.key_package().clone())
    }

    pub fn create(&self) -> Result<MlsGroup> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .padding_size(PADDING)
            .use_ratchet_tree_extension(true)
            .build();
        MlsGroup::new(&self.provider, &self.signer, &config, self.credential.clone()).at("create")
    }

    /// Adds everybody at once. Gives the commit, and the welcome that goes to the new ones.
    pub fn add(&self, group: &mut MlsGroup, who: &[KeyPackage]) -> Result<(MlsMessageOut, MlsMessageOut)> {
        let (commit, welcome, _) = group.add_members(&self.provider, &self.signer, who).at("add")?;
        group.merge_pending_commit(&self.provider).at("take the change")?;
        Ok((commit, welcome))
    }

    pub fn join(&self, welcome: MlsMessageOut, like: &MlsGroupJoinConfig) -> Result<MlsGroup> {
        let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::from(welcome).extract() else {
            return Err(SpikeError("join", "not a welcome".into()));
        };
        StagedWelcome::new_from_welcome(&self.provider, like, welcome, None)
            .at("read the welcome")?
            .into_group(&self.provider)
            .at("join")
    }

    /// Fresh keys for this device, as every one does now and then.
    pub fn renew(&self, group: &mut MlsGroup) -> Result<MlsMessageOut> {
        let commit =
            group.self_update(&self.provider, &self.signer, LeafNodeParameters::default()).at("renew")?.into_commit();
        group.merge_pending_commit(&self.provider).at("take the renewal")?;
        Ok(commit)
    }

    pub fn say(&self, group: &mut MlsGroup, text: &[u8]) -> Result<MlsMessageOut> {
        group.create_message(&self.provider, &self.signer, text).at("write")
    }

    /// Opens an envelope. `None` when it was a change of the group, which is taken.
    pub fn open(&self, group: &mut MlsGroup, envelope: MlsMessageIn) -> Result<Option<Vec<u8>>> {
        let envelope = envelope.try_into_protocol_message().at("envelope")?;
        match group.process_message(&self.provider, envelope).at("open")?.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Ok(Some(m.into_bytes())),
            ProcessedMessageContent::StagedCommitMessage(change) => {
                group.merge_staged_commit(&self.provider, *change).at("take a change")?;
                Ok(None)
            }
            _ => Err(SpikeError("open", "a kind this does not expect".into())),
        }
    }
}

/// The bytes that would travel.
pub fn wire(message: &MlsMessageOut) -> Result<Vec<u8>> {
    message.tls_serialize_detached().at("write down")
}

pub fn read(bytes: &[u8]) -> Result<MlsMessageIn> {
    use openmls::prelude::tls_codec::DeserializeBytes as _;
    MlsMessageIn::tls_deserialize_exact_bytes(bytes).at("read")
}

/// Two people in a private chat, and what it cost to put them there.
pub struct Pair<P: OpenMlsProvider> {
    pub ana: Device<P>,
    pub bruno: Device<P>,
    pub of_ana: MlsGroup,
    pub of_bruno: MlsGroup,
    pub key_package_bytes: usize,
    pub creation_bytes: usize,
}

pub fn pair<P: OpenMlsProvider>(ana: P, bruno: P) -> Result<Pair<P>> {
    let (ana, bruno) = (Device::new(ana, "ana")?, Device::new(bruno, "bruno")?);
    let package = bruno.key_package()?;
    let key_package_bytes = package.tls_serialize_detached().at("measure")?.len();
    let mut of_ana = ana.create()?;
    let (commit, welcome) = ana.add(&mut of_ana, &[package])?;
    let creation_bytes = wire(&commit)?.len() + wire(&welcome)?.len();
    let of_bruno = bruno.join(welcome, of_ana.configuration())?;
    Ok(Pair { ana, bruno, of_ana, of_bruno, key_package_bytes, creation_bytes })
}

/// Everything F0 asks of a browser, in one go: a chat, a text both ways, and what must not work. Gives the size of one text.
pub fn check<P: OpenMlsProvider>(ana: P, bruno: P) -> Result<(Pair<P>, usize)> {
    let mut p = pair(ana, bruno)?;
    let text = "Hola, Bruno. ¿Quedamos a las siete en la plaza? 🙂".as_bytes();
    let sent = wire(&p.ana.say(&mut p.of_ana, text)?)?;
    if p.bruno.open(&mut p.of_bruno, read(&sent)?)?.as_deref() != Some(text) {
        return Err(SpikeError("check", "Bruno read something else".into()));
    }
    let back = wire(&p.bruno.say(&mut p.of_bruno, b"Vale")?)?;
    if p.ana.open(&mut p.of_ana, read(&back)?)?.as_deref() != Some(b"Vale".as_slice()) {
        return Err(SpikeError("check", "Ana read something else".into()));
    }
    // One bit changed on the way: it is refused, and the good one still opens after it.
    let good = wire(&p.ana.say(&mut p.of_ana, b"otra")?)?;
    let mut bad = good.clone();
    if let Some(last) = bad.last_mut() {
        *last ^= 1;
    }
    if read(&bad).and_then(|m| p.bruno.open(&mut p.of_bruno, m)).is_ok() {
        return Err(SpikeError("check", "a changed envelope was accepted".into()));
    }
    if p.bruno.open(&mut p.of_bruno, read(&good)?)?.as_deref() != Some(b"otra".as_slice()) {
        return Err(SpikeError("check", "a changed envelope spoiled the good one".into()));
    }
    Ok((p, sent.len()))
}

/// A group of `size` devices made by one of them. Bytes of the change, of the welcome, and of one renewal just after.
pub fn group<P: OpenMlsProvider>(size: usize, provider: impl Fn() -> Result<P>) -> Result<[usize; 3]> {
    let owner = Device::new(provider()?, "duena")?;
    let packages = (1..size)
        .map(|n| Device::new(provider()?, &format!("persona {n}"))?.key_package())
        .collect::<Result<Vec<_>>>()?;
    let mut group = owner.create()?;
    let (commit, welcome) = owner.add(&mut group, &packages)?;
    Ok([wire(&commit)?.len(), wire(&welcome)?.len(), wire(&owner.renew(&mut group)?)?.len()])
}

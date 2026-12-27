//! What OpenMLS 0.10.0 does when nobody tells it otherwise, and the plan has to know. Each of these was found by asking the
//! library (docs/plan/PROMPT_AUDITORIA_MOTOR_PROPIO_2026-12-27.md, part 4). If a new version changes one, this says so.
use openmls::prelude::{tls_codec::Serialize as _, *};
use openmls_rust_crypto::OpenMlsRustCrypto as Rust;
use openmls_traits::types::AeadType;
use wire_spike::*;

/// Ana writes `lost` envelopes that Bruno never gets. Does he open the next one?
fn opens_after_losing(lost: usize) -> Result<bool> {
    let mut p = pair(Rust::default(), Rust::default())?;
    for _ in 0..lost {
        p.ana.say(&mut p.of_ana, b"escribiendo")?;
    }
    let next = wire(&p.ana.say(&mut p.of_ana, b"hola")?)?;
    Ok(p.bruno.open(&mut p.of_bruno, read(&next)?).is_ok())
}

/// H-01. So nothing that may be lost by the thousand ("typing", "online") can be sent as a message.
#[test]
fn a_thousand_lost_envelopes_are_forgiven_and_one_more_is_not() -> Result<()> {
    assert!(opens_after_losing(1_000)?);
    assert!(!opens_after_losing(1_001)?);
    Ok(())
}

/// H-01, the way out: a signal is closed with a key taken from the group's exporter and not from the series of messages.
/// A hundred thousand signals are written and lost, and then a signal and a message open.
#[test]
fn signals_closed_with_the_exporter_cost_the_messages_nothing() -> Result<()> {
    type Name = [u8; 16];
    /// One key for one signal: from a random name that travels with it, and the place of its writer in the group.
    fn key(device: &Device<Rust>, group: &MlsGroup, writer: LeafNodeIndex, name: &Name) -> Result<Vec<u8>> {
        let context = [writer.u32().to_be_bytes().as_slice(), name.as_slice()].concat();
        let key = group.export_secret(device.provider.crypto(), "ledger-chat wire ephemeral v1", &context, 32);
        key.map(|k| k.as_slice().to_vec()).map_err(|e| SpikeError("export", format!("{e:?}")))
    }
    fn close(device: &Device<Rust>, group: &MlsGroup, text: &[u8]) -> Result<(Name, Vec<u8>)> {
        let name: Name = device.provider.rand().random_array().map_err(|e| SpikeError("random", format!("{e:?}")))?;
        let key = key(device, group, group.own_leaf_index(), &name)?;
        let closed = device.provider.crypto().aead_encrypt(AeadType::Aes256Gcm, &key, text, &[0; 12], &name);
        Ok((name, closed.map_err(|e| SpikeError("close", format!("{e:?}")))?))
    }
    fn open(
        device: &Device<Rust>,
        group: &MlsGroup,
        writer: LeafNodeIndex,
        (name, closed): &(Name, Vec<u8>),
    ) -> Result<Vec<u8>> {
        let key = key(device, group, writer, name)?;
        device
            .provider
            .crypto()
            .aead_decrypt(AeadType::Aes256Gcm, &key, closed, &[0; 12], name)
            .map_err(|e| SpikeError("open", format!("{e:?}")))
    }
    let mut p = pair(Rust::default(), Rust::default())?;
    let ana = p.of_ana.own_leaf_index();
    for _ in 0..100_000 {
        close(&p.ana, &p.of_ana, b"escribiendo")?;
    }
    let signal = close(&p.ana, &p.of_ana, b"escribiendo")?;
    assert_eq!(open(&p.bruno, &p.of_bruno, ana, &signal)?, b"escribiendo");
    // Said to be somebody else's, or under another name, it does not open.
    assert!(open(&p.bruno, &p.of_bruno, p.of_bruno.own_leaf_index(), &signal).is_err());
    assert!(open(&p.bruno, &p.of_bruno, ana, &([0; 16], signal.1.clone())).is_err());
    let next = wire(&p.ana.say(&mut p.of_ana, b"hola")?)?;
    assert_eq!(p.bruno.open(&mut p.of_bruno, read(&next)?)?.as_deref(), Some(b"hola".as_slice()));
    // A key of the group closes it, so whoever is inside can write one in the name of another: good for "typing", and for
    // nothing that matters. That is for docs/protocol/WIRE_SPEC.md to say.
    let forged = {
        let name = [7; 16];
        let k = key(&p.bruno, &p.of_bruno, ana, &name)?;
        (
            name,
            p.bruno
                .provider
                .crypto()
                .aead_encrypt(AeadType::Aes256Gcm, &k, b"soy Ana", &[0; 12], &name)
                .map_err(|e| SpikeError("close", format!("{e:?}")))?,
        )
    };
    assert_eq!(open(&p.ana, &p.of_ana, ana, &forged)?, b"soy Ana");
    Ok(())
}

/// Of envelopes that arrive back to front, only the last five are still opened. Our server gives an order, and this is why it must.
#[test]
fn five_places_of_disorder_and_no_more() -> Result<()> {
    let mut p = pair(Rust::default(), Rust::default())?;
    let sent =
        (0..8).map(|n| wire(&p.ana.say(&mut p.of_ana, format!("{n}").as_bytes())?)).collect::<Result<Vec<_>>>()?;
    assert!(p.bruno.open(&mut p.of_bruno, read(&sent[7])?).is_ok());
    let opened: Vec<bool> =
        (0..7).map(|n| read(&sent[n]).and_then(|m| p.bruno.open(&mut p.of_bruno, m)).is_ok()).collect();
    assert_eq!(opened, [false, false, false, true, true, true, true]);
    Ok(())
}

/// The same envelope twice: the second time there is no key left to open it.
#[test]
fn an_envelope_opens_once() -> Result<()> {
    let mut p = pair(Rust::default(), Rust::default())?;
    let sent = wire(&p.ana.say(&mut p.of_ana, b"una vez")?)?;
    assert!(p.bruno.open(&mut p.of_bruno, read(&sent)?).is_ok());
    assert!(p.bruno.open(&mut p.of_bruno, read(&sent)?).is_err());
    Ok(())
}

/// Written before a change and opened after it: too late. A server that takes both has to give them in that order.
#[test]
fn an_envelope_of_the_epoch_before_does_not_open() -> Result<()> {
    let mut p = pair(Rust::default(), Rust::default())?;
    let late = wire(&p.ana.say(&mut p.of_ana, b"antes del cambio")?)?;
    let change = wire(&p.ana.renew(&mut p.of_ana)?)?;
    assert_eq!(p.bruno.open(&mut p.of_bruno, read(&change)?)?, None);
    assert!(p.bruno.open(&mut p.of_bruno, read(&late)?).is_err());
    // And both can tell that they are in the same place, which is how two halves of a split group would find out.
    assert_eq!(p.of_ana.epoch_authenticator().as_slice(), p.of_bruno.epoch_authenticator().as_slice());
    Ok(())
}

/// H-22. What a server keeps so that somebody can come in alone is readable: extensions of the group and names of its members.
#[test]
fn the_card_to_come_in_is_not_encrypted() -> Result<()> {
    const OURS: u16 = 0xff00;
    let fail = |step, e: String| SpikeError(step, e);
    let owner = Device::new(Rust::default(), "cuenta-de-la-duena")?;
    let capabilities = Capabilities::builder()
        .ciphersuites(vec![SUITE])
        .extensions(vec![ExtensionType::Unknown(OURS)])
        .credentials(vec![CredentialType::Basic])
        .build();
    let extensions = Extensions::try_from(vec![Extension::Unknown(
        OURS,
        UnknownExtension(b"nombre=Abogados del divorcio".to_vec()),
    )])
    .map_err(|e| fail("extensions", format!("{e:?}")))?;
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .capabilities(capabilities)
        .with_group_context_extensions(extensions)
        .build();
    let me = CredentialWithKey {
        credential: BasicCredential::new(b"cuenta-de-la-duena".to_vec()).into(),
        signature_key: owner.signer.to_public_vec().into(),
    };
    let group =
        MlsGroup::new(&owner.provider, &owner.signer, &config, me).map_err(|e| fail("create", format!("{e:?}")))?;
    let card = group
        .export_group_info(owner.provider.crypto(), &owner.signer, true)
        .map_err(|e| fail("card", format!("{e:?}")))?;
    let bytes = card.tls_serialize_detached().map_err(|e| fail("write down", format!("{e:?}")))?;
    for seen in ["Abogados del divorcio", "cuenta-de-la-duena"] {
        assert!(bytes.windows(seen.len()).any(|w| w == seen.as_bytes()), "{seen}");
    }
    Ok(())
}

/// OpenMLS does not ask who a credential belongs to. Anybody can call themselves Bruno: `wire-policy` has to look, every time.
#[test]
fn the_library_lets_in_a_false_name() -> Result<()> {
    let (ana, false_bruno) = (Device::new(Rust::default(), "ana")?, Device::new(Rust::default(), "bruno")?);
    let mut group = ana.create()?;
    assert!(ana.add(&mut group, &[false_bruno.key_package()?]).is_ok());
    Ok(())
}

/// WIRE_SPEC §10. The day that a suite falls, a group moves to another one without starting again (RFC 9420 §11.2): the old one
/// stops for good, the new one is tied to it by a secret that only its members have, and the same people have to be in it.
/// Here from the suite of today to one without ML-KEM: only for the rehearsal, because it is the other one that both providers have.
#[test]
fn a_group_moves_to_another_suite_and_the_old_one_stops() -> Result<()> {
    move_to_another_suite(true)?;
    // A welcome to the new one is worth nothing to who does not have the old one.
    assert!(matches!(move_to_another_suite(false), Err(SpikeError("come in without the old one", _))));
    Ok(())
}

fn move_to_another_suite(with_the_old_one: bool) -> Result<()> {
    const OTHER: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let fail = |step: &'static str| move |e: String| SpikeError(step, e);
    let mut p = pair(Rust::default(), Rust::default())?;
    let name = GroupId::from_slice(b"the same chat, in the new suite");
    let to = ReInitProposal::new(name.clone(), ProtocolVersion::Mls10, OTHER, Extensions::empty());

    // One proposes it and commits it, and the other one takes both.
    let (proposal, _) = p
        .of_ana
        .propose_reinit(&p.ana.provider, to.clone(), &p.ana.signer)
        .map_err(|e| fail("propose")(format!("{e:?}")))?;
    let message = read(&wire(&proposal)?)?.try_into_protocol_message().map_err(|e| fail("read")(format!("{e:?}")))?;
    let taken = p.of_bruno.process_message(&p.bruno.provider, message).map_err(|e| fail("take")(format!("{e:?}")))?;
    let ProcessedMessageContent::ProposalMessage(proposal) = taken.into_content() else {
        return Err(SpikeError("take", "not a proposal".into()));
    };
    p.of_bruno
        .store_pending_proposal(p.bruno.provider.storage(), *proposal)
        .map_err(|e| fail("keep")(format!("{e:?}")))?;
    let (commit, _, _) = p
        .of_ana
        .commit_to_pending_proposals(&p.ana.provider, &p.ana.signer)
        .map_err(|e| fail("commit")(format!("{e:?}")))?;
    p.of_ana.merge_pending_commit(&p.ana.provider).map_err(|e| fail("merge")(format!("{e:?}")))?;
    p.bruno.open(&mut p.of_bruno, read(&wire(&commit)?)?)?;

    // Nobody writes in the old one any more.
    assert!(p.ana.say(&mut p.of_ana, b"still here?").is_err());
    assert!(p.bruno.say(&mut p.of_bruno, b"still here?").is_err());

    // The new one, with the keys of Bruno for the new suite.
    let info =
        |g: &MlsGroup| g.reinit_info(to.clone()).ok_or_else(|| SpikeError("what the old one leaves", "nothing".into()));
    let bundle = p.bruno.key_package_for(OTHER)?;
    let (mut of_ana, first) = MlsGroup::builder()
        .use_ratchet_tree_extension(true)
        .reinit(info(&p.of_ana)?)
        .build_reinit(&p.ana.provider, &p.ana.signer, p.ana.who(), [bundle])
        .map_err(|e| fail("the new one")(format!("{e:?}")))?;
    of_ana.merge_pending_commit(&p.ana.provider).map_err(|e| fail("merge the new one")(format!("{e:?}")))?;
    let (_, welcome, _) = first.into_messages();
    let welcome = welcome.ok_or_else(|| SpikeError("welcome", "there is none".into()))?;
    let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::from(welcome).extract() else {
        return Err(SpikeError("welcome", "it is another thing".into()));
    };
    let config = of_ana.configuration().clone();
    if !with_the_old_one {
        // An attempt that fails spends the keys that were left for the new suite: it cannot be tried twice.
        return StagedWelcome::new_from_welcome(&p.bruno.provider, &config, welcome, None)
            .map(|_| ())
            .map_err(|e| fail("come in without the old one")(format!("{e:?}")));
    }
    let joined = StagedWelcome::build_from_reinit(&p.bruno.provider, &config, welcome, info(&p.of_bruno)?);
    let mut of_bruno = joined
        .and_then(JoinBuilder::build)
        .and_then(|s| s.into_group(&p.bruno.provider))
        .map_err(|e| fail("come into the new one")(format!("{e:?}")))?;
    assert_eq!((of_bruno.ciphersuite(), of_bruno.group_id()), (OTHER, &name));
    let sent = wire(&p.ana.say(&mut of_ana, b"the same people, another suite")?)?;
    assert_eq!(
        p.bruno.open(&mut of_bruno, read(&sent)?)?.as_deref(),
        Some(b"the same people, another suite".as_slice())
    );
    Ok(())
}

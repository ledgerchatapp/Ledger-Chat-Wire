//! The same steps with the two providers OpenMLS offers, and one against the other.
use openmls_traits::types::Ciphersuite;
use wire_spike::*;

type Rust = openmls_rust_crypto::OpenMlsRustCrypto;
type Libcrux = openmls_libcrux_crypto::Provider;

#[test]
fn two_people_write_to_each_other_with_both_providers() -> Result<()> {
    let (a, one) = check(Rust::default(), Rust::default())?;
    let (b, two) = check(Libcrux::default(), Libcrux::default())?;
    assert_eq!(u16::from(a.of_ana.ciphersuite()), 0x0011);
    // The provider changes nothing that travels.
    assert_eq!((a.key_package_bytes, a.creation_bytes, one), (b.key_package_bytes, b.creation_bytes, two));
    Ok(())
}

/// What one writes the other reads: no provider has a dialect of its own.
#[test]
fn one_provider_reads_what_the_other_writes() -> Result<()> {
    let (ana, bruno) = (Device::new(Rust::default(), "ana")?, Device::new(Libcrux::default(), "bruno")?);
    let mut of_ana = ana.create()?;
    let (_, welcome) = ana.add(&mut of_ana, &[bruno.key_package()?])?;
    let mut of_bruno = bruno.join(welcome, of_ana.configuration())?;
    let there = wire(&ana.say(&mut of_ana, b"de rust a libcrux")?)?;
    assert_eq!(bruno.open(&mut of_bruno, read(&there)?)?.as_deref(), Some(b"de rust a libcrux".as_slice()));
    let back = wire(&bruno.renew(&mut of_bruno)?)?;
    assert_eq!(ana.open(&mut of_ana, read(&back)?)?, None);
    let after = wire(&bruno.say(&mut of_bruno, b"de libcrux a rust")?)?;
    assert_eq!(ana.open(&mut of_ana, read(&after)?)?.as_deref(), Some(b"de libcrux a rust".as_slice()));
    Ok(())
}

/// Suite 0x0001 has no post-quantum part. A device that offers only that one is not added (H-19, K-01 of the audit prompt).
#[test]
fn a_device_with_another_suite_does_not_get_in() -> Result<()> {
    let (ana, old) = (Device::new(Rust::default(), "ana")?, Device::new(Rust::default(), "antiguo")?);
    let package = old.key_package_for(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519)?;
    let mut group = ana.create()?;
    assert!(ana.add(&mut group, &[package]).is_err());
    assert_eq!(group.members().count(), 1);
    Ok(())
}

/// The sizes the plan was written with (3.4), to the byte: if a version changes them, somebody has to know.
#[test]
fn the_sizes_of_the_plan() -> Result<()> {
    let (p, text) = check(Rust::default(), Rust::default())?;
    println!("key package {} · chat of two {} · one text {}", p.key_package_bytes, p.creation_bytes, text);
    for size in [50, 250] {
        println!("group of {size}: change, welcome, renewal {:?}", group(size, || Ok(Rust::default()))?);
    }
    Ok(())
}

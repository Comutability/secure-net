//! Non-normative SNIP-0011 experiment. No transport, key handling, network or authority.
//! Classify intended disclosure only; actual transport must be verified separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disclosure { Public, Plaintext, Ciphertext, Metadata, Unknown, NotApplicable }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivery { PublicLocal, PublicFederated, VerifiedEncryptedLocal, VerifiedEncryptedFederated, Unverified }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Preview {
    device: Disclosure,
    home_content: Disclosure,
    remote_content: Disclosure,
    recipient: Disclosure,
    network: Disclosure,
    public_upload_before_post: bool,
    prior_copies_may_persist: bool,
    private_send_must_be_blocked: bool,
}
fn preview(mode: Delivery, public_upload_before_post: bool) -> Preview {
    use Delivery::*;
    use Disclosure::*;
    let (home_content, remote_content, recipient, private_send_must_be_blocked) = match mode {
        PublicLocal => (Public, NotApplicable, Public, false),
        PublicFederated => (Public, Public, Public, false),
        VerifiedEncryptedLocal => (Ciphertext, NotApplicable, Plaintext, false),
        VerifiedEncryptedFederated => (Ciphertext, Ciphertext, Plaintext, false),
        Unverified => (Unknown, Unknown, Unknown, true),
    };
    Preview {
        device: Plaintext,
        home_content,
        remote_content,
        recipient,
        network: Metadata,
        public_upload_before_post,
        prior_copies_may_persist: true,
        private_send_must_be_blocked,
    }
}
#[test]
fn public_federation_is_not_private() {
    let p = preview(Delivery::PublicFederated, true);
    assert_eq!(p.home_content, Disclosure::Public);
    assert_eq!(p.remote_content, Disclosure::Public);
    assert!(p.public_upload_before_post);
    assert!(p.prior_copies_may_persist);
}
#[test]
fn encrypted_delivery_keeps_metadata_and_recipient_access_visible() {
    let p = preview(Delivery::VerifiedEncryptedFederated, false);
    assert_eq!(p.home_content, Disclosure::Ciphertext);
    assert_eq!(p.remote_content, Disclosure::Ciphertext);
    assert_eq!(p.recipient, Disclosure::Plaintext);
    assert_eq!(p.network, Disclosure::Metadata);
}
#[test]
fn unverified_transport_is_not_labelled_encrypted() {
    let p = preview(Delivery::Unverified, false);
    assert_eq!(p.home_content, Disclosure::Unknown);
    assert_eq!(p.remote_content, Disclosure::Unknown);
    assert!(p.private_send_must_be_blocked);
}
#[test]
fn local_delivery_has_no_remote_site() {
    for mode in [Delivery::PublicLocal, Delivery::VerifiedEncryptedLocal] {
        let p = preview(mode, false);
        assert_eq!(p.remote_content, Disclosure::NotApplicable);
        assert!(!p.public_upload_before_post);
    }
}

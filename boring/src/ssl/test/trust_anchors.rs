use super::server::Server;
use crate::bn::BigNum;
use crate::ssl::{
    BorrowedTrustAnchorGroup, BorrowedTrustAnchorId, BorrowedTrustAnchorIdList,
    OwnedTrustAnchorGroup, OwnedTrustAnchorId, OwnedTrustAnchorIdList, Ssl, SslContext,
    SslInfoCallbackMode, SslMethod, TrustAnchorGroup, TrustAnchorId, TrustAnchorIdList,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[test]
fn trust_anchor_id_validates_and_borrows() {
    let bytes = [0x81, 0xfd, 0x59, 0x01];
    let id = TrustAnchorId::from_bytes(&bytes).unwrap();

    assert_eq!(id.as_bytes(), bytes);
    assert_eq!(id.as_bytes().as_ptr(), bytes.as_ptr());
    assert_eq!(format!("{id:?}"), "TrustAnchorId(32473.1)");

    let owned: OwnedTrustAnchorId = id.to_owned();
    let borrowed: BorrowedTrustAnchorId<'_> = owned.as_ref();
    assert_eq!(borrowed.as_bytes(), bytes);
    assert_ne!(owned.as_bytes().as_ptr(), bytes.as_ptr());
}

#[test]
fn trust_anchor_id_rejects_invalid_values() {
    assert_eq!(
        TrustAnchorId::from_bytes(&[]).unwrap_err().to_string(),
        "trust-anchor ID must not be empty"
    );
    assert_eq!(
        TrustAnchorId::from_bytes(&[0x80]).unwrap_err().to_string(),
        "trust-anchor ID is not a valid relative OID"
    );
    assert_eq!(
        TrustAnchorId::from_bytes(&[1; 33]).unwrap_err().to_string(),
        "trust-anchor ID is 33 bytes, exceeding the maximum of 32 bytes"
    );
}

#[test]
fn trust_anchor_group_builder_encodes_and_formats_ranges() {
    let enterprise = BigNum::from_u32(32473).unwrap();
    let range_min = BigNum::from_u32(123).unwrap();
    let range_max = BigNum::from_u32(456).unwrap();
    let unbounded_min = BigNum::from_u32(789).unwrap();
    let mut builder = TrustAnchorGroup::builder();
    builder.push_exact(&enterprise).unwrap();
    builder.push_range(&range_min, &range_max).unwrap();
    builder.push_range_from(&unbounded_min).unwrap();
    let group = builder.build().unwrap();

    let expected = [
        0x81, 0xfd, 0x59, 0x81, 0xfd, 0x59, 0x7b, 0x83, 0x48, 0x86, 0x15, 0x80,
    ];
    assert_eq!(group.as_bytes(), expected);
    assert_eq!(
        format!("{group:?}"),
        "TrustAnchorGroup { components: [32473, 123..=456, 789..] }"
    );

    let borrowed: BorrowedTrustAnchorGroup<'_> = TrustAnchorGroup::from_bytes(&expected).unwrap();
    let copied: OwnedTrustAnchorGroup = borrowed.to_owned();
    assert_eq!(copied.as_bytes(), expected);
}

#[test]
fn trust_anchor_group_builder_supports_arbitrary_size_components() {
    let value = BigNum::from_dec_str("18446744073709551617").unwrap();
    let mut builder = TrustAnchorGroup::builder();
    builder.push_exact(&value).unwrap();
    let group = builder.build().unwrap();
    let component = [0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];

    assert_eq!(group.as_bytes(), [component, component].concat());
}

#[test]
fn trust_anchor_group_rejects_invalid_patterns() {
    let one = BigNum::from_u32(1).unwrap();
    let two = BigNum::from_u32(2).unwrap();
    let negative = BigNum::from_dec_str("-1").unwrap();

    assert!(TrustAnchorGroup::builder().build().is_err());
    assert!(TrustAnchorGroup::from_bytes(&[0x80, 0x01]).is_err());
    assert!(TrustAnchorGroup::from_bytes(&[0x01]).is_err());
    assert!(TrustAnchorGroup::from_bytes(&[0x02, 0x01]).is_err());

    let mut builder = TrustAnchorGroup::builder();
    assert!(builder.push_exact(&negative).is_err());
    assert!(builder.push_range(&two, &one).is_err());
}

#[test]
fn set_requested_trust_anchors_single_id() {
    let ids = TrustAnchorIdList::new(&[&[1][..]]).unwrap();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context.set_requested_trust_anchors(&ids).unwrap();
    context
        .set_requested_trust_anchors_bytes(ids.as_bytes())
        .unwrap();
}

#[test]
fn set_requested_trust_anchors_multiple_ids() {
    let ids = TrustAnchorIdList::new(&[&[1][..], &[2, 2]]).unwrap();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context.set_requested_trust_anchors(&ids).unwrap();
    context
        .set_requested_trust_anchors_bytes(ids.as_bytes())
        .unwrap();
}

#[test]
fn set_requested_trust_anchors_empty() {
    let ids = TrustAnchorIdList::new::<&[u8]>(&[]).unwrap();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context.set_requested_trust_anchors(&ids).unwrap();
    context.set_requested_trust_anchors_bytes(&[]).unwrap();
}

#[test]
fn set_requested_trust_anchors_malformed() {
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    assert!(context.set_requested_trust_anchors_bytes(&[0]).is_err());
}

#[test]
fn trust_anchor_id_list_encodes_ids() {
    let ids: &[&[u8]] = &[&[1], &[2, 2]];
    let list = TrustAnchorIdList::new(ids).unwrap();

    assert_eq!(list.as_bytes(), &[1, 1, 2, 2, 2]);
    assert_eq!((&list).into_iter().collect::<Vec<_>>(), ids);
    assert_eq!(format!("{list:?}"), "TrustAnchorIdList { ids: [1, 2.2] }");
}

#[test]
fn trust_anchor_id_list_encodes_empty_list() {
    let ids = TrustAnchorIdList::new::<&[u8]>(&[]).unwrap();

    assert_eq!(ids.as_bytes(), &[]);
    assert!(ids.iter().next().is_none());
}

#[test]
fn trust_anchor_id_list_from_bytes_borrows() {
    let bytes = [1, 1, 2, 2, 2];
    let ids = TrustAnchorIdList::from_bytes(&bytes).unwrap();

    assert_eq!(ids.as_bytes(), bytes);
    assert_eq!(ids.as_bytes().as_ptr(), bytes.as_ptr());
    assert_eq!(format!("{ids:?}"), "TrustAnchorIdList { ids: [1, 2.2] }");
}

#[test]
fn trust_anchor_id_list_converts_between_owned_and_borrowed() {
    let owned = TrustAnchorIdList::new(&[&[1][..], &[2, 2][..]]).unwrap();
    let borrowed: BorrowedTrustAnchorIdList<'_> = owned.as_ref();

    assert_eq!(borrowed.as_bytes().as_ptr(), owned.as_bytes().as_ptr());

    let copied: OwnedTrustAnchorIdList = borrowed.to_owned();
    assert_eq!(copied.as_bytes(), owned.as_bytes());
    assert_ne!(copied.as_bytes().as_ptr(), owned.as_bytes().as_ptr());
    assert_eq!(copied.clone().as_bytes(), copied.as_bytes());
}

#[test]
fn trust_anchor_id_list_from_bytes_unchecked_stops_at_malformed_id() {
    let bytes = [1, 9, 2, 8];
    let ids = TrustAnchorIdList::from_bytes_unchecked(&bytes);

    assert_eq!(ids.as_bytes().as_ptr(), bytes.as_ptr());
    assert_eq!((&ids).into_iter().collect::<Vec<_>>(), &[&[9][..]]);
    assert_eq!(
        format!("{ids:?}"),
        r#"TrustAnchorIdList { ids: [9], trailing: b"\x02\x08" }"#
    );
}

#[test]
fn trust_anchor_id_list_debug_formats_relative_oids() {
    let ids = TrustAnchorIdList::new(&[&[0x81, 0xfd, 0x59, 0x01][..]]).unwrap();

    assert_eq!(format!("{ids:?}"), "TrustAnchorIdList { ids: [32473.1] }");
}

#[test]
fn trust_anchor_id_list_debug_falls_back_for_invalid_relative_oid() {
    let ids = TrustAnchorIdList::from_bytes_unchecked(&[1, 0x80]);

    assert_eq!(
        format!("{ids:?}"),
        r#"TrustAnchorIdList { ids: [InvalidRelativeOid(b"\x80")] }"#
    );
}

#[test]
fn trust_anchor_id_list_debug_preserves_unrepresentable_relative_oid() {
    let id = [0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
    let ids = TrustAnchorIdList::new(&[id]).unwrap();

    assert_eq!(
        format!("{ids:?}"),
        r#"TrustAnchorIdList { ids: [RelativeOidBytes(b"\x82\x80\x80\x80\x80\x80\x80\x80\x80\x00")] }"#
    );
}

#[test]
fn trust_anchor_id_list_debug_recovers_after_invalid_relative_oid() {
    let ids = TrustAnchorIdList::from_bytes_unchecked(&[1, 0x80, 1, 9]);

    assert_eq!(
        format!("{ids:?}"),
        r#"TrustAnchorIdList { ids: [InvalidRelativeOid(b"\x80"), 9] }"#
    );
}

#[test]
fn trust_anchor_id_list_from_bytes_rejects_empty_id() {
    let error = TrustAnchorIdList::from_bytes(&[0]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "trust-anchor ID at index 0 must not be empty"
    );
}

#[test]
fn trust_anchor_id_list_from_bytes_rejects_truncated_id() {
    let error = TrustAnchorIdList::from_bytes(&[2, 1]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "trust-anchor ID at index 0 declares length 2, but remaining data length is 1"
    );
}

#[test]
fn trust_anchor_id_list_rejects_empty_id() {
    let error = TrustAnchorIdList::new(&[&[]]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "trust-anchor ID at index 0 must not be empty"
    );
}

#[test]
fn trust_anchor_id_list_rejects_oversized_id() {
    let error = TrustAnchorIdList::new(&[vec![0; u8::MAX as usize + 1]]).unwrap_err();

    assert_eq!(
        error.to_string(),
        "trust-anchor ID at index 0 is 256 bytes, exceeding the maximum of 255 bytes"
    );
}

#[test]
fn set_available_trust_anchors() {
    let ids = TrustAnchorIdList::new(&[&[1][..], &[2, 2]]).unwrap();
    let empty = TrustAnchorIdList::new::<&[u8]>(&[]).unwrap();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context.set_available_trust_anchors(&ids).unwrap();
    context
        .set_available_trust_anchors_bytes(ids.as_bytes())
        .unwrap();
    assert!(context.set_available_trust_anchors(&empty).is_err());
    assert!(context.set_available_trust_anchors_bytes(&[]).is_err());
    assert!(context.set_available_trust_anchors_bytes(&[0]).is_err());

    let context = context.build();
    let mut ssl = Ssl::new(&context).unwrap();
    ssl.set_available_trust_anchors(&ids).unwrap();
    ssl.set_available_trust_anchors_bytes(ids.as_bytes())
        .unwrap();
    assert!(ssl.set_available_trust_anchors(&empty).is_err());
    assert!(ssl.set_available_trust_anchors_bytes(&[]).is_err());
    assert!(ssl.set_available_trust_anchors_bytes(&[0]).is_err());
}

#[test]
fn peer_available_trust_anchors() {
    let requested = TrustAnchorIdList::new(&[&[3, 3, 3][..]]).unwrap();
    let available = TrustAnchorIdList::new(&[&[1][..], &[2, 2]]).unwrap();
    let expected = available.as_bytes().to_vec();

    let mut server = Server::builder();
    server
        .ctx()
        .set_available_trust_anchors(&available)
        .unwrap();
    let server = server.build();

    let observed = Arc::new(AtomicBool::new(false));
    let observed_cb = Arc::clone(&observed);
    let mut client = server.client_with_root_ca();
    client
        .ctx()
        .set_requested_trust_anchors(&requested)
        .unwrap();
    client.ctx().set_info_callback(move |ssl, mode, _| {
        if mode == SslInfoCallbackMode::HANDSHAKE_DONE {
            let bytes = ssl.peer_available_trust_anchors_bytes().unwrap();
            assert_eq!(bytes, expected);
            let ids = ssl.peer_available_trust_anchors().unwrap();
            assert_eq!(ids.as_bytes(), expected);
            assert_eq!(ids.as_bytes().as_ptr(), bytes.as_ptr());
            assert!(!ssl.peer_matched_trust_anchor());
            observed_cb.store(true, Ordering::SeqCst);
        }
    });
    let _ = client.connect();

    assert!(observed.load(Ordering::SeqCst));
}

#[test]
fn peer_trust_anchors_unavailable_before_handshake() {
    let context = SslContext::builder(SslMethod::tls()).unwrap().build();
    let ssl = Ssl::new(&context).unwrap();

    assert!(ssl.peer_available_trust_anchors_bytes().is_none());
    assert!(ssl.peer_available_trust_anchors().is_none());
    assert!(!ssl.peer_matched_trust_anchor());
}

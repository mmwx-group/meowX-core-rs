// Rust translation of internal/quiche/quic/core/quic_versions_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_version_labels_and_negotiation() {
    let labels = [0x6b3343cfu32, 1, 0xff00001d, 0x51303436];
    let versions = supported_versions();
    for (i, &v) in versions.iter().enumerate() {
        assert!(
            create_quic_version_label(v) == labels[i] && parse_quic_version_label(labels[i]) == v,
            "version {v:?} label {:#x}",
            labels[i]
        );
    }
    let grease = create_random_version_label_for_negotiation(&mut &[0x0fu8, 0x11, 0x23, 0xff][..]).unwrap();
    assert!(grease == 0xfa2a1a0a && !parse_quic_version_label(grease).is_known(), "GREASE {grease:#x}");
    assert!(create_random_version_label_for_negotiation(&mut &[0u8; 0][..]).is_err(), "missing entropy for GREASE");
    let offered = [grease, 1, 0x6b3343cf, 1, 0, 0x50524f58];
    assert_eq!(parse_quic_version_label_vector(&offered), [VERSION_RFC_V1, VERSION_RFC_V2, VERSION_RFC_V1]);
    assert_eq!(parsed_quic_version_vector_to_string(&versions, ",", 1), "RFCv2,RFCv1,...");
    assert_eq!(quic_version_label_vector_to_string(&labels, "/", 1), "6b3343cf/00000001/...");
    assert_eq!(parsed_quic_version_vector_to_string(&versions, ",", 3), "RFCv2,RFCv1,draft29,Q046");
    for (label, expected) in [
        (0x51303432, false),
        (0x51303433, true),
        (0x51303438, true),
        (0x51303439, false),
        (0x54303437, false),
        (0x54303438, true),
        (0xff00000a, false),
        (0xff00000b, true),
        (0xff000015, true),
        (0xff000016, false),
    ] {
        assert_eq!(
            quic_version_label_uses4_bit_connection_id_length(label),
            expected,
            "connection ID length for {label:#x}"
        );
    }
    validate_chosen_version(1, VERSION_RFC_V1).unwrap();
    assert_eq!(
        validate_chosen_version(0x51303436, VERSION_RFC_V1).unwrap_err(),
        "Detected version mismatch: version_information contained Q046 instead of RFCv1"
    );
    validate_server_versions(&[], VERSION_RFC_V1, &[]).unwrap();
    validate_server_versions(&offered, VERSION_RFC_V2, &versions).unwrap();
    assert_eq!(
        validate_server_versions(&offered, VERSION_RFC_V1, &versions).unwrap_err(),
        "Downgrade attack detected: used RFCv1 but ServerVersions(6)[fa2a1a0a,00000001,6b3343cf,00000001,0,PROX] ClientOriginalVersions(4)[RFCv2,RFCv1,draft29,Q046]"
    );
    assert!(
        validate_server_versions(&[grease], VERSION_RFC_V1, &versions).is_err(),
        "accepted a server version list with no common version"
    );
}

#[test]
fn test_connection_id_length_valid_for_version() {
    for (version, lo, hi) in [
        (VERSION_UNSUPPORTED, 0, 255),
        (VERSION_RESERVED_FOR_NEGOTIATION, 0, 255),
        (VERSION_Q046, 8, 8),
        (VERSION_DRAFT29, 0, 20),
        (VERSION_RFC_V1, 0, 20),
        (VERSION_RFC_V2, 0, 20),
    ] {
        for n in 0..=256 {
            let cid = ConnectionID::new(&vec![0; n]);
            assert_eq!(
                is_connection_id_valid_for_version(&cid, version),
                n >= lo && n <= hi,
                "version {version:?} length {n}"
            );
        }
    }
}

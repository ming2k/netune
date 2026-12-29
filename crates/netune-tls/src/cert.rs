//! Minimal DER reading over the pieces of an X.509 certificate the TLS 1.3
//! handshake needs.
//!
//! This is certificate *structure*, not certificate *validation*: it walks
//! the outer SEQUENCE down to the SubjectPublicKeyInfo so a signature can be
//! verified against the key the certificate binds. Trust is the verifier's
//! job (`[INV-TLS-08]`); this module only finds the bytes.

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_CONTEXT_0_CONSTRUCTED: u8 = 0xa0;

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// Read one DER tag-length-value from the front of `input`, enforcing minimal
/// DER length encoding (X.690 §10.1), and returning `(tag, encoded_tlv, value, rest)`.
fn take_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let (&tag, rest) = input.split_first()?;
    // Long-form lengths up to three bytes (16 MiB), strictly minimal per DER.
    let (length, rest) = match rest.first()? {
        length if *length < 0x80 => (*length as usize, &rest[1..]),
        0x81 => {
            let (&len, rest) = rest[1..].split_first()?;
            if len < 0x80 {
                return None;
            }
            (len as usize, rest)
        }
        0x82 => {
            let (bytes, rest) = rest[1..].split_first_chunk::<2>()?;
            let len = u16::from_be_bytes(*bytes) as usize;
            if len <= 0xff {
                return None;
            }
            (len, rest)
        }
        0x83 => {
            let (bytes, rest) = rest[1..].split_first_chunk::<3>()?;
            let len = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize;
            if len <= 0xffff {
                return None;
            }
            (len, rest)
        }
        _ => return None,
    };
    let (value, rest) = rest.split_at_checked(length)?;
    // The encoded TLV is everything before `rest`: header plus content.
    let encoded_len = input.len() - rest.len();
    Some((tag, &input[..encoded_len], value, rest))
}

/// Read one DER TLV asserting its expected ASN.1 tag.
fn take_tagged(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8], &[u8])> {
    let (tag, tlv, value, rest) = take_tlv(input)?;
    if tag != expected_tag {
        return None;
    }
    Some((tlv, value, rest))
}

/// The SubjectPublicKeyInfo DER of a certificate: the input for signature
/// verification, however the verifier chooses to validate the chain.
///
/// `None` when the DER does not parse; the caller refuses the certificate
/// rather than guessing.
#[must_use]
pub fn subject_public_key_info(certificate: &[u8]) -> Option<&[u8]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
    //                            signatureValue }
    let (_, outer_body, outer_rest) = take_tagged(certificate, TAG_SEQUENCE)?;
    if !outer_rest.is_empty() {
        return None;
    }
    let (_, tbs, cert_rest) = take_tagged(outer_body, TAG_SEQUENCE)?;
    let (_, _, cert_rest) = take_tagged(cert_rest, TAG_SEQUENCE)?; // signatureAlgorithm
    let (_, _, cert_rest) = take_tagged(cert_rest, TAG_BIT_STRING)?; // signatureValue
    if !cert_rest.is_empty() {
        return None;
    }

    // tbsCertificate ::= SEQUENCE {
    //     [0] version OPTIONAL, serialNumber, signature, issuer, validity,
    //     subject, subjectPublicKeyInfo, ... }
    let (first_tag, _, _, after_first) = take_tlv(tbs)?;
    // The first element is the version only when it carries context tag [0].
    let rest = if first_tag == TAG_CONTEXT_0_CONSTRUCTED {
        after_first
    } else {
        tbs
    };
    // Validate serialNumber (INTEGER), signature, issuer, validity, subject (SEQUENCEs).
    let (_, _, rest) = take_tagged(rest, TAG_INTEGER)?;
    let (_, _, rest) = take_tagged(rest, TAG_SEQUENCE)?;
    let (_, _, rest) = take_tagged(rest, TAG_SEQUENCE)?;
    let (_, _, rest) = take_tagged(rest, TAG_SEQUENCE)?;
    let (_, _, rest) = take_tagged(rest, TAG_SEQUENCE)?;
    let (spki, spki_body, _) = take_tagged(rest, TAG_SEQUENCE)?;
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm SEQUENCE, subjectPublicKey BIT STRING }
    let (_, _, spki_rest) = take_tagged(spki_body, TAG_SEQUENCE)?;
    let (_, _, spki_rest) = take_tagged(spki_rest, TAG_BIT_STRING)?;
    if !spki_rest.is_empty() {
        return None;
    }
    Some(spki)
}

#[cfg(test)]
mod tests {
    use super::subject_public_key_info;

    #[test]
    fn a_synthetic_certificate_yields_a_spki_a_truncated_one_does_not() {
        // SPKI ::= SEQUENCE { SEQUENCE(alg) BITSTRING }
        let spki = [
            0x30, 0x0a, 0x30, 0x03, 0x02, 0x01, 0x00, 0x03, 0x03, 0x00, 0xaa, 0xbb,
        ];
        // Certificate ::= SEQUENCE { tbs ::= SEQUENCE { version, serial,
        // sig, issuer, validity, subject, spki } }
        let mut tbs = vec![0x30, 0x00]; // length patched below
        tbs.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x03]); // version
        tbs.extend_from_slice(&[0x02, 0x01, 0x01]); // serial
        tbs.extend_from_slice(&[0x30, 0x00]); // signature
        tbs.extend_from_slice(&[0x30, 0x00]); // issuer
        tbs.extend_from_slice(&[0x30, 0x00]); // validity
        tbs.extend_from_slice(&[0x30, 0x00]); // subject
        tbs.extend_from_slice(&spki);
        tbs[1] = (tbs.len() - 2) as u8;
        let mut certificate = vec![0x30, 0x00];
        certificate.extend_from_slice(&tbs);
        certificate.extend_from_slice(&[0x30, 0x00]); // signatureAlgorithm
        certificate.extend_from_slice(&[0x03, 0x00]); // signatureValue
        certificate[1] = (certificate.len() - 2) as u8;

        let extracted = subject_public_key_info(&certificate).expect("the SPKI parses");
        assert_eq!(extracted, spki);

        assert!(subject_public_key_info(&[]).is_none());
        assert!(subject_public_key_info(&[0x30]).is_none());
        assert!(subject_public_key_info(&[0x30, 0x03, 0x00]).is_none());
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else if len <= 0xffff {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x83);
            out.extend_from_slice(&(len as u32).to_be_bytes()[1..4]);
        }
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn a_certificate_with_three_byte_der_lengths_yields_a_spki() {
        let spki = [
            0x30, 0x0a, 0x30, 0x03, 0x02, 0x01, 0x00, 0x03, 0x03, 0x00, 0xaa, 0xbb,
        ];
        // Make `subject` larger than 64 KiB so `subject`, `tbsCertificate`, and
        // `Certificate` all exercise 3-byte (0x83) DER length prefixes.
        let large_subject = der_tlv(0x30, &vec![0x04; 66_000]);
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x03]); // version
        tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]); // serial
        tbs_body.extend_from_slice(&[0x30, 0x00]); // signature
        tbs_body.extend_from_slice(&[0x30, 0x00]); // issuer
        tbs_body.extend_from_slice(&[0x30, 0x00]); // validity
        tbs_body.extend_from_slice(&large_subject); // subject (>64 KiB)
        tbs_body.extend_from_slice(&spki);
        let tbs = der_tlv(0x30, &tbs_body);
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&[0x30, 0x00, 0x03, 0x00]);
        let certificate = der_tlv(0x30, &cert_body);

        let extracted = subject_public_key_info(&certificate).expect("3-byte DER length parses");
        assert_eq!(extracted, spki);
    }

    #[test]
    fn der_rejects_trailing_garbage_wrong_tags_and_non_minimal_ber_lengths() {
        let spki = [
            0x30, 0x0a, 0x30, 0x03, 0x02, 0x01, 0x00, 0x03, 0x03, 0x00, 0xaa, 0xbb,
        ];
        let build_cert = |version: &[u8], serial: &[u8], sig_val: &[u8]| {
            let mut tbs_body = Vec::new();
            tbs_body.extend_from_slice(version);
            tbs_body.extend_from_slice(serial);
            tbs_body.extend_from_slice(&[0x30, 0x00]); // signature
            tbs_body.extend_from_slice(&[0x30, 0x00]); // issuer
            tbs_body.extend_from_slice(&[0x30, 0x00]); // validity
            tbs_body.extend_from_slice(&[0x30, 0x00]); // subject
            tbs_body.extend_from_slice(&spki);
            let tbs = der_tlv(0x30, &tbs_body);
            let mut cert_body = Vec::new();
            cert_body.extend_from_slice(&tbs);
            cert_body.extend_from_slice(&[0x30, 0x00]);
            cert_body.extend_from_slice(sig_val);
            der_tlv(0x30, &cert_body)
        };

        // v1 certificate without optional [0] version parses cleanly.
        let v1 = build_cert(&[], &[0x02, 0x01, 0x01], &[0x03, 0x00]);
        assert_eq!(subject_public_key_info(&v1), Some(spki.as_slice()));

        // Trailing garbage after outer Certificate SEQUENCE is rejected.
        let mut trailing = v1.clone();
        trailing.push(0x00);
        assert!(subject_public_key_info(&trailing).is_none());

        // Wrong outer tag (OCTET STRING instead of SEQUENCE) is rejected.
        let mut wrong_outer = v1.clone();
        wrong_outer[0] = 0x04;
        assert!(subject_public_key_info(&wrong_outer).is_none());

        // Wrong serialNumber tag (OCTET STRING instead of INTEGER) is rejected.
        let wrong_serial = build_cert(&[], &[0x04, 0x01, 0x01], &[0x03, 0x00]);
        assert!(subject_public_key_info(&wrong_serial).is_none());

        // Wrong signatureValue tag (OCTET STRING instead of BIT STRING) is rejected.
        let wrong_sig_val = build_cert(&[], &[0x02, 0x01, 0x01], &[0x04, 0x00]);
        assert!(subject_public_key_info(&wrong_sig_val).is_none());

        // Non-minimal BER length (0x81 0x01 for length 1 < 0x80) is rejected.
        let non_minimal_81 = build_cert(&[], &[0x02, 0x81, 0x01, 0x01], &[0x03, 0x00]);
        assert!(subject_public_key_info(&non_minimal_81).is_none());

        // Non-minimal 2-byte BER length (0x82 0x00 0x80 for length 128 <= 0xff) is rejected.
        let mut non_minimal_82_serial = vec![0x02, 0x82, 0x00, 0x80];
        non_minimal_82_serial.extend_from_slice(&[0x01; 128]);
        let non_minimal_82 = build_cert(&[], &non_minimal_82_serial, &[0x03, 0x00]);
        assert!(subject_public_key_info(&non_minimal_82).is_none());

        // Non-minimal 3-byte BER length (0x83 0x00 0x01 0x00 for length 256 <= 0xffff) is rejected.
        let mut non_minimal_83_serial = vec![0x02, 0x83, 0x00, 0x01, 0x00];
        non_minimal_83_serial.extend_from_slice(&[0x01; 256]);
        let non_minimal_83 = build_cert(&[], &non_minimal_83_serial, &[0x03, 0x00]);
        assert!(subject_public_key_info(&non_minimal_83).is_none());
    }
}

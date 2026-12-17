//! Request auth data is the value agreed with the relay, which may be followed by `?` and
//! `key=value` params joined by `&`. The params are preferences, signed with the slot.
//!
//! A delegated auth ends its params with `delegate=0x<delegate pubkey>&signature=0x<proposer's
//! signature>`. The proposer signs a `BuilderRequestAuth` whose `data` is the delegate pubkey,
//! and the delegate signs one auth per relay, for the same slot, carrying that signature. The
//! relay rebuilds the proposer's auth from the delegate pubkey and the slot, so one proposer
//! signature per slot authenticates a sidecar's requests to every relay, while each delegated
//! auth is good at the one relay it names.

use alloy_primitives::{B256, hex};
use helix_types::{
    BlsPublicKeyBytes, BuilderRequestAuth, G1Point, SigError, SignedBuilderRequestAuth, gloas,
};

use super::error::ProposerApiError;

/// `delegate=0x<pubkey>&signature=0x<signature>`, the last two params of a delegated auth
const DELEGATION_LEN: usize = "delegate=0x".len() + 2 * 48 + "&signature=0x".len() + 2 * 96;

/// Verifies `auth`, delegated or plain. Returns the delegate key if it was delegated, and its
/// params before any delegation, empty if there are none. The caller has checked its slot.
pub(super) fn verify_request_auth<'a>(
    auth: &'a SignedBuilderRequestAuth,
    accepted_data: &[String],
    domain: B256,
    proposer_key: impl FnOnce() -> Result<G1Point, SigError>,
) -> Result<(Option<BlsPublicKeyBytes>, &'a str), ProposerApiError> {
    let invalid = ProposerApiError::InvalidDelegatedRequestAuth;
    let data = &auth.message.data[..];
    let (accepted, params, delegation) = match data.iter().position(|b| *b == b'?') {
        None => (data, None, None),
        Some(at) => {
            let query = &data[at + 1..];
            // A delegation is the fixed-length end of the query, alone or after the params
            match query.len().checked_sub(DELEGATION_LEN) {
                Some(0) if query.starts_with(b"delegate=") => (&data[..at], None, Some(query)),
                Some(end)
                    if end > 0 &&
                        query[end - 1] == b'&' &&
                        query[end..].starts_with(b"delegate=") =>
                {
                    (&data[..at], Some(&query[..end - 1]), Some(&query[end..]))
                }
                _ => (&data[..at], Some(query), None),
            }
        }
    };
    if !accepted_data.is_empty() && !accepted_data.iter().any(|value| value.as_bytes() == accepted)
    {
        return Err(ProposerApiError::RequestAuthDataMismatch);
    }

    // Ascending keys and characters that need no escaping, so a set of params has one spelling
    let mut previous_key: &[u8] = &[];
    for pair in params.into_iter().flat_map(|params| params.split(|b| *b == b'&')) {
        let Some(eq) = pair.iter().position(|b| *b == b'=') else {
            return Err(invalid("an auth param is not key=value"));
        };
        let (key, value) = (&pair[..eq], &pair[eq + 1..]);
        if key.is_empty() ||
            value.is_empty() ||
            !key.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')) ||
            !value
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        {
            return Err(invalid("an auth param is empty or has a character it cannot hold"));
        }
        if key == b"delegate" || key == b"signature" {
            return Err(invalid("delegate and signature are reserved for a delegation at the end"));
        }
        if key <= previous_key {
            return Err(invalid("auth param keys are not in ascending order"));
        }
        previous_key = key;
    }
    // ASCII, checked above
    let params = params.map_or("", |params| str::from_utf8(params).unwrap_or_default());

    let Some(delegation) = delegation else {
        proposer_key()
            .and_then(|key| auth.verify_signature(&key, domain))
            .map_err(|_| ProposerApiError::InvalidRequestAuthSignature)?;
        return Ok((None, params));
    };
    if accepted_data.is_empty() {
        return Err(invalid("delegated auths are not accepted by this builder"));
    }
    // Lowercase only, so a delegation has one spelling at every relay
    let lowercase = |hex: &[u8]| hex.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let (delegate, signature) = delegation
        .strip_prefix(b"delegate=0x")
        .and_then(|rest| rest.split_at_checked(2 * 48))
        .and_then(|(delegate, rest)| Some((delegate, rest.strip_prefix(b"&signature=0x")?)))
        .filter(|(delegate, signature)| lowercase(delegate) && lowercase(signature))
        .and_then(|(delegate, signature)| {
            Some((
                hex::decode_to_array::<_, 48>(delegate).ok()?,
                hex::decode_to_array::<_, 96>(signature).ok()?,
            ))
        })
        .ok_or(invalid(
            "the delegation is not delegate=0x<pubkey>&signature=0x<signature> in lowercase hex",
        ))?;
    let delegate_key = gloas::decode_pubkey(&delegate)
        .map_err(|_| invalid("delegate pubkey is not a valid key"))?;

    // The slot is the delegated auth's, so the proposer's signature must be for that slot
    proposer_key()
        .and_then(|key| {
            BuilderRequestAuth::verify(&delegate, auth.message.slot, &signature, &key, domain)
        })
        .map_err(|_| ProposerApiError::InvalidRequestAuthSignature)?;
    auth.verify_signature(&delegate_key, domain)
        .map_err(|_| ProposerApiError::InvalidDelegatedRequestAuthSignature)?;
    Ok((Some(BlsPublicKeyBytes::from(delegate)), params))
}

#[cfg(test)]
mod tests {
    use helix_types::{BlsPublicKeyBytes, BlsSecretKey, ChainSpec, RequestAuthData};
    use tree_hash::TreeHash;

    use super::*;

    // The vector Commit-Boost asserts too: both sides must sign and encode these bytes exactly.
    const PROPOSER_SECRET: [u8; 32] = [0x11; 32];
    const DELEGATE_SECRET: [u8; 32] = [0x22; 32];
    const SLOT: u64 = 1_234_567;
    const EXPECTED_DATA: &str = "relay.example.com";
    const PROPOSER_PUBKEY: &str = "0x97248533cef0908a5ebe52c3b487471301bf6369010e6167f63dd74feddac2dfb5336a59a331d38eb0e454d6f6fcb1a4";
    const DELEGATE_PUBKEY: &str = "0x8b5602ce59fb113eec6a6d917909b45e10560e69a4caa384d9006ab4fa1616c4883f89b4c731fcc932fac1b3b8bf82d6";
    const VALIDATOR_AUTH_SIGNATURE: &str = "0xa1866014d14eadbaacbf0644ae71b6563a17226edd2932874ea36e8883b32973c49e377d40534949bd56c08a8877d53604e5aa0682bba00c64297a03de0616be7b798989c57e52d822b05167aee15ab53a4070a5a732367a596ce7409759d6fa";
    const PARAMS: &str = "k-2_x=A.b_c~d-9&k1=v1";
    /// The delegated auths' ssz, as hex, without and with [`PARAMS`]
    const DELEGATED_AUTH_WITH_PARAMS: &str = "64000000a0843940321487e81a826f7061f15827625c0220309e7d705f68dbcb686bfa8fdbe20fab8322299fa222ba94079777480ab466f85aeeb66cf118ba8fccde964c48085721918023c10c19d1e0b36b67b8f1fbe33d099a9c06fe1cf7cb744f6aa40c00000087d612000000000072656c61792e6578616d706c652e636f6d3f6b2d325f783d412e625f637e642d39266b313d76312664656c65676174653d3078386235363032636535396662313133656563366136643931373930396234356531303536306536396134636161333834643930303661623466613136313663343838336638396234633733316663633933326661633162336238626638326436267369676e61747572653d3078613138363630313464313465616462616163626630363434616537316236353633613137323236656464323933323837346561333665383838336233323937336334396533373764343035333439343962643536633038613838373764353336303465356161303638326262613030633634323937613033646530363136626537623739383938396335376535326438323262303531363761656531356162353361343037306135613733323336376135393663653734303937353964366661";
    const DELEGATED_AUTH: &str = "640000008ea4199facf03095fd750a7979d20e48e51c42d217c89b4a2e452b49303856d62cfa7d1561fbb752551ac3d782d34a510edefab27725f2c2d08679a2f4def459eb5e0e14046c92e55347497166cb05af987138d57ed372ea5b4393345cece9160c00000087d612000000000072656c61792e6578616d706c652e636f6d3f64656c65676174653d3078386235363032636535396662313133656563366136643931373930396234356531303536306536396134636161333834643930303661623466613136313663343838336638396234633733316663633933326661633162336238626638326436267369676e61747572653d3078613138363630313464313465616462616163626630363434616537316236353633613137323236656464323933323837346561333665383838336233323937336334396533373764343035333439343962643536633038613838373764353336303465356161303638326262613030633634323937613033646530363136626537623739383938396335376535326438323262303531363761656531356162353361343037306135613733323336376135393663653734303937353964366661";

    /// `ChainInfo::request_auth_domain` on Hoodi
    fn hoodi_domain() -> B256 {
        let mut spec = ChainSpec::mainnet();
        spec.genesis_fork_version = hex!("10000910");
        spec.get_request_auth_domain()
    }

    fn sign(secret: &[u8; 32], data: &[u8], slot: u64) -> SignedBuilderRequestAuth {
        let message = BuilderRequestAuth { data: RequestAuthData(data.to_vec().into()), slot };
        let root = gloas::signing_root(message.tree_hash_root(), hoodi_domain());
        let signature = BlsSecretKey::deserialize(secret).unwrap().sign(root);
        SignedBuilderRequestAuth { message, signature: signature.serialize().into() }
    }

    fn pubkey(secret: &[u8; 32]) -> BlsPublicKeyBytes {
        BlsSecretKey::deserialize(secret).unwrap().public_key().serialize().into()
    }

    /// The proposer's auth naming the delegate, and the delegate's auth carrying it for `target`,
    /// which may end in auth params after a `?`
    fn delegated(target: &str, slot: u64) -> (SignedBuilderRequestAuth, SignedBuilderRequestAuth) {
        let proposer_auth = sign(&PROPOSER_SECRET, pubkey(&DELEGATE_SECRET).as_slice(), slot);
        let separator = if target.contains('?') { '&' } else { '?' };
        let data = format!(
            "{target}{separator}delegate={}&signature={}",
            pubkey(&DELEGATE_SECRET),
            proposer_auth.signature
        );
        (proposer_auth, sign(&DELEGATE_SECRET, data.as_bytes(), slot))
    }

    fn verify_with<'a>(
        auth: &'a SignedBuilderRequestAuth,
        accepted: &[&str],
    ) -> Result<(Option<BlsPublicKeyBytes>, &'a str), ProposerApiError> {
        let accepted: Vec<String> = accepted.iter().map(|data| data.to_string()).collect();
        let proposer_key = || gloas::decode_pubkey(pubkey(&PROPOSER_SECRET).as_slice());
        verify_request_auth(auth, &accepted, hoodi_domain(), proposer_key)
    }

    fn verify(
        auth: &SignedBuilderRequestAuth,
    ) -> Result<(Option<BlsPublicKeyBytes>, &str), ProposerApiError> {
        verify_with(auth, &[EXPECTED_DATA])
    }

    #[test]
    fn matches_the_vectors_shared_with_commit_boost() {
        let (proposer_auth, auth) = delegated(EXPECTED_DATA, SLOT);
        assert_eq!(pubkey(&PROPOSER_SECRET).to_string(), PROPOSER_PUBKEY);
        assert_eq!(pubkey(&DELEGATE_SECRET).to_string(), DELEGATE_PUBKEY);
        assert_eq!(proposer_auth.signature.to_string(), VALIDATOR_AUTH_SIGNATURE);
        assert_eq!(hex::encode(ssz::Encode::as_ssz_bytes(&auth)), DELEGATED_AUTH);
        assert_eq!(verify(&auth).unwrap(), (Some(pubkey(&DELEGATE_SECRET)), ""));

        let (_, auth) = delegated(&format!("{EXPECTED_DATA}?{PARAMS}"), SLOT);
        assert_eq!(hex::encode(ssz::Encode::as_ssz_bytes(&auth)), DELEGATED_AUTH_WITH_PARAMS);
        assert_eq!(verify(&auth).unwrap(), (Some(pubkey(&DELEGATE_SECRET)), PARAMS));
    }

    #[test]
    fn any_accepted_data_can_be_the_target() {
        let (_, auth) = delegated("relay-b.example.com", SLOT);
        assert_eq!(
            verify_with(&auth, &[EXPECTED_DATA, "relay-b.example.com"]).unwrap(),
            (Some(pubkey(&DELEGATE_SECRET)), "")
        );
    }

    /// Each auth here is a valid delegated one with one thing changed, which the case names
    #[test]
    fn refuses_a_malformed_or_wrongly_signed_delegation() {
        let (proposer_auth, valid) = delegated(EXPECTED_DATA, SLOT);
        let data = String::from_utf8(valid.message.data.to_vec()).unwrap();
        let resigned = |data: String| sign(&DELEGATE_SECRET, data.as_bytes(), SLOT);
        let proposer_signature = proposer_auth.signature.to_string();
        let other_slot_signature = delegated(EXPECTED_DATA, SLOT + 1).0.signature.to_string();
        // A point that is not a valid key, which the proposer did sign
        let not_a_key = sign(&PROPOSER_SECRET, &[0u8; 48], SLOT).signature;
        let not_a_key =
            format!("{EXPECTED_DATA}?delegate=0x{}&signature={not_a_key}", "00".repeat(48));

        let with_params = |params: &str| delegated(&format!("{EXPECTED_DATA}?{params}"), SLOT).1;
        let run_into_param = String::from_utf8(with_params("k1=vv").message.data.to_vec())
            .unwrap()
            .replacen("&delegate", "delegate", 1);
        let invalid = ProposerApiError::InvalidDelegatedRequestAuth;
        let malformed = || {
            invalid(
                "the delegation is not delegate=0x<pubkey>&signature=0x<signature> in lowercase hex",
            )
        };
        // A delegation that is not the exact suffix is read as params named delegate
        let reserved =
            || invalid("delegate and signature are reserved for a delegation at the end");
        let not_a_pair = || invalid("an auth param is not key=value");
        let bad_character = || invalid("an auth param is empty or has a character it cannot hold");
        let out_of_order = || invalid("auth param keys are not in ascending order");
        let cases: [(&str, SignedBuilderRequestAuth, ProposerApiError); 24] = [
            (
                "a longer hostname",
                delegated("relay.example.com.evil", SLOT).1,
                ProposerApiError::RequestAuthDataMismatch,
            ),
            (
                "a shorter hostname",
                delegated("relay.example.co", SLOT).1,
                ProposerApiError::RequestAuthDataMismatch,
            ),
            ("uppercase hex", resigned(data.replacen("0x8b", "0x8B", 1)), malformed()),
            (
                "uppercase signature hex",
                resigned(data.replacen("0xa186", "0xA186", 1)),
                malformed(),
            ),
            ("no 0x", resigned(data.replacen("=0x", "=", 1)), reserved()),
            ("an uppercase 0X", resigned(data.replacen("=0x", "=0X", 1)), malformed()),
            (
                "an uppercase signature 0X",
                resigned(data.replacen("&signature=0x", "&signature=0X", 1)),
                malformed(),
            ),
            (
                "the hostname in another case",
                delegated("Relay.example.com", SLOT).1,
                ProposerApiError::RequestAuthDataMismatch,
            ),
            ("a renamed param", resigned(data.replacen("&signature=", "&sig=", 1)), reserved()),
            ("a param after", resigned(format!("{data}&ofac=true")), reserved()),
            ("a param between", resigned(data.replacen("&sig", "&ofac=true&sig", 1)), reserved()),
            ("an empty param", with_params(""), not_a_pair()),
            ("a param without =", with_params("k1"), not_a_pair()),
            ("a param without a value", with_params("k1="), bad_character()),
            ("an uppercase key", with_params("K1=v1"), bad_character()),
            ("a value that needs escaping", with_params("k1=a%20b"), bad_character()),
            ("a second ?", with_params("k1=a?b"), bad_character()),
            ("a delegation run into a param", resigned(run_into_param), bad_character()),
            ("keys out of order", with_params("k2=v&k1=v"), out_of_order()),
            ("a repeated key", with_params("k1=v&k1=w"), out_of_order()),
            ("a reserved key", with_params("delegate=v"), reserved()),
            ("not a key", resigned(not_a_key), invalid("delegate pubkey is not a valid key")),
            // The delegate signed it, but the proposer signed another slot
            (
                "the proposer's signature",
                resigned(data.replacen(&proposer_signature, &other_slot_signature, 1)),
                ProposerApiError::InvalidRequestAuthSignature,
            ),
            (
                "signed by the proposer",
                sign(&PROPOSER_SECRET, data.as_bytes(), SLOT),
                ProposerApiError::InvalidDelegatedRequestAuthSignature,
            ),
        ];
        for (name, auth, expected) in cases {
            let err = verify(&auth).expect_err(name);
            assert_eq!(err.to_string(), expected.to_string(), "{name}");
        }
    }

    #[test]
    fn only_a_relay_with_accepted_data_takes_delegation() {
        let (_, auth) = delegated(EXPECTED_DATA, SLOT);
        let refused = verify_with(&auth, &[]);
        let Err(ProposerApiError::InvalidDelegatedRequestAuth(reason)) = refused else {
            panic!("{refused:?}")
        };
        assert_eq!(reason, "delegated auths are not accepted by this builder");
    }

    /// Without a delegation the plain check runs, which refuses the proposer's auth naming the
    /// delegate: anyone holding a delegated auth can rebuild it
    #[test]
    fn an_auth_without_a_delegation_takes_the_plain_check() {
        let (naming_the_delegate, _) = delegated(EXPECTED_DATA, SLOT);
        let naming_this_relay = sign(&PROPOSER_SECRET, EXPECTED_DATA.as_bytes(), SLOT);
        let signed_by_another_key = sign(&[0x33; 32], EXPECTED_DATA.as_bytes(), SLOT);
        assert!(matches!(verify(&naming_this_relay), Ok((None, ""))));
        assert!(matches!(
            verify(&naming_the_delegate),
            Err(ProposerApiError::RequestAuthDataMismatch)
        ));
        assert!(matches!(
            verify(&signed_by_another_key),
            Err(ProposerApiError::InvalidRequestAuthSignature)
        ));
    }

    /// A proposer signing params itself is read as Commit-Boost signing them for it
    #[test]
    fn a_plain_auth_carries_params_too() {
        let plain = |data: String| sign(&PROPOSER_SECRET, data.as_bytes(), SLOT);
        let with_params = plain(format!("{EXPECTED_DATA}?{PARAMS}"));
        assert!(matches!(verify(&with_params), Ok((None, PARAMS))));
        assert!(matches!(verify_with(&with_params, &[]), Ok((None, PARAMS))));

        for (data, expected) in [
            (format!("{EXPECTED_DATA}?"), "an auth param is not key=value"),
            (format!("{EXPECTED_DATA}?k2=v&k1=v"), "auth param keys are not in ascending order"),
            (
                format!("{EXPECTED_DATA}?signature=v"),
                "delegate and signature are reserved for a delegation at the end",
            ),
        ] {
            let err = verify(&plain(data.clone())).expect_err(&data);
            assert_eq!(
                err.to_string(),
                ProposerApiError::InvalidDelegatedRequestAuth(expected).to_string(),
                "{data}"
            );
        }
        assert!(matches!(
            verify(&plain(format!("relay-b.example.com?{PARAMS}"))),
            Err(ProposerApiError::RequestAuthDataMismatch)
        ));
    }
}

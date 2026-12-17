use std::sync::Arc;

use axum::{Extension, extract::Path, http::HeaderMap};
use base64::{Engine, engine::general_purpose::STANDARD};
use helix_common::{api::HEADER_REQUEST_AUTH, utils::extract_request_id};
use helix_types::{BlsPublicKeyBytes, SignedBuilderRequestAuth, Slot};
use hyper::StatusCode;
use serde::Deserialize;
use ssz::Decode;
use tracing::info;

use super::{
    ProposerApi,
    inclusion_list::{IL_KEY, auth_param, param_hash},
    request_auth::verify_request_auth,
};
use crate::api::{Api, proposer::error::ProposerApiError};

#[derive(Deserialize)]
pub struct PreferenceDataParams {
    proposer_pubkey: BlsPublicKeyBytes,
    key: String,
}

impl<A: Api> ProposerApi<A> {
    /// Takes a payload that a param of the request auth in `X-Request-Auth` commits to by hash.
    /// The only key this relay reads is `il`, an inclusion list.
    #[tracing::instrument(skip_all, err(level = tracing::Level::TRACE), fields(id =% extract_request_id(&headers)))]
    pub async fn submit_preference_data(
        Extension(proposer_api): Extension<Arc<ProposerApi<A>>>,
        headers: HeaderMap,
        Path(params): Path<PreferenceDataParams>,
        body: bytes::Bytes,
    ) -> Result<StatusCode, ProposerApiError> {
        let invalid = ProposerApiError::InvalidDelegatedRequestAuth;
        let auth = headers
            .get(HEADER_REQUEST_AUTH)
            .ok_or(ProposerApiError::InvalidRequestAuthHeader("is missing"))?;
        let auth = STANDARD
            .decode(auth.as_bytes())
            .map_err(|_| ProposerApiError::InvalidRequestAuthHeader("is not base64"))?;
        let auth = SignedBuilderRequestAuth::from_ssz_bytes(&auth)?;
        let slot = Slot::new(auth.message.slot);
        if slot < proposer_api.curr_slot_info.head_slot() {
            return Err(ProposerApiError::RequestForPastSlot {
                request_slot: slot,
                head_slot: proposer_api.curr_slot_info.head_slot(),
            });
        }
        let (delegated, auth_params) = verify_request_auth(
            &auth,
            &proposer_api.relay_config.request_auth_data,
            proposer_api.chain_info.request_auth_domain,
            || proposer_api.local_cache.proposer_key(slot, &params.proposer_pubkey),
        )?;

        if params.key != IL_KEY {
            return Err(invalid("this relay reads no preference data under the key"));
        }
        let committed = auth_param(auth_params, IL_KEY)
            .and_then(param_hash)
            .ok_or(invalid("the auth has no il param"))?;
        proposer_api
            .inclusion_lists
            .insert(auth.message.slot, params.proposer_pubkey, committed, &body)
            .map_err(invalid)?;

        info!(
            proposer_pubkey = ?params.proposer_pubkey,
            slot = auth.message.slot,
            delegated,
            auth_params,
            list_bytes = body.len(),
            hash = %committed,
            "stored inclusion list"
        );
        Ok(StatusCode::ACCEPTED)
    }
}

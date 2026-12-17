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
    inclusion_list::{IL_KEY, MERGE_KEY, StoredBlock, auth_param, is_merge_policy, param_hash},
    request_auth::verify_request_auth,
    submit_builder_preferences::check_scheduled_proposer,
};
use crate::{
    api::{Api, proposer::error::ProposerApiError},
    block_merging::ProposerContribution,
};

#[derive(Deserialize)]
pub struct PreferenceDataParams {
    proposer_pubkey: BlsPublicKeyBytes,
    key: String,
}

impl<A: Api> ProposerApi<A> {
    /// Takes a payload for a param of the request auth in `X-Request-Auth`: `il`, an inclusion
    /// list the param commits to by hash, or `merge`, the proposer's own block for the merging
    /// builder, signed by the auth's delegate.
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
        if params.key == MERGE_KEY {
            check_scheduled_proposer(
                &proposer_api.chain_info,
                proposer_api.local_cache.proposer_pubkey(slot),
                proposer_api.curr_slot_info.head_slot(),
                &params.proposer_pubkey,
                slot,
            )?;
        }
        let (delegate, auth_params) = verify_request_auth(
            &auth,
            &proposer_api.relay_config.request_auth_data,
            proposer_api.chain_info.request_auth_domain,
            || proposer_api.local_cache.proposer_key(slot, &params.proposer_pubkey),
        )?;

        if params.key == MERGE_KEY {
            let policy = auth_param(auth_params, MERGE_KEY)
                .filter(|value| is_merge_policy(value))
                .ok_or(invalid("the auth's merge param is not may or must"))?;
            let delegate = delegate.ok_or(invalid("only a delegated auth can offer a block"))?;
            let tx = proposer_api
                .merge_contributions
                .as_ref()
                .ok_or(invalid("this relay does not merge blocks"))?;
            let contribution = ProposerContribution::decode(
                &body,
                auth.message.slot,
                &params.proposer_pubkey,
                &delegate,
                proposer_api.chain_info.builder_domain,
            )
            .map_err(invalid)?;
            let txs = contribution.tx_hashes.len();
            let block_hash = *contribution.submission.block_hash();
            let stored = StoredBlock { block_hash, tx_hashes: contribution.tx_hashes.clone() };
            let blocks = &proposer_api.proposer_blocks;
            if !blocks.insert_new(auth.message.slot, params.proposer_pubkey, stored) {
                return Err(ProposerApiError::ProposerBlockHeld);
            }
            if tx.try_send(Arc::new(contribution)).is_err() {
                blocks.remove(auth.message.slot, &params.proposer_pubkey);
                return Err(invalid("the merging tile is not taking blocks"));
            }
            info!(
                proposer_pubkey = ?params.proposer_pubkey,
                slot = auth.message.slot,
                %delegate,
                policy,
                %block_hash,
                txs,
                "stored the proposer's own block for merging, its signature checked"
            );
            return Ok(StatusCode::ACCEPTED);
        }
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
            delegated = delegate.is_some(),
            auth_params,
            list_bytes = body.len(),
            hash = %committed,
            "stored inclusion list"
        );
        Ok(StatusCode::ACCEPTED)
    }
}
